require "json"
require "http/request"
require "http/headers"
require "uri"
require "xml"
require "awscr-signer"
require "../src/object-store-s3"

struct BenchResult
  include JSON::Serializable

  getter name : String
  getter iterations : Int32
  getter min_ms : Float64
  getter median_ms : Float64
  getter p95_ms : Float64
  getter ops_per_sec : Float64
  getter items_per_sec : Float64
  getter unit : String

  def initialize(
    @name : String,
    @iterations : Int32,
    @min_ms : Float64,
    @median_ms : Float64,
    @p95_ms : Float64,
    @ops_per_sec : Float64,
    @items_per_sec : Float64,
    @unit : String,
  )
  end
end

struct BenchReport
  include JSON::Serializable

  getter shard : String
  getter benchmarks : Array(BenchResult)

  def initialize(@shard : String, @benchmarks : Array(BenchResult))
  end
end

def run_bench(
  name : String,
  items_per_iter : Int64,
  unit : String,
  warmup : Int32 = 2,
  iterations : Int32 = 10,
  &
) : BenchResult
  warmup.times { yield }

  samples = Array(Float64).new(iterations)
  iterations.times do
    t0 = Time.instant
    yield
    samples << (Time.instant - t0).total_milliseconds
  end

  samples.sort!
  min_ms = samples.first
  median_ms = if samples.size.odd?
                samples[samples.size // 2]
              else
                (samples[samples.size // 2 - 1] + samples[samples.size // 2]) / 2.0
              end
  p95_idx = Math.min(samples.size - 1, ((samples.size - 1) * 0.95).ceil.to_i)
  p95_ms = samples[p95_idx]

  safe_median = median_ms > 0.0 ? median_ms : 1e-6
  ops_per_sec = 1000.0 / safe_median
  items_per_sec = items_per_iter.to_f64 * ops_per_sec

  BenchResult.new(
    name: name,
    iterations: iterations,
    min_ms: min_ms.round(3),
    median_ms: median_ms.round(3),
    p95_ms: p95_ms.round(3),
    ops_per_sec: ops_per_sec.round(1),
    items_per_sec: items_per_sec.round(1),
    unit: unit,
  )
end

def emit_report(report : BenchReport, json_mode : Bool) : Nil
  if json_mode
    puts report.to_json
  else
    puts "Benchmark Report: #{report.shard}"
    puts sprintf("%-36s %6s %10s %10s %10s %12s %16s %s",
      "Name", "Iters", "Min(ms)", "Med(ms)", "P95(ms)", "Ops/s", "Throughput", "Unit")
    puts "-" * 116
    report.benchmarks.each do |b|
      puts sprintf("%-36s %6d %10.3f %10.3f %10.3f %12.1f %16.1f %s",
        b.name, b.iterations, b.min_ms, b.median_ms, b.p95_ms, b.ops_per_sec, b.items_per_sec, b.unit)
    end
  end
end

json_mode = ARGV.includes?("--json")
results = [] of BenchResult
sink = 0_i64

# --- 1. sigv4_sign_10k_requests ---
begin
  bucket = "querious-prod-lakehouse"
  host = "s3.us-east-1.amazonaws.com"
  creds_provider = ObjectStore::StaticCredentialsProvider.new(
    "AKIAIOSFODNN7EXAMPLE",
    "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    "FwoGZXIvYXdzEBYaDExampleSessionToken",
  )

  # Realistic Hive-partitioned paths + S3 query parameters
  raw_paths = Array(String).new(64) do |i|
    day = (i % 28) + 1
    tenant = "tenant+#{i % 8}"
    sprintf("warehouse/events/year=2026/month=12/day=%02d/tenant=%s/part-%05d.vortex", day, tenant, i)
  end
  query_strings = Array(String).new(64) do |i|
    params = URI::Params.new
    if i.even?
      params["partNumber"] = ((i % 16) + 1).to_s
      params["uploadId"] = "upload-session-#{i}"
    else
      params["list-type"] = "2"
      params["prefix"] = "warehouse/events/year=2026/month=12/day=#{sprintf("%02d", (i % 28) + 1)}/"
      params["max-keys"] = "1000"
    end
    params.to_s
  end

  results << run_bench("sigv4_sign_10k_requests", 10_000_i64, "sigs/s", warmup: 2, iterations: 7) do
    acc = 0_i64
    10_000.times do |i|
      idx = i & 63
      encoded_path = ObjectStore::S3ObjectStore.encode_s3_path(raw_paths[idx])
      resource = "/#{bucket}/#{encoded_path}?#{query_strings[idx]}"

      headers = HTTP::Headers.new
      headers["Host"] = host
      headers["Range"] = "bytes=0-65535" if idx.even?

      request = HTTP::Request.new("GET", resource, headers)
      creds = creds_provider.credentials
      ObjectStore::S3SigV4.sign(
        request: request,
        service: "s3",
        region: "us-east-1",
        access_key: creds.access_key_id,
        secret_key: creds.secret_access_key,
        session_token: creds.session_token,
        encode_path: false,
      )
      acc += request.headers["Authorization"].bytesize.to_i64
    end
    sink &+= acc
  end
end

# --- 2. xml_list_v2_parse_1k_keys ---
begin
  prefix = "warehouse/events/year=2026/month=12/"
  xml_body = String.build(160_000) do |io|
    io << %(<?xml version="1.0" encoding="UTF-8"?>)
    io << %(<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">)
    io << %(<Name>querious-prod-lakehouse</Name>)
    io << %(<Prefix>#{prefix}</Prefix>)
    io << %(<KeyCount>1000</KeyCount>)
    io << %(<MaxKeys>1000</MaxKeys>)
    io << %(<IsTruncated>true</IsTruncated>)
    io << %(<NextContinuationToken>1ueGcxLPRx1Tr/XYExHnhbYLgveDs2J/wm36Hy4vbOwM=</NextContinuationToken>)
    1_000.times do |i|
      day = (i % 28) + 1
      key = sprintf("%sday=%02d/node-%02d/part-%08d.vortex", prefix, day, i % 16, i)
      io << %(<Contents>)
      io << %(<Key>#{key}</Key>)
      io << %(<LastModified>2026-12-18T06:15:00.000Z</LastModified>)
      io << %(<ETag>"9b2cf535f27731c974343645a3985328"</ETag>)
      io << %(<Size>#{65_536 + i * 1024}</Size>)
      io << %(<StorageClass>STANDARD</StorageClass>)
      io << %(</Contents>)
    end
    io << %(</ListBucketResult>)
  end

  results << run_bench("xml_list_v2_parse_1k_keys", 1_000_i64, "keys/s", warmup: 2, iterations: 15) do
    keys = Array(String).new(1_000)
    parsed = ObjectStore::S3ObjectStore.parse_list_v2_xml(xml_body, prefix, keys)
    truncated = parsed.truncated?
    next_token = parsed.next_continuation_token
    keys.sort!
    raise "Expected 1000 keys, got #{keys.size}" unless keys.size == 1_000 && truncated && next_token
    sink &+= keys.size.to_i64 + next_token.bytesize.to_i64
  end
end

raise "Unexpected sink" if sink == -1_i64
emit_report(BenchReport.new("object-store-s3", results), json_mode)
