# Standalone live MinIO S3 interoperability validation suite for `object-store-s3`.
#
# Run from `shards/object-store-s3`:
#   crystal run -Dexecution_context interop/validate.cr
#
# Optional environment overrides:
#   CONTAINER_CLI  - force `docker` or `container` (auto-detected by default)
#   MINIO_IMAGE    - container image (default: cgr.dev/chainguard/minio:latest)

require "digest/sha256"
require "http/client"
require "socket"
require "uri"
require "../src/object-store-s3"

MINIO_IMAGE = ENV["MINIO_IMAGE"]? || "cgr.dev/chainguard/minio:latest"
ACCESS_KEY  = "minioadmin"
SECRET_KEY  = "minioadmin"
REGION      = "us-east-1"

class ValidationRunner
  getter passed = 0
  getter failed = 0
  getter failures = [] of String

  def section(name : String, &) : Nil
    print "  [RUN ] #{name} ... "
    STDOUT.flush
    t0 = Time.instant
    begin
      yield
      elapsed_ms = (Time.instant - t0).total_milliseconds.round(1)
      @passed += 1
      puts "PASS (#{elapsed_ms}ms)"
    rescue ex
      elapsed_ms = (Time.instant - t0).total_milliseconds.round(1)
      @failed += 1
      msg = "#{name}: #{ex.class}: #{ex.message}"
      @failures << msg
      puts "FAIL (#{elapsed_ms}ms)"
      puts "         #{ex.class}: #{ex.message}"
      if bt = ex.backtrace?
        bt.first(6).each { |line| puts "           #{line}" }
      end
    end
    STDOUT.flush
  end

  def assert(cond : Bool, msg : String) : Nil
    raise "Assertion failed: #{msg}" unless cond
  end

  def assert_eq(actual, expected, msg : String = "") : Nil
    unless actual == expected
      prefix = msg.empty? ? "" : "#{msg}: "
      raise "Assertion failed: #{prefix}expected #{expected.inspect}, got #{actual.inspect}"
    end
  end
end

def run_cmd(cmd : String, args : Array(String)) : {Int32, String, String}
  out_io = IO::Memory.new
  err_io = IO::Memory.new
  status = Process.run(cmd, args, output: out_io, error: err_io)
  {status.exit_code, out_io.to_s, err_io.to_s}
end

def detect_container_cli : String
  if env_cli = ENV["CONTAINER_CLI"]?
    cli = env_cli.strip
    return cli unless cli.empty?
  end
  if Process.find_executable("docker")
    code, _, _ = run_cmd("docker", ["info"])
    return "docker" if code == 0
  end
  if Process.find_executable("container")
    code, _, _ = run_cmd("container", ["ls"])
    return "container" if code == 0
  end
  raise "No container CLI found (tried `docker` and `container`; set CONTAINER_CLI to override)"
end

def find_free_port : Int32
  server = TCPServer.new("127.0.0.1", 0)
  port = server.local_address.port
  server.close
  port
end

def wait_for_http_ok(url : String, timeout : Time::Span = 30.seconds) : Nil
  deadline = Time.instant + timeout
  last_err = "no response"
  uri = URI.parse(url)
  host = uri.host.not_nil!
  port = uri.port || (uri.scheme == "https" ? 443 : 80)
  path = uri.request_target

  while Time.instant < deadline
    client = HTTP::Client.new(host, port: port, tls: uri.scheme == "https")
    client.connect_timeout = 1.second
    client.read_timeout = 2.seconds
    begin
      resp = client.get(path)
      return if resp.status_code >= 200 && resp.status_code < 300
      last_err = "HTTP #{resp.status_code}: #{resp.body}"
    rescue ex
      last_err = "#{ex.class}: #{ex.message}"
    ensure
      client.close rescue nil
    end
    sleep(200.milliseconds)
  end
  raise "Timed out waiting for #{url} (last error: #{last_err})"
end

def sha256_hex(bytes : Bytes) : String
  Digest::SHA256.hexdigest(bytes)
end

def deterministic_bytes(size : Int32, seed : UInt64 = 0x9E3779B97F4A7C15_u64) : Bytes
  buf = Bytes.new(size)
  x = seed
  i = 0
  while i < size
    x ^= x >> 12
    x ^= x << 25
    x ^= x >> 27
    v = x &* 0x2545F4914F6CDD1D_u64
    8.times do |b|
      break if i >= size
      buf[i] = ((v >> (b * 8)) & 0xFF_u64).to_u8
      i += 1
    end
  end
  buf
end

def create_bucket(endpoint : String, bucket : String, region : String, access_key : String, secret_key : String) : Nil
  uri = URI.parse(endpoint)
  host = uri.host.not_nil!
  port = uri.port
  tls = uri.scheme == "https"
  default_port = tls ? 443 : 80
  host_header = (port && port != default_port) ? "#{host}:#{port}" : host

  headers = HTTP::Headers{"Host" => host_header}
  req = HTTP::Request.new("PUT", "/#{bucket}", headers)
  ObjectStore::S3SigV4.sign(
    request: req,
    region: region,
    access_key: access_key,
    secret_key: secret_key,
    service: "s3",
    encode_path: false,
  )

  client = HTTP::Client.new(host, port: port, tls: tls)
  begin
    resp = client.exec(req)
    unless resp.success? || resp.status_code == 409
      raise "Failed to create bucket #{bucket.inspect}: HTTP #{resp.status_code} #{resp.body}"
    end
  ensure
    client.close
  end
end

cli = detect_container_cli
port = find_free_port
endpoint = "http://127.0.0.1:#{port}"
bucket = "querious-s3-interop"
container_name = "querious-s3-interop-#{Process.pid}-#{Random.rand(100_000)}"
run_id = "run-#{Time.utc.to_unix_ms}-#{Random.rand(10_000)}"

puts "=== object-store-s3 Live MinIO Interop Validation ==="
puts "Container CLI : #{cli}"
puts "Image         : #{MINIO_IMAGE}"
puts "Endpoint      : #{endpoint}  Bucket: #{bucket}"
STDOUT.flush

run_cmd(cli, ["rm", "-f", container_name])
code, out_s, err_s = run_cmd(
  cli,
  [
    "run", "-d", "--rm",
    "--name", container_name,
    "-p", "127.0.0.1:#{port}:9000",
    "-e", "MINIO_ROOT_USER=#{ACCESS_KEY}",
    "-e", "MINIO_ROOT_PASSWORD=#{SECRET_KEY}",
    MINIO_IMAGE,
    "server", "/data",
  ],
)
unless code == 0
  STDERR.puts "Failed to start MinIO container via `#{cli}` (exit=#{code}): #{err_s} #{out_s}"
  exit 1
end

runner = ValidationRunner.new
store : ObjectStore::S3ObjectStore? = nil

begin
  wait_for_http_ok("#{endpoint}/minio/health/live", timeout: 30.seconds)
  create_bucket(endpoint, bucket, REGION, ACCESS_KEY, SECRET_KEY)

  s3 = ObjectStore::S3ObjectStore.new(
    bucket: bucket,
    region: REGION,
    access_key: ACCESS_KEY,
    secret_key: SECRET_KEY,
    endpoint: endpoint,
    path_style: true,
    multipart_threshold: 5_i64 * 1024 * 1024,
    multipart_part_size: 5_i64 * 1024 * 1024,
    multipart_concurrency: 4,
    range_chunk_size: 16 * 1024,
    range_max_cached_chunks: 4,
  )
  store = s3

  # 1. Basic PUT / GET / HEAD / exists? / get_if_exists / empty object / delete
  runner.section("1. PUT / GET / HEAD / exists? / get_if_exists / empty object") do
    key = "#{run_id}/crud/hello.bin"
    missing = "#{run_id}/crud/does-not-exist.bin"
    payload = "querious-minio-crud-payload-\x00\xFF\x01\x02".to_slice

    runner.assert(!s3.exists?(key), "key should not exist initially")
    runner.assert_eq(s3.get_if_exists(missing), nil, "get_if_exists miss")

    got_not_found = false
    begin
      s3.get(missing)
    rescue ObjectStore::NotFoundError
      got_not_found = true
    end
    runner.assert(got_not_found, "get on missing key should raise NotFoundError")

    s3.put(key, payload)
    runner.assert(s3.exists?(key), "key should exist after put")
    meta = s3.head(key)
    runner.assert_eq(meta.size, payload.size.to_i64, "head size")
    runner.assert(!meta.e_tag.nil?, "head returned ETag")
    runner.assert_eq(s3.head_size(key), payload.size.to_i64, "head_size")
    runner.assert_eq(s3.get(key), payload, "get exact bytes")
    runner.assert_eq(s3.get_if_exists(key), payload, "get_if_exists hit")

    empty_key = "#{run_id}/crud/empty.bin"
    s3.put(empty_key, Bytes.empty)
    runner.assert(s3.exists?(empty_key), "empty key exists")
    runner.assert_eq(s3.head_size(empty_key), 0_i64, "empty head_size")
    runner.assert_eq(s3.get(empty_key), Bytes.empty, "empty get")

    s3.delete(key)
    s3.delete(empty_key)
    s3.delete(missing) # idempotent 404
    runner.assert(!s3.exists?(key), "key deleted")
    runner.assert_eq(s3.get_if_exists(key), nil, "get_if_exists after delete")
  end

  # 2. get_range & RangeReadIO (128 KiB SHA-256, random seeks, LRU cache hits, 416)
  runner.section("2. get_range & RangeReadIO (128 KiB binary object & SHA-256)") do
    key = "#{run_id}/range/blob-128k.bin"
    size = 128 * 1024
    payload = deterministic_bytes(size, 0x123456789ABCDEF0_u64)
    expected_sha = sha256_hex(payload)
    s3.put(key, payload)

    runner.assert_eq(s3.get_range(key, 0_i64, 0_i64), Bytes.empty, "zero length range")
    runner.assert_eq(s3.get_range(key, 0_i64, 17_i64), payload[0, 17], "head range")
    runner.assert_eq(s3.get_range(key, 40_000_i64, 12_345_i64), payload[40_000, 12_345], "middle range")
    runner.assert_eq(s3.get_range(key, (size - 4096).to_i64, 4096_i64), payload[size - 4096, 4096], "exact tail range")
    runner.assert_eq(s3.get_range(key, (size - 100).to_i64, 500_i64), payload[size - 100, 100], "clamped tail range")
    runner.assert_eq(s3.get_range(key, (size + 100).to_i64, 64_i64), Bytes.empty, "past-EOF 416 range")
    runner.assert_eq(s3.head_size(key), size.to_i64, "head_size immediately after 416")

    s3.open_read(key) do |io|
      rio = io.as(ObjectStore::RangeReadIO)
      runner.assert_eq(rio.size, size.to_i64, "RangeReadIO size")

      rio.seek(-256, IO::Seek::End)
      tail_buf = Bytes.new(256)
      rio.read_fully(tail_buf)
      runner.assert_eq(tail_buf, payload[size - 256, 256], "RangeReadIO tail seek")

      rio.seek(33_333, IO::Seek::Set)
      mid_buf = Bytes.new(7_777)
      rio.read_fully(mid_buf)
      runner.assert_eq(mid_buf, payload[33_333, 7_777], "RangeReadIO middle seek")

      rio.seek(-7_777, IO::Seek::Current)
      mid_buf2 = Bytes.new(7_777)
      rio.read_fully(mid_buf2)
      runner.assert_eq(mid_buf2, mid_buf, "RangeReadIO current seek (cache hit)")
      runner.assert(rio.cache_hit_count > 0, "RangeReadIO should have LRU cache hits")

      rio.rewind
      full_out = IO::Memory.new(size)
      chunk = Bytes.new(4096)
      while (n = rio.read(chunk)) > 0
        full_out.write(chunk[0, n])
      end
      runner.assert_eq(full_out.size, size, "RangeReadIO full stream size")
      runner.assert_eq(sha256_hex(full_out.to_slice), expected_sha, "RangeReadIO full stream SHA-256")
    end

    s3.delete(key)
  end

  # 3. SigV4 special paths, paginated list (max_keys=4) & list_with_delimiter
  runner.section("3. SigV4 special paths, paginated list & list_with_delimiter") do
    special_keys = [
      "#{run_id}/special/year=2026/month=12/part-0001.vortex",
      "#{run_id}/special/foo bar+baz:1.parquet",
      "#{run_id}/special/a~b (1) & c+d:2=3.parquet",
      "#{run_id}/special/café/日本語.parquet",
    ]
    special_keys.each_with_index do |k, idx|
      data = "special-#{idx}-#{k}".to_slice
      s3.put(k, data)
      runner.assert_eq(s3.get(k), data, "special key roundtrip #{k}")
    end
    runner.assert_eq(s3.list("#{run_id}/special/year=2026/"), [special_keys[0]], "list with '=' prefix")
    runner.assert_eq(s3.list("#{run_id}/special/foo bar+baz"), [special_keys[1]], "list with space and '+' prefix")
    runner.assert_eq(s3.delete_many(special_keys), special_keys.size, "delete_many special keys")

    # Paginated list with max_keys=4 across 12 objects (3 real MinIO ContinuationToken pages)
    pag_prefix = "#{run_id}/pag/year=2026/"
    pag_keys = (1..12).map { |i| "#{pag_prefix}part-#{i.to_s.rjust(4, '0')}.bin" }
    pag_keys.each { |k| s3.put(k, k.to_slice) }
    runner.assert_eq(s3.list(pag_prefix, max_keys: 4), pag_keys, "paginated list max_keys=4")
    runner.assert_eq(s3.delete_many(pag_keys), 12, "delete_many paginated keys")

    # list_with_delimiter
    tree_prefix = "#{run_id}/tree/"
    tree_keys = [
      "#{tree_prefix}root1.txt",
      "#{tree_prefix}root2.txt",
      "#{tree_prefix}subA/a1.txt",
      "#{tree_prefix}subA/a2.txt",
      "#{tree_prefix}subB/b1.txt",
    ]
    tree_keys.each { |k| s3.put(k, k.to_slice) }

    delim = s3.list_with_delimiter(tree_prefix)
    runner.assert_eq(delim.objects.map(&.path), ["#{tree_prefix}root1.txt", "#{tree_prefix}root2.txt"], "list_with_delimiter objects")
    runner.assert_eq(delim.common_prefixes, ["#{tree_prefix}subA/", "#{tree_prefix}subB/"], "list_with_delimiter common_prefixes")
    runner.assert_eq(s3.delete_many(tree_keys), tree_keys.size, "delete_many tree keys")
  end

  # 4. Conditional writes: put_opts(PutMode::Create) & PutMode.update(etag) + put_if_absent
  runner.section("4. put_opts(PutMode::Create) & PutMode.update(etag) + put_if_absent") do
    key = "#{run_id}/cas/key.json"
    v1 = %({"v":1}).to_slice
    v2 = %({"v":2}).to_slice
    v3 = %({"v":3}).to_slice

    m1 = s3.put_opts(key, v1, ObjectStore::PutMode::Create)
    etag1 = m1.e_tag.not_nil!
    runner.assert_eq(m1.size, v1.size.to_i64, "put_opts Create size")
    runner.assert_eq(s3.get(key), v1, "value after Create")

    got_create_fail = false
    begin
      s3.put_opts(key, v2, ObjectStore::PutMode::Create)
    rescue ObjectStore::PreconditionFailedError
      got_create_fail = true
    end
    runner.assert(got_create_fail, "duplicate put_opts(PutMode::Create) must raise PreconditionFailedError")
    runner.assert_eq(s3.put_if_absent(key, v2), false, "put_if_absent returns false on existing key")
    runner.assert_eq(s3.get(key), v1, "original value preserved after 412")

    # Conditional Update with matching ETag
    m2 = s3.put_opts(key, v2, ObjectStore::PutMode.update(etag1))
    etag2 = m2.e_tag.not_nil!
    runner.assert_eq(s3.get(key), v2, "put_opts(PutMode.update(etag1)) updated object")
    runner.assert(etag2 != etag1, "ETag changed after conditional update")

    # Conditional Update with stale ETag must fail
    got_stale_fail = false
    begin
      s3.put_opts(key, v3, ObjectStore::PutMode.update(etag1))
    rescue ObjectStore::PreconditionFailedError
      got_stale_fail = true
    end
    runner.assert(got_stale_fail, "stale put_opts(PutMode.update(etag1)) must raise PreconditionFailedError")
    runner.assert_eq(s3.get(key), v2, "v2 preserved after stale ETag update")

    s3.delete(key)
  end

  # 5. Multipart upload & streaming open_write (6 MiB > 5 MiB part) + abort
  runner.section("5. Multipart upload, streaming open_write (6 MiB) & abort") do
    size_6m = 6 * 1024 * 1024
    payload = deterministic_bytes(size_6m, 0xCAFEBABE11223344_u64)
    expected_sha = sha256_hex(payload)

    # Parallel multipart via put()
    put_key = "#{run_id}/multipart/parallel-6m.bin"
    s3.put(put_key, payload)
    runner.assert_eq(s3.head_size(put_key), size_6m.to_i64, "parallel multipart head_size")
    runner.assert_eq(sha256_hex(s3.get(put_key)), expected_sha, "parallel multipart SHA-256")

    # Streaming MultipartWriter via open_write()
    stream_key = "#{run_id}/multipart/stream-6m.bin"
    chunk_sizes = [65_536, 333_333, 1_048_576, 262_144]
    s3.open_write(stream_key) do |w|
      offset = 0
      ci = 0
      while offset < size_6m
        len = Math.min(chunk_sizes[ci % chunk_sizes.size], size_6m - offset)
        w.write(payload[offset, len])
        offset += len
        runner.assert_eq(w.pos, offset.to_i64, "MultipartWriter#pos at offset #{offset}")
        ci += 1
      end
    end
    runner.assert_eq(s3.head_size(stream_key), size_6m.to_i64, "streaming multipart head_size")
    runner.assert_eq(sha256_hex(s3.get(stream_key)), expected_sha, "streaming multipart SHA-256")

    # Abort on exception must leave no object
    abort_key = "#{run_id}/multipart/aborted.bin"
    raised = false
    begin
      s3.open_write(abort_key) do |w|
        w.write(payload)
        raise "simulated writer failure"
      end
    rescue ex
      raised = true if ex.message.try(&.includes?("simulated writer failure"))
    end
    runner.assert(raised, "simulated writer exception propagated")
    runner.assert(!s3.exists?(abort_key), "aborted multipart object must not exist")

    s3.delete_many([put_key, stream_key])
  end

  # 6. copy, delete & batch delete_many
  runner.section("6. copy, delete & batch delete_many") do
    src = "#{run_id}/copy/src.bin"
    dst = "#{run_id}/copy/dst.bin"
    data = "copy-and-delete-many-payload".to_slice

    s3.put(src, data)
    s3.copy(src, dst)
    runner.assert_eq(s3.get(dst), data, "copy exact bytes")

    batch_keys = (1..8).map { |i| "#{run_id}/batch_del/year=2026/obj-#{i}.bin" }
    batch_keys << "#{run_id}/batch_del/xml&amp'quote.bin"
    batch_keys << "#{run_id}/batch_del/space name+plus.bin"
    batch_keys.each_with_index { |k, i| s3.put(k, "del-#{i}".to_slice) }

    s3.delete(src)
    runner.assert(!s3.exists?(src), "deleted src no longer exists")
    deleted = s3.delete_many(batch_keys + [dst])
    runner.assert_eq(deleted, batch_keys.size + 1, "delete_many count")
    runner.assert_eq(s3.list("#{run_id}/"), [] of String, "prefix empty after cleanup")
  end
ensure
  store.try(&.close)
  run_cmd(cli, ["rm", "-f", container_name])
end

puts "=== Summary: #{runner.passed} passed, #{runner.failed} failed ==="
unless runner.failures.empty?
  runner.failures.each { |f| puts "  FAIL: #{f}" }
end
exit(runner.failed == 0 ? 0 : 1)
