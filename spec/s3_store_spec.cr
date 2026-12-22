require "./spec_helper"
require "awscr-signer"
require "base64"
require "digest/md5"
require "digest/sha256"
require "http/server"
require "openssl/hmac"
require "uri"
require "xml"

private class MockHttpServer
  getter endpoint : String
  getter port : Int32
  @server : HTTP::Server
  @done : Channel(Nil)

  def initialize(&handler : HTTP::Server::Context ->)
    @server = HTTP::Server.new(&handler)
    addr = @server.bind_tcp("127.0.0.1", 0)
    @port = addr.port
    @endpoint = "http://127.0.0.1:#{@port}"
    @done = Channel(Nil).new(1)
    spawn do
      begin
        @server.listen
      rescue IO::Error
      ensure
        @done.send(nil)
      end
    end
  end

  def close : Nil
    @server.close
    @done.receive
  end
end

# Independently computes the AWS SigV4 signature from an incoming HTTP::Request
# using AWS S3's exact canonicalization rules (single-encoded URI path).
private def verify_s3_sigv4(
  req : HTTP::Request,
  body : Bytes,
  secret_key : String,
  region : String,
  service : String = "s3",
) : Bool
  auth = req.headers["Authorization"]? || return false
  amz_date = req.headers["X-Amz-Date"]? || return false
  return false unless auth =~ /Credential=[^\/]+\/(\d{8})\/([^\/]+)\/([^\/]+)\/aws4_request,\s*SignedHeaders=([^,]+),\s*Signature=([0-9a-f]{64})/

  ymd = $1
  signed_headers = $4.split(";")
  expected_sig = $5

  raw_path = req.resource.split("?", 2)[0]
  qs = req.query_params.to_h.to_a.sort.map do |k, v|
    "#{URI.encode_www_form(k, space_to_plus: false)}=#{URI.encode_www_form(v, space_to_plus: false)}"
  end.join("&")

  canon_headers = String.build do |io|
    signed_headers.each do |h|
      val = req.headers[h]? || ""
      io << h.downcase << ":" << val.strip << "\n"
    end
  end

  payload_hash = req.headers["X-Amz-Content-Sha256"]? || Digest::SHA256.hexdigest(body)
  canon_request = [
    req.method,
    raw_path,
    qs,
    canon_headers,
    signed_headers.join(";"),
    payload_hash,
  ].join("\n")

  scope = "#{ymd}/#{region}/#{service}/aws4_request"
  string_to_sign = [
    "AWS4-HMAC-SHA256",
    amz_date,
    scope,
    Digest::SHA256.hexdigest(canon_request),
  ].join("\n")

  k_date = OpenSSL::HMAC.digest(:sha256, "AWS4#{secret_key}", ymd)
  k_region = OpenSSL::HMAC.digest(:sha256, k_date, region)
  k_service = OpenSSL::HMAC.digest(:sha256, k_region, service)
  k_signing = OpenSSL::HMAC.digest(:sha256, k_service, "aws4_request")
  actual_sig = OpenSSL::HMAC.hexdigest(:sha256, k_signing, string_to_sign)

  actual_sig == expected_sig
end

describe ObjectStore::S3ObjectStore do
  it "signs requests with AWS4-HMAC-SHA256 and supports CRUD, head_size, get_range, and ListObjectsV2" do
    bucket_name = "querious-test-bucket"
    objects = {} of String => Bytes
    captured_headers = [] of HTTP::Headers

    mock = MockHttpServer.new do |ctx|
      captured_headers << ctx.request.headers.dup

      auth = ctx.request.headers["Authorization"]?
      amz_date = ctx.request.headers["X-Amz-Date"]?
      amz_sha = ctx.request.headers["X-Amz-Content-Sha256"]?
      unless auth && auth.starts_with?("AWS4-HMAC-SHA256 ") && amz_date && amz_sha
        ctx.response.status_code = 403
        ctx.response.print("Missing SigV4 headers")
        next
      end

      path = ctx.request.path
      prefix_path = "/#{bucket_name}"
      unless path == prefix_path || path.starts_with?("#{prefix_path}/")
        ctx.response.status_code = 404
        ctx.response.print("Unknown bucket")
        next
      end

      key = path == prefix_path ? "" : URI.decode(path[(prefix_path.size + 1)..])

      case ctx.request.method
      when "PUT"
        body = ctx.request.body.try(&.getb_to_end) || Bytes.empty
        objects[key] = body
        ctx.response.status_code = 200
      when "HEAD"
        if data = objects[key]?
          ctx.response.headers["Content-Length"] = data.size.to_s
          ctx.response.status_code = 200
        else
          ctx.response.status_code = 404
        end
      when "GET"
        if key.empty? && ctx.request.query_params["list-type"]? == "2"
          list_prefix = ctx.request.query_params["prefix"]? || ""
          matched = objects.keys.select(&.starts_with?(list_prefix)).sort!
          xml = String.build do |io|
            io << %(<?xml version="1.0" encoding="UTF-8"?>)
            io << %(<ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">)
            io << %(<Name>#{bucket_name}</Name>)
            io << %(<Prefix>#{list_prefix}</Prefix>)
            io << %(<KeyCount>#{matched.size}</KeyCount>)
            io << %(<IsTruncated>false</IsTruncated>)
            matched.each do |k|
              io << %(<Contents><Key>#{k}</Key><Size>#{objects[k].size}</Size></Contents>)
            end
            io << %(</ListBucketResult>)
          end
          ctx.response.headers["Content-Type"] = "application/xml"
          ctx.response.status_code = 200
          ctx.response.print(xml)
        elsif data = objects[key]?
          if range = ctx.request.headers["Range"]?
            if range =~ /\Abytes=(\d+)-(\d+)\z/
              s = $1.to_i
              e = Math.min($2.to_i, data.size - 1)
              if s >= data.size
                ctx.response.status_code = 416
              else
                ctx.response.status_code = 206
                ctx.response.headers["Content-Range"] = "bytes #{s}-#{e}/#{data.size}"
                ctx.response.write(data[s..e])
              end
            end
          else
            ctx.response.status_code = 200
            ctx.response.write(data)
          end
        else
          ctx.response.status_code = 404
        end
      when "DELETE"
        objects.delete(key)
        ctx.response.status_code = 204
      else
        ctx.response.status_code = 405
      end
    end

    begin
      s3 = ObjectStore::S3ObjectStore.new(
        bucket: bucket_name,
        region: "us-east-1",
        access_key: "AKIAIOSFODNN7EXAMPLE",
        secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
        session_token: "test-session-token",
        endpoint: mock.endpoint,
        path_style: true,
      )
      begin
        s3.exists?("logs/a.txt").should be_false
        s3.put("logs/a.txt", "alpha-beta-gamma".to_slice)
        s3.put("logs/b.txt", "delta-epsilon".to_slice)
        s3.put("other/c.txt", "zeta".to_slice)

        s3.exists?("logs/a.txt").should be_true
        s3.head_size("logs/a.txt").should eq(16_i64)
        String.new(s3.get("logs/a.txt")).should eq("alpha-beta-gamma")
        String.new(s3.get_range("logs/a.txt", 6_i64, 4_i64)).should eq("beta")
        s3.list("logs/").should eq(["logs/a.txt", "logs/b.txt"])
        s3.list.should eq(["logs/a.txt", "logs/b.txt", "other/c.txt"])

        binary_payload = Bytes.new(256) { |i| i.to_u8 }
        s3.put("warehouse/blob.bin", binary_payload)
        s3.exists?("warehouse/blob.bin").should be_true
        s3.head_size("warehouse/blob.bin").should eq(256_i64)
        s3.get("warehouse/blob.bin").should eq(binary_payload)
        s3.get_range("warehouse/blob.bin", 10_i64, 8_i64).should eq(binary_payload[10, 8])
        s3.get_range("warehouse/blob.bin", 0_i64, 0_i64).should eq(Bytes.empty)

        s3.delete("logs/b.txt")
        s3.exists?("logs/b.txt").should be_false
        s3.list("logs/").should eq(["logs/a.txt"])

        captured_headers.should_not be_empty
        captured_headers.each do |hdrs|
          auth = hdrs["Authorization"]
          auth.should start_with("AWS4-HMAC-SHA256 ")
          auth.should contain("Credential=AKIAIOSFODNN7EXAMPLE/")
          auth.should contain("/us-east-1/s3/aws4_request")
          auth.should contain("SignedHeaders=")
          auth.should contain("Signature=")
          hdrs["X-Amz-Date"].should match(/\A\d{8}T\d{6}Z\z/)
          hdrs["X-Amz-Content-Sha256"].size.should eq(64)
          hdrs["X-Amz-Security-Token"].should eq("test-session-token")
        end
      ensure
        s3.close
      end
    ensure
      mock.close
    end
  end

  it "streams open_read / open_read_io via RangeReadIO without downloading whole objects" do
    bucket_name = "querious-range-bucket"
    payload = Bytes.new(128 * 1024) { |i| ((i * 17 + 3) & 0xFF).to_u8 }
    "PAR1".to_slice.copy_to(payload[0, 4])
    "COL_CHUNK_DATA!!".to_slice.copy_to(payload[40_000, 16])
    "FOOTER_BYTES_END".to_slice.copy_to(payload[payload.size - 16, 16])

    objects = {"warehouse/huge.parquet" => payload}
    full_get_count = 0
    range_get_count = 0
    head_count = 0

    mock = MockHttpServer.new do |ctx|
      key = URI.decode(ctx.request.path.lchop("/#{bucket_name}/"))
      case ctx.request.method
      when "HEAD"
        head_count += 1
        if data = objects[key]?
          ctx.response.headers["Content-Length"] = data.size.to_s
          ctx.response.status_code = 200
        else
          ctx.response.status_code = 404
        end
      when "GET"
        if data = objects[key]?
          if range = ctx.request.headers["Range"]?
            range_get_count += 1
            if range =~ /\Abytes=(\d+)-(\d+)\z/
              s = $1.to_i
              e = Math.min($2.to_i, data.size - 1)
              ctx.response.status_code = 206
              ctx.response.headers["Content-Range"] = "bytes #{s}-#{e}/#{data.size}"
              ctx.response.write(data[s..e])
            end
          else
            full_get_count += 1
            ctx.response.status_code = 200
            ctx.response.write(data)
          end
        else
          ctx.response.status_code = 404
        end
      else
        ctx.response.status_code = 405
      end
    end

    begin
      s3 = ObjectStore::S3ObjectStore.new(
        bucket: bucket_name,
        region: "us-east-1",
        access_key: "AKIA_RANGE",
        secret_key: "SECRET_RANGE",
        endpoint: mock.endpoint,
        range_chunk_size: 16 * 1024,
        range_max_cached_chunks: 4,
      )
      begin
        s3.open_read("warehouse/huge.parquet") do |io|
          io.should be_a(ObjectStore::RangeReadIO)
          rio = io.as(ObjectStore::RangeReadIO)

          # Seek to footer at end of 128 KiB file
          rio.seek(-16, IO::Seek::End)
          footer = Bytes.new(16)
          rio.read_fully(footer)
          String.new(footer).should eq("FOOTER_BYTES_END")

          # Re-read within tail chunk -> cache hit, no extra HTTP range GET
          range_before = range_get_count
          rio.seek(-8, IO::Seek::End)
          tail8 = Bytes.new(8)
          rio.read_fully(tail8)
          String.new(tail8).should eq("YTES_END")
          range_get_count.should eq(range_before)

          # Seek to middle projected column chunk
          rio.seek(40_000, IO::Seek::Set)
          col = Bytes.new(16)
          rio.read_fully(col)
          String.new(col).should eq("COL_CHUNK_DATA!!")
        end

        head_count.should eq(1)
        full_get_count.should eq(0)
        range_get_count.should eq(2) # 1 tail chunk + 1 middle chunk
      ensure
        s3.close
      end
    ensure
      mock.close
    end
  end

  it "reuses keep-alive HTTP::Client connections via S3ConnectionPool and discards on Connection: close" do
    bucket_name = "pool-bucket"
    objects = {} of String => Bytes
    force_close_next = false

    mock = MockHttpServer.new do |ctx|
      key = URI.decode(ctx.request.path.lchop("/#{bucket_name}/"))
      if force_close_next
        ctx.response.headers["Connection"] = "close"
        force_close_next = false
      end

      case ctx.request.method
      when "PUT"
        objects[key] = ctx.request.body.try(&.getb_to_end) || Bytes.empty
        ctx.response.status_code = 200
      when "HEAD"
        if data = objects[key]?
          ctx.response.headers["Content-Length"] = data.size.to_s
          ctx.response.status_code = 200
        else
          ctx.response.status_code = 404
        end
      when "GET"
        if data = objects[key]?
          ctx.response.status_code = 200
          ctx.response.write(data)
        else
          ctx.response.status_code = 404
        end
      when "DELETE"
        objects.delete(key)
        ctx.response.status_code = 204
      end
    end

    begin
      s3 = ObjectStore::S3ObjectStore.new(
        bucket: bucket_name,
        region: "us-east-1",
        access_key: "AKIA_POOL",
        secret_key: "SECRET_POOL",
        endpoint: mock.endpoint,
        max_pool_size: 4,
      )
      begin
        # 6 sequential operations should reuse 1 single keep-alive HTTP::Client
        s3.put("k1", "val1".to_slice)
        s3.put("k2", "val2".to_slice)
        s3.head_size("k1").should eq(4_i64)
        String.new(s3.get("k1")).should eq("val1")
        String.new(s3.get("k2")).should eq("val2")
        s3.delete("k2")

        s3.connection_pool.created_count.should eq(1_i64)
        s3.connection_pool.idle_size.should eq(1)

        # When server sends Connection: close, client is discarded instead of returned
        force_close_next = true
        String.new(s3.get("k1")).should eq("val1")
        s3.connection_pool.idle_size.should eq(0)

        # Next call opens a fresh client
        String.new(s3.get("k1")).should eq("val1")
        s3.connection_pool.created_count.should eq(2_i64)
        s3.connection_pool.idle_size.should eq(1)

        s3.close
        s3.connection_pool.idle_size.should eq(0)
      ensure
        s3.close
      end
    ensure
      mock.close
    end
  end

  it "retries transient 503/429/500 responses with backoff and does not retry 404/412" do
    bucket_name = "retry-bucket"
    objects = {} of String => Bytes
    put_attempts = 0
    get_attempts = 0
    missing_attempts = 0

    mock = MockHttpServer.new do |ctx|
      key = URI.decode(ctx.request.path.lchop("/#{bucket_name}/"))
      case ctx.request.method
      when "PUT"
        put_attempts += 1
        body = ctx.request.body.try(&.getb_to_end) || Bytes.empty
        if put_attempts == 1
          ctx.response.status_code = 503
          ctx.response.print("<Error><Code>SlowDown</Code></Error>")
        elsif put_attempts == 2
          ctx.response.status_code = 429
          ctx.response.print("<Error><Code>TooManyRequests</Code></Error>")
        else
          objects[key] = body
          ctx.response.status_code = 200
        end
      when "GET"
        if key == "missing.txt"
          missing_attempts += 1
          ctx.response.status_code = 404
          ctx.response.print("NoSuchKey")
        elsif key == "always-503.txt"
          ctx.response.status_code = 503
          ctx.response.print("SlowDown")
        else
          get_attempts += 1
          if get_attempts <= 2
            ctx.response.status_code = 500
            ctx.response.print("<Error><Code>InternalError</Code></Error>")
          elsif data = objects[key]?
            ctx.response.status_code = 200
            ctx.response.write(data)
          else
            ctx.response.status_code = 404
          end
        end
      end
    end

    begin
      s3 = ObjectStore::S3ObjectStore.new(
        bucket: bucket_name,
        region: "us-east-1",
        access_key: "AKIA_RETRY",
        secret_key: "SECRET_RETRY",
        endpoint: mock.endpoint,
        max_retries: 3,
        base_backoff_ms: 5,
      )
      begin
        # PUT with payload succeeds after 503 + 429 retries, body preserved intact
        s3.put("retry.bin", "durable-payload-123".to_slice)
        put_attempts.should eq(3)

        # GET succeeds after two 500 InternalErrors
        String.new(s3.get("retry.bin")).should eq("durable-payload-123")
        get_attempts.should eq(3)

        # 404 is NOT retried
        expect_raises(ObjectStore::Error, /404/) { s3.get("missing.txt") }
        missing_attempts.should eq(1)

        # Exhausted retries raise ObjectStore::Error with 503
        expect_raises(ObjectStore::Error, /503/) { s3.get("always-503.txt") }
      ensure
        s3.close
      end
    ensure
      mock.close
    end
  end

  it "supports automatic Multipart Upload, streaming MultipartWriter, and AbortMultipartUpload on error" do
    bucket_name = "mp-bucket"
    objects = {} of String => Bytes
    uploads = {} of String => {String, Hash(Int32, {Bytes, String})}
    aborted_uploads = [] of String
    upload_seq = 0
    fail_part_number : Int32? = nil

    mock = MockHttpServer.new do |ctx|
      key = URI.decode(ctx.request.path.lchop("/#{bucket_name}/"))
      qp = ctx.request.query_params

      case ctx.request.method
      when "POST"
        if qp.has_key?("uploads")
          upload_seq += 1
          uid = "upload-#{upload_seq}"
          uploads[uid] = {key, {} of Int32 => {Bytes, String}}
          ctx.response.headers["Content-Type"] = "application/xml"
          ctx.response.status_code = 200
          ctx.response.print(%(<InitiateMultipartUploadResult><Bucket>#{bucket_name}</Bucket><Key>#{key}</Key><UploadId>#{uid}</UploadId></InitiateMultipartUploadResult>))
        elsif uid = qp["uploadId"]?
          body_str = ctx.request.body.try(&.gets_to_end) || ""
          entry = uploads.delete(uid)
          unless entry
            ctx.response.status_code = 404
            next
          end
          target_key, parts_map = entry
          doc = XML.parse(body_str)
          assembled = IO::Memory.new
          doc.xpath_nodes("//*[local-name()='Part']").each do |pnode|
            pnum = pnode.xpath_node("*[local-name()='PartNumber']").not_nil!.content.to_i
            etag = pnode.xpath_node("*[local-name()='ETag']").not_nil!.content
            part_bytes, expected_etag = parts_map[pnum]
            etag.should eq(expected_etag)
            assembled.write(part_bytes)
          end
          objects[target_key] = assembled.to_slice.dup
          ctx.response.headers["Content-Type"] = "application/xml"
          ctx.response.status_code = 200
          ctx.response.print(%(<CompleteMultipartUploadResult><Bucket>#{bucket_name}</Bucket><Key>#{target_key}</Key><ETag>"complete-#{uid}"</ETag></CompleteMultipartUploadResult>))
        else
          ctx.response.status_code = 400
        end
      when "PUT"
        body = ctx.request.body.try(&.getb_to_end) || Bytes.empty
        if (uid = qp["uploadId"]?) && (pnum_str = qp["partNumber"]?)
          pnum = pnum_str.to_i
          if fail_part_number == pnum
            ctx.response.status_code = 400
            ctx.response.print("Simulated part upload failure")
            next
          end
          etag = %("#{Digest::MD5.hexdigest(body)}")
          uploads[uid][1][pnum] = {body, etag}
          ctx.response.headers["ETag"] = etag
          ctx.response.status_code = 200
        else
          objects[key] = body
          ctx.response.status_code = 200
        end
      when "DELETE"
        if uid = qp["uploadId"]?
          uploads.delete(uid)
          aborted_uploads << uid
          ctx.response.status_code = 204
        else
          objects.delete(key)
          ctx.response.status_code = 204
        end
      when "GET"
        if data = objects[key]?
          ctx.response.status_code = 200
          ctx.response.write(data)
        else
          ctx.response.status_code = 404
        end
      end
    end

    begin
      s3 = ObjectStore::S3ObjectStore.new(
        bucket: bucket_name,
        region: "us-east-1",
        access_key: "AKIA_MP",
        secret_key: "SECRET_MP",
        endpoint: mock.endpoint,
        multipart_threshold: 16_i64 * 1024,
        multipart_part_size: 6_i64 * 1024,
        max_retries: 0,
      )
      begin
        # 1. Automatic multipart upload on put() when payload >= multipart_threshold (20 KiB -> 4 parts)
        big_payload = Bytes.new(20 * 1024) { |i| ((i * 13 + 5) & 0xFF).to_u8 }
        s3.put("big/object.bin", big_payload)
        upload_seq.should eq(1)
        s3.get("big/object.bin").should eq(big_payload)

        # 2. Streaming MultipartWriter across multiple writes
        stream_expected = IO::Memory.new
        s3.open_multipart_write("stream/file.bin", part_size: 4_i64 * 1024) do |writer|
          5.times do |i|
            chunk = Bytes.new(3000) { |j| ((i * 37 + j) & 0xFF).to_u8 }
            writer.write(chunk)
            stream_expected.write(chunk)
          end
          writer.parts_uploaded.should eq(3) # 15,000 bytes -> 3 x 4096 flushed, 2712 buffered
        end
        upload_seq.should eq(2)
        s3.get("stream/file.bin").should eq(stream_expected.to_slice)

        # 3. AbortMultipartUpload on mid-upload failure
        fail_part_number = 2
        expect_raises(ObjectStore::Error, /part=2/) do
          s3.put("failed/object.bin", big_payload)
        end
        fail_part_number = nil
        aborted_uploads.should eq(["upload-3"])
        objects.has_key?("failed/object.bin").should be_false

        # 4. open_write spills small -> single PUT, large -> multipart upload
        seq_before = upload_seq
        s3.open_write("small/via_open_write.txt") { |io| io.write("tiny".to_slice) }
        upload_seq.should eq(seq_before) # stayed single PUT
        String.new(s3.get("small/via_open_write.txt")).should eq("tiny")

        s3.open_write("large/via_open_write.bin") { |io| io.write(big_payload) }
        upload_seq.should eq(seq_before + 1) # spilled to multipart
        s3.get("large/via_open_write.bin").should eq(big_payload)
      ensure
        s3.close
      end
    ensure
      mock.close
    end
  end

  it "supports atomic conditional PUT (put_if_absent) with If-None-Match: * handling 412 and 409" do
    bucket_name = "cas-bucket"
    objects = {} of String => Bytes
    observed_if_none_match = [] of String?
    conflict_status = 412
    put_calls = 0

    mock = MockHttpServer.new do |ctx|
      key = URI.decode(ctx.request.path.lchop("/#{bucket_name}/"))
      case ctx.request.method
      when "PUT"
        put_calls += 1
        inm = ctx.request.headers["If-None-Match"]?
        observed_if_none_match << inm
        body = ctx.request.body.try(&.getb_to_end) || Bytes.empty
        if inm == "*" && objects.has_key?(key)
          ctx.response.status_code = conflict_status
          ctx.response.print("<Error><Code>PreconditionFailed</Code></Error>")
        else
          objects[key] = body
          ctx.response.status_code = 200
        end
      when "GET"
        if data = objects[key]?
          ctx.response.status_code = 200
          ctx.response.write(data)
        else
          ctx.response.status_code = 404
        end
      end
    end

    begin
      s3 = ObjectStore::S3ObjectStore.new(
        bucket: bucket_name,
        region: "us-east-1",
        access_key: "AKIA_CAS",
        secret_key: "SECRET_CAS",
        endpoint: mock.endpoint,
        max_retries: 3,
        base_backoff_ms: 5,
      )
      begin
        # First create succeeds
        s3.put_if_absent("manifests/00001.json", %({"epoch":1}).to_slice).should be_true
        # Second returns false on 412 without retrying
        calls_before = put_calls
        s3.put_if_absent("manifests/00001.json", %({"epoch":2}).to_slice).should be_false
        put_calls.should eq(calls_before + 1)
        String.new(s3.get("manifests/00001.json")).should eq(%({"epoch":1}))

        # Also handles 409 Conflict (returned by S3 on concurrent conditional PUT race)
        conflict_status = 409
        calls_before = put_calls
        s3.put_if_absent("manifests/00001.json", %({"epoch":3}).to_slice).should be_false
        put_calls.should eq(calls_before + 1)

        observed_if_none_match.should eq(["*", "*", "*"])
      ensure
        s3.close
      end
    ensure
      mock.close
    end
  end

  it "supports batch delete_many via POST /?delete with Content-MD5 and 1000-key chunking" do
    bucket_name = "batch-del-bucket"
    objects = {} of String => Bytes
    batch_requests = [] of {Int32, String}

    mock = MockHttpServer.new do |ctx|
      path = ctx.request.path
      qp = ctx.request.query_params
      if ctx.request.method == "POST" && path == "/#{bucket_name}" && qp.has_key?("delete")
        body_bytes = ctx.request.body.try(&.getb_to_end) || Bytes.empty
        expected_md5 = Base64.strict_encode(Digest::MD5.digest(body_bytes))
        actual_md5 = ctx.request.headers["Content-MD5"]?
        unless actual_md5 == expected_md5
          ctx.response.status_code = 400
          ctx.response.print("InvalidDigest")
          next
        end

        doc = XML.parse(String.new(body_bytes))
        keys = doc.xpath_nodes("//*[local-name()='Key']").map(&.content)
        batch_requests << {keys.size, actual_md5.not_nil!}
        keys.each { |k| objects.delete(k) }

        resp_xml = String.build do |io|
          io << %(<?xml version="1.0" encoding="UTF-8"?>)
          io << %(<DeleteResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">)
          keys.each do |k|
            escaped = k.gsub("&", "&amp;").gsub("<", "&lt;").gsub(">", "&gt;")
            io << %(<Deleted><Key>#{escaped}</Key></Deleted>)
          end
          io << %(</DeleteResult>)
        end
        ctx.response.headers["Content-Type"] = "application/xml"
        ctx.response.status_code = 200
        ctx.response.print(resp_xml)
      elsif ctx.request.method == "PUT"
        key = URI.decode(path.lchop("/#{bucket_name}/"))
        objects[key] = ctx.request.body.try(&.getb_to_end) || Bytes.empty
        ctx.response.status_code = 200
      end
    end

    begin
      s3 = ObjectStore::S3ObjectStore.new(
        bucket: bucket_name,
        region: "us-east-1",
        access_key: "AKIA_DEL",
        secret_key: "SECRET_DEL",
        endpoint: mock.endpoint,
      )
      begin
        # Empty delete_many is a no-op
        s3.delete_many([] of String).should eq(0)
        batch_requests.should be_empty

        # Special XML characters & Hive keys
        special_keys = ["a.txt", "b&c<d>.txt", "year=2026/month=12/part.parquet"]
        special_keys.each { |k| s3.put(k, "x".to_slice) }
        s3.delete_many(special_keys).should eq(3)
        objects.should be_empty
        batch_requests.size.should eq(1)
        batch_requests[0][0].should eq(3)

        # > 1000 keys chunks into 1000 + 5 requests
        batch_requests.clear
        many_keys = Array(String).new(1005) { |i| "batch/key-#{i}.bin" }
        s3.delete_many(many_keys).should eq(1005)
        batch_requests.map(&.[0]).should eq([1000, 5])
      ensure
        s3.close
      end
    ensure
      mock.close
    end
  end

  it "sends Server-Side Encryption (SSE) headers on PUT, put_if_absent, and CreateMultipartUpload" do
    bucket_name = "sse-bucket"
    observed_sse = [] of {String, String?, String?}

    mock = MockHttpServer.new do |ctx|
      op = if ctx.request.method == "POST" && ctx.request.query_params.has_key?("uploads")
             "INIT_MP"
           elsif ctx.request.method == "POST" && ctx.request.query_params.has_key?("uploadId")
             "COMPLETE_MP"
           elsif ctx.request.method == "PUT" && ctx.request.query_params.has_key?("partNumber")
             "UPLOAD_PART"
           else
             ctx.request.method
           end
      observed_sse << {
        op,
        ctx.request.headers["x-amz-server-side-encryption"]?,
        ctx.request.headers["x-amz-server-side-encryption-aws-kms-key-id"]?,
      }

      case op
      when "INIT_MP"
        ctx.response.status_code = 200
        ctx.response.print("<InitiateMultipartUploadResult><UploadId>u-sse</UploadId></InitiateMultipartUploadResult>")
      when "UPLOAD_PART"
        ctx.request.body.try(&.gets_to_end)
        ctx.response.headers["ETag"] = %("etag-1")
        ctx.response.status_code = 200
      when "COMPLETE_MP"
        ctx.request.body.try(&.gets_to_end)
        ctx.response.status_code = 200
        ctx.response.print("<CompleteMultipartUploadResult/>")
      else
        ctx.request.body.try(&.gets_to_end)
        ctx.response.status_code = 200
      end
    end

    begin
      kms_arn = "arn:aws:kms:us-east-1:123456789012:key/querious-cmk"
      s3 = ObjectStore::S3ObjectStore.new(
        bucket: bucket_name,
        region: "us-east-1",
        access_key: "AKIA_SSE",
        secret_key: "SECRET_SSE",
        endpoint: mock.endpoint,
        sse_algorithm: "aws:kms",
        sse_kms_key_id: kms_arn,
        multipart_threshold: 1024_i64,
        multipart_part_size: 512_i64,
      )
      begin
        s3.put("enc/a.bin", "hello".to_slice)
        s3.put_if_absent("enc/b.bin", "world".to_slice).should be_true
        s3.put("enc/big.bin", Bytes.new(1200, 1_u8))

        put_ops = observed_sse.select { |op, _, _| op == "PUT" }
        put_ops.size.should eq(2)
        put_ops.each do |_, alg, kms|
          alg.should eq("aws:kms")
          kms.should eq(kms_arn)
        end

        init_op = observed_sse.find { |op, _, _| op == "INIT_MP" }.not_nil!
        init_op[1].should eq("aws:kms")
        init_op[2].should eq(kms_arn)
      ensure
        s3.close
      end
    ensure
      mock.close
    end
  end

  it "percent-encodes SigV4 URI paths with '=' and special chars without double-encoding or breaking '/'" do
    ObjectStore::S3ObjectStore.encode_s3_path(
      "warehouse/year=2026/month=12/day=16/file name+1%.parquet"
    ).should eq(
      "warehouse/year%3D2026/month%3D12/day%3D16/file%20name%2B1%25.parquet"
    )

    bucket_name = "hive-bucket"
    secret = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    region = "us-west-2"
    objects = {} of String => Bytes
    observed_raw_paths = [] of String
    all_sigs_valid = true

    mock = MockHttpServer.new do |ctx|
      body = ctx.request.body.try(&.getb_to_end) || Bytes.empty
      raw_path = ctx.request.resource.split("?", 2)[0]
      observed_raw_paths << raw_path

      unless verify_s3_sigv4(ctx.request, body, secret_key: secret, region: region)
        all_sigs_valid = false
        ctx.response.status_code = 403
        ctx.response.print("SignatureDoesNotMatch")
        next
      end

      key = URI.decode(raw_path.lchop("/#{bucket_name}/"))
      case ctx.request.method
      when "PUT"
        objects[key] = body
        ctx.response.status_code = 200
      when "GET"
        if data = objects[key]?
          ctx.response.status_code = 200
          ctx.response.write(data)
        else
          ctx.response.status_code = 404
        end
      end
    end

    begin
      s3 = ObjectStore::S3ObjectStore.new(
        bucket: bucket_name,
        region: region,
        access_key: "AKIA_HIVE",
        secret_key: secret,
        endpoint: mock.endpoint,
      )
      begin
        hive_key = "events/year=2026/month=12/day=16/part 000+1.parquet"
        s3.put(hive_key, "parquet-bytes".to_slice)
        String.new(s3.get(hive_key)).should eq("parquet-bytes")

        expected_wire_path = "/hive-bucket/events/year%3D2026/month%3D12/day%3D16/part%20000%2B1.parquet"
        observed_raw_paths.should eq([expected_wire_path, expected_wire_path])
        all_sigs_valid.should be_true
      ensure
        s3.close
      end
    ensure
      mock.close
    end
  end

  it "refreshes dynamic credentials from IMDSv2, EKS IRSA WebIdentity STS, and Env providers" do
    # 1. EnvCredentialsProvider picks up live ENV changes
    prev_ak = ENV["AWS_ACCESS_KEY_ID"]?
    prev_sk = ENV["AWS_SECRET_ACCESS_KEY"]?
    prev_st = ENV["AWS_SESSION_TOKEN"]?
    begin
      ENV["AWS_ACCESS_KEY_ID"] = "AKIA_ENV_1"
      ENV["AWS_SECRET_ACCESS_KEY"] = "SECRET_ENV_1"
      ENV["AWS_SESSION_TOKEN"] = "TOKEN_ENV_1"
      env_prov = ObjectStore::EnvCredentialsProvider.new
      c1 = env_prov.credentials
      c1.access_key_id.should eq("AKIA_ENV_1")
      c1.session_token.should eq("TOKEN_ENV_1")

      ENV["AWS_ACCESS_KEY_ID"] = "AKIA_ENV_2"
      env_prov.credentials.access_key_id.should eq("AKIA_ENV_2")
    ensure
      prev_ak ? (ENV["AWS_ACCESS_KEY_ID"] = prev_ak) : ENV.delete("AWS_ACCESS_KEY_ID")
      prev_sk ? (ENV["AWS_SECRET_ACCESS_KEY"] = prev_sk) : ENV.delete("AWS_SECRET_ACCESS_KEY")
      prev_st ? (ENV["AWS_SESSION_TOKEN"] = prev_st) : ENV.delete("AWS_SESSION_TOKEN")
    end

    # 2. AWS IMDSv2 provider (token -> role lookup -> role JSON -> pre-expiration auto-refresh)
    imds_calls = 0
    imds_mock = MockHttpServer.new do |ctx|
      case {ctx.request.method, ctx.request.path}
      when {"PUT", "/latest/api/token"}
        ctx.request.headers["X-aws-ec2-metadata-token-ttl-seconds"]?.should eq("21600")
        ctx.response.status_code = 200
        ctx.response.print("imds-v2-session-token")
      when {"GET", "/latest/meta-data/iam/security-credentials/"}
        ctx.request.headers["X-aws-ec2-metadata-token"]?.should eq("imds-v2-session-token")
        ctx.response.status_code = 200
        ctx.response.print("querious-node-role\n")
      when {"GET", "/latest/meta-data/iam/security-credentials/querious-node-role"}
        ctx.request.headers["X-aws-ec2-metadata-token"]?.should eq("imds-v2-session-token")
        imds_calls += 1
        # First credential expires in 2 seconds (within 5s buffer -> triggers refresh on next call after check)
        # Wait: let first be valid for 20s and refresh_buffer 1s, or first expires in 1s with 0s buffer!
        exp = (imds_calls == 1 ? Time.utc + 1.second : Time.utc + 1.hour).to_rfc3339
        ctx.response.headers["Content-Type"] = "application/json"
        ctx.response.status_code = 200
        ctx.response.print({
          "Code"            => "Success",
          "AccessKeyId"     => "ASIA_IMDS_#{imds_calls}",
          "SecretAccessKey" => "SECRET_IMDS_#{imds_calls}",
          "Token"           => "TOKEN_IMDS_#{imds_calls}",
          "Expiration"      => exp,
        }.to_json)
      else
        ctx.response.status_code = 404
      end
    end

    begin
      # With refresh_buffer = 0.seconds, first call caches for 1s; with buffer = 5.seconds, second call refreshes!
      imds_prov = ObjectStore::ImdsCredentialsProvider.new(
        endpoint: imds_mock.endpoint,
        refresh_buffer: 5.seconds,
      )
      first = imds_prov.credentials
      first.access_key_id.should eq("ASIA_IMDS_1")
      first.session_token.should eq("TOKEN_IMDS_1")
      imds_calls.should eq(1)

      # Because first expires in 1s < 5s refresh_buffer, next call automatically refreshes!
      second = imds_prov.credentials
      second.access_key_id.should eq("ASIA_IMDS_2")
      second.session_token.should eq("TOKEN_IMDS_2")
      imds_calls.should eq(2)

      # Second expires in 1h -> cached, no extra IMDS call!
      third = imds_prov.credentials
      third.access_key_id.should eq("ASIA_IMDS_2")
      imds_calls.should eq(2)
    ensure
      imds_mock.close
    end

    # 3. EKS IRSA / WebIdentity STS provider with rotated JWT token file
    jwt_file = File.tempname("irsa_token")
    File.write(jwt_file, "eyJhbGciOiJSUzI1NiJ9.jwt-v1")
    sts_calls = 0
    observed_jwts = [] of String

    sts_mock = MockHttpServer.new do |ctx|
      body = ctx.request.body.try(&.gets_to_end) || ""
      params = URI::Params.parse(body)
      params["Action"].should eq("AssumeRoleWithWebIdentity")
      params["RoleArn"].should eq("arn:aws:iam::123456789012:role/querious-irsa")
      observed_jwts << params["WebIdentityToken"]
      sts_calls += 1
      exp = (sts_calls == 1 ? Time.utc + 1.second : Time.utc + 1.hour).to_rfc3339
      ctx.response.headers["Content-Type"] = "application/xml"
      ctx.response.status_code = 200
      ctx.response.print(<<-XML)
        <AssumeRoleWithWebIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/">
          <AssumeRoleWithWebIdentityResult>
            <Credentials>
              <AccessKeyId>ASIA_IRSA_#{sts_calls}</AccessKeyId>
              <SecretAccessKey>SECRET_IRSA_#{sts_calls}</SecretAccessKey>
              <SessionToken>TOKEN_IRSA_#{sts_calls}</SessionToken>
              <Expiration>#{exp}</Expiration>
            </Credentials>
          </AssumeRoleWithWebIdentityResult>
        </AssumeRoleWithWebIdentityResponse>
      XML
    end

    begin
      irsa_prov = ObjectStore::WebIdentityCredentialsProvider.new(
        role_arn: "arn:aws:iam::123456789012:role/querious-irsa",
        token_file: jwt_file,
        region: "us-east-1",
        sts_endpoint: sts_mock.endpoint,
        refresh_buffer: 5.seconds,
      )

      # End-to-end with S3ObjectStore observing credential rotation!
      seen_access_keys = [] of String
      seen_tokens = [] of String?
      s3_mock = MockHttpServer.new do |ctx|
        auth = ctx.request.headers["Authorization"]
        if auth =~ /Credential=([^\/]+)\//
          seen_access_keys << $1
        end
        seen_tokens << ctx.request.headers["X-Amz-Security-Token"]?
        ctx.request.body.try(&.gets_to_end)
        ctx.response.status_code = 200
      end

      begin
        s3 = ObjectStore::S3ObjectStore.new(
          bucket: "irsa-bucket",
          region: "us-east-1",
          endpoint: s3_mock.endpoint,
          credentials_provider: irsa_prov,
        )
        begin
          s3.put("a.txt", "one".to_slice)
          # Rotate Kubernetes projected JWT on disk before next request
          File.write(jwt_file, "eyJhbGciOiJSUzI1NiJ9.jwt-v2")
          s3.put("b.txt", "two".to_slice)
          s3.put("c.txt", "three".to_slice)

          observed_jwts.should eq(["eyJhbGciOiJSUzI1NiJ9.jwt-v1", "eyJhbGciOiJSUzI1NiJ9.jwt-v2"])
          seen_access_keys.should eq(["ASIA_IRSA_1", "ASIA_IRSA_2", "ASIA_IRSA_2"])
          seen_tokens.should eq(["TOKEN_IRSA_1", "TOKEN_IRSA_2", "TOKEN_IRSA_2"])
        ensure
          s3.close
        end
      ensure
        s3_mock.close
      end
    ensure
      sts_mock.close
      File.delete?(jwt_file)
    end
  end

  it "retries transient TCP disconnects and succeeds once peer recovers" do
    tcp_server = TCPServer.new("127.0.0.1", 0)
    port = tcp_server.local_address.port
    conn_count = 0
    done = Channel(Nil).new(1)

    spawn do
      begin
        while sock = tcp_server.accept?
          conn_count += 1
          if conn_count <= 2
            # Abruptly drop socket before sending any response
            sock.close
          else
            # Read request headers and send valid HTTP/1.1 200 OK
            while line = sock.gets
              break if line.strip.empty?
            end
            body = "recovered-ok"
            sock << "HTTP/1.1 200 OK\r\nContent-Length: #{body.bytesize}\r\nConnection: close\r\n\r\n#{body}"
            sock.flush
            sock.close
            break
          end
        end
      rescue IO::Error
      ensure
        done.send(nil)
      end
    end

    begin
      s3 = ObjectStore::S3ObjectStore.new(
        bucket: "tcp-bucket",
        region: "us-east-1",
        access_key: "AKIA_TCP",
        secret_key: "SECRET_TCP",
        endpoint: "http://127.0.0.1:#{port}",
        max_retries: 3,
        base_backoff_ms: 5,
      )
      begin
        String.new(s3.get("flaky.txt")).should eq("recovered-ok")
        conn_count.should eq(3)
      ensure
        s3.close
      end
    ensure
      tcp_server.close
      done.receive
    end
  end

  it "configures TLS options (use_tls and custom OpenSSL::SSL::Context::Client)" do
    custom_tls = OpenSSL::SSL::Context::Client.new
    s3_https = ObjectStore::S3ObjectStore.new(
      bucket: "tls-bucket",
      region: "us-east-1",
      access_key: "AKIA_TLS",
      secret_key: "SECRET_TLS",
      endpoint: "http://s3.internal:9000",
      use_tls: true,
      tls_context: custom_tls,
    )
    s3_https.use_tls?.should be_true
    s3_https.close

    s3_http = ObjectStore::S3ObjectStore.new(
      bucket: "plain-bucket",
      region: "us-east-1",
      access_key: "AKIA_TLS",
      secret_key: "SECRET_TLS",
      use_tls: false,
    )
    s3_http.use_tls?.should be_false
    s3_http.close
  end

  it "supports single-RPC get_if_exists returning nil on 404 without HEAD and keeping keep-alive connections reusable" do
    bucket_name = "get-if-exists-bucket"
    objects = {"present/manifest.json" => %({"version":42}).to_slice}
    head_calls = 0
    get_calls = 0
    flaky_attempts = 0

    mock = MockHttpServer.new do |ctx|
      key = URI.decode(ctx.request.path.lchop("/#{bucket_name}/"))
      case ctx.request.method
      when "HEAD"
        head_calls += 1
        ctx.response.status_code = objects.has_key?(key) ? 200 : 404
      when "GET"
        get_calls += 1
        if key == "forbidden.bin"
          ctx.response.status_code = 403
          ctx.response.print("AccessDenied")
        elsif key == "flaky-missing.bin"
          flaky_attempts += 1
          if flaky_attempts == 1
            ctx.response.status_code = 503
            ctx.response.print("SlowDown")
          else
            ctx.response.status_code = 404
            ctx.response.print("<Error><Code>NoSuchKey</Code></Error>")
          end
        elsif data = objects[key]?
          ctx.response.status_code = 200
          ctx.response.write(data)
        else
          ctx.response.status_code = 404
          ctx.response.print("<Error><Code>NoSuchKey</Code></Error>")
        end
      end
    end

    begin
      s3 = ObjectStore::S3ObjectStore.new(
        bucket: bucket_name,
        region: "us-east-1",
        access_key: "AKIA_GIE",
        secret_key: "SECRET_GIE",
        endpoint: mock.endpoint,
        max_retries: 2,
        base_backoff_ms: 5,
      )
      begin
        # Present object: single GET, zero HEAD
        String.new(s3.get_if_exists("present/manifest.json").not_nil!).should eq(%({"version":42}))
        # Missing object: single GET returning nil, zero HEAD, no retry
        s3.get_if_exists("absent/missing.cidx").should be_nil
        # Keep-alive connection reused across 200 and 404 responses (404 body properly drained)
        s3.connection_pool.created_count.should eq(1_i64)
        s3.connection_pool.idle_size.should eq(1)

        # Transient 503 followed by 404 retries and returns nil cleanly
        s3.get_if_exists("flaky-missing.bin").should be_nil
        flaky_attempts.should eq(2)
        s3.connection_pool.idle_size.should eq(1)

        # Non-404 errors (e.g. 403) still raise ObjectStore::Error
        expect_raises(ObjectStore::Error, /403/) { s3.get_if_exists("forbidden.bin") }
        # Regular get on 404 raises NotFoundError (subclass of ObjectStore::Error)
        expect_raises(ObjectStore::NotFoundError, /404/) { s3.get("absent/missing.cidx") }

        head_calls.should eq(0)
        get_calls.should eq(6)
      ensure
        s3.close
      end
    ensure
      mock.close
    end
  end

  it "uploads multipart chunks in parallel via put_multipart and MultipartWriter preserving part numbers and aborting on error" do
    bucket_name = "par-mp-bucket"
    mutex = Mutex.new
    objects = {} of String => Bytes
    uploads = {} of String => {String, Hash(Int32, {Bytes, String})}
    completed_part_orders = [] of Array(Int32)
    aborted_uploads = [] of String
    upload_seq = 0
    in_flight = 0
    max_in_flight = 0
    fail_part_number : Int32? = nil

    mock = MockHttpServer.new do |ctx|
      key = URI.decode(ctx.request.path.lchop("/#{bucket_name}/"))
      qp = ctx.request.query_params

      case ctx.request.method
      when "POST"
        if qp.has_key?("uploads")
          uid = mutex.synchronize do
            upload_seq += 1
            id = "par-upload-#{upload_seq}"
            uploads[id] = {key, {} of Int32 => {Bytes, String}}
            id
          end
          ctx.response.headers["Content-Type"] = "application/xml"
          ctx.response.status_code = 200
          ctx.response.print(%(<InitiateMultipartUploadResult><Bucket>#{bucket_name}</Bucket><Key>#{key}</Key><UploadId>#{uid}</UploadId></InitiateMultipartUploadResult>))
        elsif uid = qp["uploadId"]?
          body_str = ctx.request.body.try(&.gets_to_end) || ""
          entry = mutex.synchronize { uploads.delete(uid) }
          unless entry
            ctx.response.status_code = 404
            next
          end
          target_key, parts_map = entry
          doc = XML.parse(body_str)
          assembled = IO::Memory.new
          order = [] of Int32
          doc.xpath_nodes("//*[local-name()='Part']").each do |pnode|
            pnum = pnode.xpath_node("*[local-name()='PartNumber']").not_nil!.content.to_i
            etag = pnode.xpath_node("*[local-name()='ETag']").not_nil!.content
            order << pnum
            part_bytes, expected_etag = parts_map[pnum]
            etag.should eq(expected_etag)
            assembled.write(part_bytes)
          end
          mutex.synchronize do
            completed_part_orders << order
            objects[target_key] = assembled.to_slice.dup
          end
          ctx.response.headers["Content-Type"] = "application/xml"
          ctx.response.status_code = 200
          ctx.response.print(%(<CompleteMultipartUploadResult><Bucket>#{bucket_name}</Bucket><Key>#{target_key}</Key><ETag>"done"</ETag></CompleteMultipartUploadResult>))
        end
      when "PUT"
        body = ctx.request.body.try(&.getb_to_end) || Bytes.empty
        if (uid = qp["uploadId"]?) && (pnum_str = qp["partNumber"]?)
          pnum = pnum_str.to_i
          mutex.synchronize do
            in_flight += 1
            max_in_flight = in_flight if in_flight > max_in_flight
          end
          begin
            # Reverse-proportional sleep causes later parts to finish before earlier parts,
            # verifying exact PartNumber ordering in CompleteMultipartUpload!
            sleep((pnum % 2 == 0 ? 10 : 35).milliseconds)
            should_fail = mutex.synchronize { fail_part_number == pnum }
            if should_fail
              ctx.response.status_code = 400
              ctx.response.print("PartFailure")
              next
            end
            etag = %("#{Digest::MD5.hexdigest(body)}")
            mutex.synchronize do
              if entry = uploads[uid]?
                entry[1][pnum] = {body, etag}
              end
            end
            ctx.response.headers["ETag"] = etag
            ctx.response.status_code = 200
          ensure
            mutex.synchronize { in_flight -= 1 }
          end
        else
          mutex.synchronize { objects[key] = body }
          ctx.response.status_code = 200
        end
      when "DELETE"
        if uid = qp["uploadId"]?
          mutex.synchronize do
            uploads.delete(uid)
            aborted_uploads << uid
          end
          ctx.response.status_code = 204
        end
      when "GET"
        data = mutex.synchronize { objects[key]? }
        if data
          ctx.response.status_code = 200
          ctx.response.write(data)
        else
          ctx.response.status_code = 404
        end
      end
    end

    begin
      s3 = ObjectStore::S3ObjectStore.new(
        bucket: bucket_name,
        region: "us-east-1",
        access_key: "AKIA_PAR",
        secret_key: "SECRET_PAR",
        endpoint: mock.endpoint,
        multipart_threshold: 8_i64 * 1024,
        multipart_part_size: 4_i64 * 1024,
        multipart_concurrency: 4,
        max_retries: 0,
      )
      begin
        s3.multipart_concurrency.should eq(4)

        # 1. Parallel put_multipart (32 KiB -> 8 parts of 4 KiB across 4 concurrent fibers)
        payload = Bytes.new(32 * 1024) { |i| ((i * 23 + 11) & 0xFF).to_u8 }
        s3.put("parallel/put.bin", payload)
        s3.get("parallel/put.bin").should eq(payload)
        max_in_flight.should be >= 2
        max_in_flight.should be <= 4
        completed_part_orders[0].should eq([1, 2, 3, 4, 5, 6, 7, 8])

        # 2. Parallel streaming MultipartWriter (8 chunks across 4 concurrent fibers)
        mutex.synchronize { max_in_flight = 0 }
        stream_expected = IO::Memory.new
        s3.open_multipart_write("parallel/stream.bin", part_size: 4_i64 * 1024) do |writer|
          writer.concurrency.should eq(4)
          8.times do |i|
            chunk = Bytes.new(4096) { |j| ((i * 41 + j) & 0xFF).to_u8 }
            writer.write(chunk)
            stream_expected.write(chunk)
          end
          writer.parts_uploaded.should eq(8)
        end
        s3.get("parallel/stream.bin").should eq(stream_expected.to_slice)
        max_in_flight.should be >= 2
        max_in_flight.should be <= 4
        completed_part_orders[1].should eq([1, 2, 3, 4, 5, 6, 7, 8])

        # 3. Clean abort on parallel put_multipart part failure
        mutex.synchronize { fail_part_number = 3 }
        expect_raises(ObjectStore::Error, /part=3/) do
          s3.put("parallel/fail_put.bin", payload)
        end
        aborted_uploads.size.should eq(1)
        objects.has_key?("parallel/fail_put.bin").should be_false

        # 4. Clean abort on parallel MultipartWriter part failure
        expect_raises(ObjectStore::Error, /part=3/) do
          s3.open_multipart_write("parallel/fail_stream.bin", part_size: 4_i64 * 1024) do |writer|
            writer.write(payload)
          end
        end
        mutex.synchronize { fail_part_number = nil }
        aborted_uploads.size.should eq(2)
        objects.has_key?("parallel/fail_stream.bin").should be_false
      ensure
        s3.close
      end
    ensure
      mock.close
    end
  end

  it "bounds simultaneous in-flight connections in S3ConnectionPool via max_active_connections and releases permits cleanly" do
    bucket_name = "bounded-pool-bucket"
    mutex = Mutex.new
    in_flight = 0
    max_in_flight = 0

    mock = MockHttpServer.new do |ctx|
      key = URI.decode(ctx.request.path.lchop("/#{bucket_name}/"))
      mutex.synchronize do
        in_flight += 1
        max_in_flight = in_flight if in_flight > max_in_flight
      end
      begin
        sleep 20.milliseconds
        if key == "close-conn"
          ctx.response.headers["Connection"] = "close"
          ctx.response.status_code = 200
          ctx.response.print("closed-ok")
        elsif key == "fail-403"
          ctx.response.status_code = 403
          ctx.response.print("Denied")
        else
          ctx.response.status_code = 200
          ctx.response.print("ok-#{key}")
        end
      ensure
        mutex.synchronize { in_flight -= 1 }
      end
    end

    begin
      s3 = ObjectStore::S3ObjectStore.new(
        bucket: bucket_name,
        region: "us-east-1",
        access_key: "AKIA_BOUND",
        secret_key: "SECRET_BOUND",
        endpoint: mock.endpoint,
        max_pool_size: 3,
        max_active_connections: 3,
        max_retries: 0,
      )
      begin
        s3.connection_pool.max_active_connections.should eq(3)

        total_requests = 15
        done = Channel(Bool).new(total_requests)
        max_pool_active = Atomic(Int32).new(0)

        total_requests.times do |i|
          spawn do
            ok = false
            begin
              if i % 5 == 0
                String.new(s3.get("close-conn")).should eq("closed-ok")
                ok = true
              elsif i % 5 == 1
                begin
                  s3.get("fail-403")
                rescue ObjectStore::Error
                  ok = true
                end
              else
                String.new(s3.get("k#{i}")).should eq("ok-k#{i}")
                ok = true
              end
              cur = s3.connection_pool.active_connections
              loop do
                prev = max_pool_active.get
                break if cur <= prev
                break if max_pool_active.compare_and_set(prev, cur)[1]
              end
            ensure
              done.send(ok)
            end
          end
        end

        total_requests.times { done.receive.should be_true }

        # Never exceeded max_active_connections (3)
        max_in_flight.should be <= 3
        max_in_flight.should be >= 2
        max_pool_active.get.should be <= 3
        # All permits released cleanly (including on discard & error paths)
        s3.connection_pool.active_connections.should eq(0)

        # Pool remains completely healthy for subsequent calls
        String.new(s3.get("after")).should eq("ok-after")
        s3.connection_pool.active_connections.should eq(0)
      ensure
        s3.close
      end
    ensure
      mock.close
    end
  end

  it "integrates S3ObjectStore with CachingObjectStore to eliminate repeated HEAD, GET, and Range RPCs" do
    bucket_name = "cached-s3-bucket"
    payload = Bytes.new(32 * 1024) { |i| ((i * 19 + 7) & 0xFF).to_u8 }
    "PAR1_FOOTER_DATA".to_slice.copy_to(payload[payload.size - 16, 16])
    objects = {
      "warehouse/part.parquet" => payload,
      "warehouse/part.cidx"    => "cidx-payload".to_slice,
    }
    head_calls = 0
    get_calls = 0
    range_calls = 0

    mock = MockHttpServer.new do |ctx|
      key = URI.decode(ctx.request.path.lchop("/#{bucket_name}/"))
      case ctx.request.method
      when "HEAD"
        head_calls += 1
        if data = objects[key]?
          ctx.response.headers["Content-Length"] = data.size.to_s
          ctx.response.status_code = 200
        else
          ctx.response.status_code = 404
        end
      when "GET"
        if data = objects[key]?
          if range = ctx.request.headers["Range"]?
            range_calls += 1
            if range =~ /\Abytes=(\d+)-(\d+)\z/
              s = $1.to_i
              e = Math.min($2.to_i, data.size - 1)
              ctx.response.status_code = 206
              ctx.response.headers["Content-Range"] = "bytes #{s}-#{e}/#{data.size}"
              ctx.response.write(data[s..e])
            end
          else
            get_calls += 1
            ctx.response.status_code = 200
            ctx.response.write(data)
          end
        else
          get_calls += 1
          ctx.response.status_code = 404
        end
      end
    end

    disk_dir = File.tempname("querious_s3_nvme_cache")
    begin
      s3 = ObjectStore::S3ObjectStore.new(
        bucket: bucket_name,
        region: "us-east-1",
        access_key: "AKIA_CACHE",
        secret_key: "SECRET_CACHE",
        endpoint: mock.endpoint,
      )
      begin
        cached = ObjectStore::CachingObjectStore.new(
          s3,
          block_size: 8 * 1024,
          max_memory_bytes: 64_i64 * 1024,
          disk_cache_dir: disk_dir,
          max_disk_bytes: 128_i64 * 1024,
        )

        # Open RangeReadIO twice on the same Parquet object
        2.times do
          cached.open_read("warehouse/part.parquet") do |io|
            io.seek(-16, IO::Seek::End)
            buf = Bytes.new(16)
            io.read_fully(buf)
            String.new(buf).should eq("PAR1_FOOTER_DATA")
          end
        end
        head_calls.should eq(1)
        range_calls.should eq(1)

        # Single-RPC get_if_exists cached across repeated reads
        String.new(cached.get_if_exists("warehouse/part.cidx").not_nil!).should eq("cidx-payload")
        String.new(cached.get_if_exists("warehouse/part.cidx").not_nil!).should eq("cidx-payload")
        cached.get_if_exists("warehouse/missing.fts").should be_nil
        head_calls.should eq(1)
        get_calls.should eq(2)
      ensure
        s3.close
      end
    ensure
      mock.close
      FileUtils.rm_rf(disk_dir)
    end
  end

  it "tracks MultipartWriter#pos accurately and slices large writes in O(N) without O(N^2) buffer compaction" do
    bucket_name = "mp-pos-bucket"
    objects = {} of String => Bytes
    uploads = {} of String => {String, Hash(Int32, {Bytes, String})}
    mutex = Mutex.new
    upload_seq = 0

    mock = MockHttpServer.new do |ctx|
      key = URI.decode(ctx.request.path.lchop("/#{bucket_name}/"))
      qp = ctx.request.query_params

      case ctx.request.method
      when "POST"
        if qp.has_key?("uploads")
          uid = mutex.synchronize do
            upload_seq += 1
            id = "up-#{upload_seq}"
            uploads[id] = {key, {} of Int32 => {Bytes, String}}
            id
          end
          ctx.response.headers["Content-Type"] = "application/xml"
          ctx.response.status_code = 200
          ctx.response.print(%(<InitiateMultipartUploadResult><Bucket>#{bucket_name}</Bucket><Key>#{key}</Key><UploadId>#{uid}</UploadId></InitiateMultipartUploadResult>))
        elsif uid = qp["uploadId"]?
          body_str = ctx.request.body.try(&.gets_to_end) || ""
          entry = mutex.synchronize { uploads.delete(uid) }
          unless entry
            ctx.response.status_code = 404
            next
          end
          target_key, parts_map = entry
          doc = XML.parse(body_str)
          assembled = IO::Memory.new
          doc.xpath_nodes("//*[local-name()='Part']").each do |pnode|
            pnum = pnode.xpath_node("*[local-name()='PartNumber']").not_nil!.content.to_i
            part_bytes, _ = parts_map[pnum]
            assembled.write(part_bytes)
          end
          mutex.synchronize { objects[target_key] = assembled.to_slice.dup }
          ctx.response.headers["Content-Type"] = "application/xml"
          ctx.response.status_code = 200
          ctx.response.print(%(<CompleteMultipartUploadResult><Bucket>#{bucket_name}</Bucket><Key>#{target_key}</Key><ETag>"done"</ETag></CompleteMultipartUploadResult>))
        end
      when "PUT"
        body = ctx.request.body.try(&.getb_to_end) || Bytes.empty
        if (uid = qp["uploadId"]?) && (pnum_str = qp["partNumber"]?)
          pnum = pnum_str.to_i
          etag = %("#{Digest::MD5.hexdigest(body)}")
          mutex.synchronize { uploads[uid][1][pnum] = {body, etag} }
          ctx.response.headers["ETag"] = etag
          ctx.response.status_code = 200
        else
          mutex.synchronize { objects[key] = body }
          ctx.response.status_code = 200
        end
      when "GET"
        if data = mutex.synchronize { objects[key]? }
          ctx.response.status_code = 200
          ctx.response.write(data)
        else
          ctx.response.status_code = 404
        end
      end
    end

    begin
      s3 = ObjectStore::S3ObjectStore.new(
        bucket: bucket_name,
        region: "us-east-1",
        access_key: "AKIA_POS",
        secret_key: "SECRET_POS",
        endpoint: mock.endpoint,
        multipart_threshold: 10_i64 * 1024,
        multipart_part_size: 4_i64 * 1024,
        multipart_concurrency: 2,
      )
      begin
        # 1. open_write yields MultipartWriter supporting #pos across threshold crossover + multi-part tail
        expected = IO::Memory.new
        s3.open_write("stream/pos_test.bin") do |io|
          io.should be_a(ObjectStore::MultipartWriter)
          w = io.as(ObjectStore::MultipartWriter)
          w.pos.should eq(0_i64)

          # Below threshold (9 KiB buffered across 2 parts + 1 KiB remainder)
          c1 = Bytes.new(9 * 1024) { |i| ((i * 7 + 1) & 0xFF).to_u8 }
          w.write(c1)
          expected.write(c1)
          w.pos.should eq((9 * 1024).to_i64)
          w.bytes_written.should eq(w.pos)

          # Crosses threshold with a small write (still < 1 full extra part -> triggers compact_buffer path)
          c2 = Bytes.new(2 * 1024) { |i| ((i * 11 + 3) & 0xFF).to_u8 }
          w.write(c2)
          expected.write(c2)
          w.pos.should eq((11 * 1024).to_i64)

          # Large single write spanning many parts directly sliced from input
          c3 = Bytes.new(128 * 1024 + 555) { |i| ((i * 23 + 9) & 0xFF).to_u8 }
          w.write(c3)
          expected.write(c3)
          w.pos.should eq((139 * 1024 + 555).to_i64)
          w.bytes_written.should eq(w.pos)
        end
        s3.get("stream/pos_test.bin").should eq(expected.to_slice)

        # 2. Direct single-write large payload (64 parts) without O(N^2) tail compaction
        big = Bytes.new(256 * 1024 + 123) { |i| ((i * 19 + 5) & 0xFF).to_u8 }
        s3.open_multipart_write("stream/direct_big.bin", part_size: 4_i64 * 1024) do |w|
          w.pos.should eq(0_i64)
          w.write(big)
          w.pos.should eq(big.size.to_i64)
          w.parts_uploaded.should eq(64)
        end
        s3.get("stream/direct_big.bin").should eq(big)
      ensure
        s3.close
      end
    ensure
      mock.close
    end
  end

  it "drains XML error bodies on 416 and 404 responses so keep-alive connections stay synchronized" do
    bucket_name = "keepalive-drain-bucket"
    objects = {"data/file.bin" => "abcdefghij".to_slice}

    mock = MockHttpServer.new do |ctx|
      key = URI.decode(ctx.request.path.lchop("/#{bucket_name}/"))
      case ctx.request.method
      when "HEAD"
        if data = objects[key]?
          ctx.response.headers["Content-Length"] = data.size.to_s
          ctx.response.status_code = 200
        else
          ctx.response.status_code = 404
        end
      when "GET"
        if data = objects[key]?
          if range = ctx.request.headers["Range"]?
            if range =~ /\Abytes=(\d+)-(\d+)\z/
              s = $1.to_i
              if s >= data.size
                ctx.response.status_code = 416
                ctx.response.headers["Content-Type"] = "application/xml"
                ctx.response.print(%(<?xml version="1.0" encoding="UTF-8"?><Error><Code>InvalidRange</Code><Message>The requested range is not satisfiable</Message></Error>))
              else
                e = Math.min($2.to_i, data.size - 1)
                ctx.response.status_code = 206
                ctx.response.write(data[s..e])
              end
            end
          else
            ctx.response.status_code = 200
            ctx.response.write(data)
          end
        else
          ctx.response.status_code = 404
          ctx.response.headers["Content-Type"] = "application/xml"
          ctx.response.print(%(<?xml version="1.0" encoding="UTF-8"?><Error><Code>NoSuchKey</Code></Error>))
        end
      when "DELETE"
        if objects.delete(key)
          ctx.response.status_code = 204
        else
          ctx.response.status_code = 404
          ctx.response.headers["Content-Type"] = "application/xml"
          ctx.response.print(%(<?xml version="1.0" encoding="UTF-8"?><Error><Code>NoSuchKey</Code></Error>))
        end
      end
    end

    begin
      s3 = ObjectStore::S3ObjectStore.new(
        bucket: bucket_name,
        region: "us-east-1",
        access_key: "AKIA_DRAIN",
        secret_key: "SECRET_DRAIN",
        endpoint: mock.endpoint,
        max_pool_size: 1,
        max_active_connections: 1,
      )
      begin
        # 416 with XML body must be drained so the next request on the same pooled connection succeeds
        s3.get_range("data/file.bin", 100_i64, 16_i64).should eq(Bytes.empty)
        s3.head_size("data/file.bin").should eq(10_i64)
        String.new(s3.get("data/file.bin")).should eq("abcdefghij")

        # 404 DELETE with XML body must also keep the single pooled connection synchronized
        s3.delete("data/missing.bin")
        s3.head_size("data/file.bin").should eq(10_i64)

        s3.connection_pool.created_count.should eq(1_i64)
      ensure
        s3.close
      end
    ensure
      mock.close
    end
  end

  it "handles 204 No Content cleanly on AbortMultipartUpload and preserves caller exceptions in open_write" do
    bucket_name = "abort-204-bucket"
    aborted_ids = [] of String
    upload_seq = 0
    mutex = Mutex.new

    mock = MockHttpServer.new do |ctx|
      qp = ctx.request.query_params
      case ctx.request.method
      when "POST"
        if qp.has_key?("uploads")
          uid = mutex.synchronize { upload_seq += 1; "up-204-#{upload_seq}" }
          ctx.response.headers["Content-Type"] = "application/xml"
          ctx.response.status_code = 200
          ctx.response.print(%(<InitiateMultipartUploadResult><Bucket>#{bucket_name}</Bucket><Key>k</Key><UploadId>#{uid}</UploadId></InitiateMultipartUploadResult>))
        end
      when "PUT"
        ctx.request.body.try(&.skip_to_end)
        ctx.response.headers["ETag"] = %("etag-part")
        ctx.response.status_code = 200
      when "DELETE"
        if uid = qp["uploadId"]?
          mutex.synchronize { aborted_ids << uid }
          # Real S3 / MinIO returns 204 No Content with no body (body_io? == nil)
          ctx.response.status_code = 204
        end
      end
    end

    begin
      s3 = ObjectStore::S3ObjectStore.new(
        bucket: bucket_name,
        region: "us-east-1",
        access_key: "AKIA_ABORT",
        secret_key: "SECRET_ABORT",
        endpoint: mock.endpoint,
        multipart_threshold: 4_i64 * 1024,
        multipart_part_size: 4_i64 * 1024,
        multipart_concurrency: 2,
      )
      begin
        chunk = Bytes.new(5 * 1024, 0x5A_u8)

        # 1. open_write exception triggers AbortMultipartUpload (204) and preserves caller exception
        expect_raises(Exception, "caller stream failure") do
          s3.open_write("aborted/from_block.bin") do |w|
            w.write(chunk)
            raise "caller stream failure"
          end
        end

        # 2. Explicit MultipartWriter#abort succeeds cleanly on 204 No Content
        writer = s3.multipart_writer("aborted/explicit.bin", part_size: 4_i64 * 1024)
        writer.write(chunk)
        writer.abort
        writer.aborted?.should be_true

        aborted_ids.should eq(["up-204-1", "up-204-2"])
      ensure
        s3.close
      end
    ensure
      mock.close
    end
  end

  it "supports explicit max_keys pagination on ListObjectsV2" do
    bucket_name = "max-keys-bucket"
    stored_keys = (1..7).map { |i| "tenants/acme/year=2026/part-#{i}.vortex" }
    seen_max_keys = [] of String?
    page_requests = 0

    mock = MockHttpServer.new do |ctx|
      qp = ctx.request.query_params
      page_requests += 1
      seen_max_keys << qp["max-keys"]?
      prefix = qp["prefix"]? || ""
      max_k = (qp["max-keys"]? || "1000").to_i
      start_idx = (qp["continuation-token"]? || "0").to_i

      matching = stored_keys.select(&.starts_with?(prefix))
      slice = matching[start_idx, max_k]? || [] of String
      next_idx = start_idx + slice.size
      truncated = next_idx < matching.size

      xml = String.build do |io|
        io << %(<?xml version="1.0" encoding="UTF-8"?><ListBucketResult>)
        io << "<IsTruncated>" << truncated << "</IsTruncated>"
        io << "<NextContinuationToken>" << next_idx << "</NextContinuationToken>" if truncated
        slice.each { |k| io << "<Contents><Key>" << k << "</Key></Contents>" }
        io << "</ListBucketResult>"
      end
      ctx.response.headers["Content-Type"] = "application/xml"
      ctx.response.status_code = 200
      ctx.response.print(xml)
    end

    begin
      s3 = ObjectStore::S3ObjectStore.new(
        bucket: bucket_name,
        region: "us-east-1",
        access_key: "AKIA_LIST",
        secret_key: "SECRET_LIST",
        endpoint: mock.endpoint,
      )
      begin
        expect_raises(ArgumentError, /max_keys must be positive/) do
          s3.list("tenants/", max_keys: 0)
        end

        got = s3.list("tenants/acme/year=2026/", max_keys: 2)
        got.should eq(stored_keys)
        page_requests.should eq(4)
        seen_max_keys.should eq(["2", "2", "2", "2"])
      ensure
        s3.close
      end
    ensure
      mock.close
    end
  end

  it "produces byte-for-byte identical AWS SigV4 signatures to Awscr::Signer and independent verifier" do
    access_key = "AKIAIOSFODNN7EXAMPLE"
    secret_key = "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY"
    session_token = "FwoGZXIvYXdzEBYaDExampleSessionToken"
    region = "us-east-1"
    fixed_date = "20261218T083000Z"

    cases = [
      {"GET", "/my-bucket/warehouse/year%3D2026/month%3D12/tenant%3Da%2Bb/part-00001.vortex?list-type=2&prefix=warehouse%2Fyear%3D2026%2F&max-keys=1000", Bytes.empty, true, "bytes=0-65535"},
      {"PUT", "/my-bucket/data/file%20name.parquet?partNumber=3&uploadId=upload-xyz-123", "hello-s3-sigv4-payload-bytes".to_slice, false, nil},
      {"POST", "/my-bucket?delete", %(<Delete><Object><Key>a.txt</Key></Object></Delete>).to_slice, true, nil},
      {"DELETE", "/my-bucket/empty-key", Bytes.empty, false, nil},
    ]

    cases.each do |method, resource, body_bytes, with_token, range_hdr|
      hdrs_fast = HTTP::Headers{"Host" => "s3.us-east-1.amazonaws.com"}
      hdrs_ref = HTTP::Headers{"Host" => "s3.us-east-1.amazonaws.com"}
      if range_hdr
        hdrs_fast["Range"] = range_hdr
        hdrs_ref["Range"] = range_hdr
      end
      if body_bytes.size > 0
        hdrs_fast["Content-Length"] = body_bytes.size.to_s
        hdrs_ref["Content-Length"] = body_bytes.size.to_s
        hdrs_fast["Content-Type"] = "application/octet-stream"
        hdrs_ref["Content-Type"] = "application/octet-stream"
      end

      req_fast = HTTP::Request.new(method, resource, hdrs_fast, body_bytes.empty? ? nil : IO::Memory.new(body_bytes, writable: false))
      req_ref = HTTP::Request.new(method, resource, hdrs_ref, body_bytes.empty? ? nil : IO::Memory.new(body_bytes, writable: false))

      tok = with_token ? session_token : nil
      Awscr::Signer::Signers::V4.new(
        service: "s3",
        region: region,
        aws_access_key: access_key,
        aws_secret_key: secret_key,
        amz_security_token: tok,
      ).sign(req_ref, encode_path: false)

      # Pin S3SigV4 to the exact X-Amz-Date timestamp Awscr::Signer generated
      req_fast.headers["X-Amz-Date"] = req_ref.headers["X-Amz-Date"]
      ObjectStore::S3SigV4.sign(
        request: req_fast,
        region: region,
        access_key: access_key,
        secret_key: secret_key,
        session_token: tok,
        encode_path: false,
      )

      req_fast.headers["X-Amz-Date"].should eq(req_ref.headers["X-Amz-Date"])
      req_fast.headers["X-Amz-Content-Sha256"].should eq(req_ref.headers["X-Amz-Content-Sha256"])
      req_fast.headers["X-Amz-Security-Token"]?.should eq(req_ref.headers["X-Amz-Security-Token"]?)
      req_fast.headers["Authorization"].should eq(req_ref.headers["Authorization"])
      verify_s3_sigv4(req_fast, body_bytes, secret_key, region).should be_true
    end

    # AWS official SigV4 S3 GET Object test vector (20130524T000000Z)
    aws_hdrs = HTTP::Headers{
      "Host"       => "examplebucket.s3.amazonaws.com",
      "Range"      => "bytes=0-9",
      "X-Amz-Date" => "20130524T000000Z",
    }
    aws_req = HTTP::Request.new("GET", "/test.txt", aws_hdrs)
    ObjectStore::S3SigV4.sign(
      request: aws_req,
      region: "us-east-1",
      access_key: "AKIAIOSFODNN7EXAMPLE",
      secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
      encode_path: false,
    )
    aws_req.headers["Authorization"].should eq(
      "AWS4-HMAC-SHA256 Credential=AKIAIOSFODNN7EXAMPLE/20130524/us-east-1/s3/aws4_request, SignedHeaders=host;range;x-amz-content-sha256;x-amz-date, Signature=f0e8bdb87c964420e857bd35b5d6ed310bd44f0170aba48dd91039c6036bdb41"
    )
  end

  it "accurately parses ListObjectsV2 XML with entities, namespaces, CDATA, comments, and pagination" do
    xml = <<-XML
      <?xml version="1.0" encoding="UTF-8"?>
      <!-- S3 ListObjectsV2 response -->
      <s3:ListBucketResult xmlns:s3="http://s3.amazonaws.com/doc/2006-03-01/">
        <s3:Name>bucket</s3:Name>
        <s3:IsTruncated>TRUE</s3:IsTruncated>
        <s3:NextContinuationToken>tok&amp;1/2&#x3D;</s3:NextContinuationToken>
        <s3:Contents><s3:Key attr="1">p/a&amp;b&lt;c&gt;&quot;d&quot;&apos;e&apos;.txt</s3:Key></s3:Contents>
        <s3:Contents><s3:Key>p/dec&#47;hex&#x2F;uni&#x2603;.bin</s3:Key></s3:Contents>
        <s3:Contents><s3:Key><![CDATA[p/raw<&>key.vortex]]></s3:Key></s3:Contents>
        <s3:Contents><s3:Key>other/excluded.txt</s3:Key></s3:Contents>
        <s3:Contents><s3:Key/></s3:Contents>
      </s3:ListBucketResult>
      XML

    res = ObjectStore::S3ObjectStore.parse_list_v2_xml(xml, "p/")
    res.truncated?.should be_true
    res.next_continuation_token.should eq("tok&1/2=")
    res.keys.should eq([
      %(p/a&b<c>"d"'e'.txt),
      "p/dec/hex/uni\u{2603}.bin",
      "p/raw<&>key.vortex",
    ])
  end

  it "raises ObjectStore::Error from exists? on 403 and 500 and returns false only on 404" do
    bucket_name = "exists-err-bucket"
    mock = MockHttpServer.new do |ctx|
      key = URI.decode(ctx.request.path.lchop("/#{bucket_name}/"))
      case key
      when "present.txt"
        ctx.response.headers["Content-Length"] = "5"
        ctx.response.status_code = 200
      when "missing.txt"
        ctx.response.status_code = 404
      when "forbidden.txt"
        ctx.response.status_code = 403
      when "server-err.txt"
        ctx.response.status_code = 500
      else
        ctx.response.status_code = 400
      end
    end

    begin
      s3 = ObjectStore::S3ObjectStore.new(
        bucket: bucket_name,
        region: "us-east-1",
        access_key: "AKIA_EX",
        secret_key: "SECRET_EX",
        endpoint: mock.endpoint,
        max_retries: 0,
      )
      begin
        s3.exists?("present.txt").should be_true
        s3.exists?("missing.txt").should be_false
        expect_raises(ObjectStore::Error, /403/) { s3.exists?("forbidden.txt") }
        expect_raises(ObjectStore::Error, /500/) { s3.exists?("server-err.txt") }
        expect_raises(ObjectStore::Error, /400/) { s3.exists?("bad-req.txt") }
      ensure
        s3.close
      end
    ensure
      mock.close
    end
  end

  it "safely handles UTF-16 surrogate character references in decode_xml_entities" do
    xml = <<-XML
      <?xml version="1.0" encoding="UTF-8"?>
      <ListBucketResult>
        <IsTruncated>false</IsTruncated>
        <Contents><Key>p/surrogate-&#xD800;-&#xDFFF;-&#55296;-valid-&#x2603;.txt</Key></Contents>
      </ListBucketResult>
      XML

    res = ObjectStore::S3ObjectStore.parse_list_v2_xml(xml, "p/")
    res.keys.should eq(["p/surrogate-&#xD800;-&#xDFFF;-&#55296;-valid-\u{2603}.txt"])
  end

  it "hashes literal UNSIGNED-PAYLOAD bodies and respects IO::Memory#pos in S3SigV4" do
    literal = "UNSIGNED-PAYLOAD"
    expected_hash = Digest::SHA256.hexdigest(literal)

    req_str = HTTP::Request.new("PUT", "/b/k", HTTP::Headers{"Host" => "s3.us-east-1.amazonaws.com"}, literal)
    ObjectStore::S3SigV4.sign(
      request: req_str,
      region: "us-east-1",
      access_key: "AKIA",
      secret_key: "SECRET",
    )
    req_str.headers["X-Amz-Content-Sha256"].should eq(expected_hash)

    mem = IO::Memory.new(literal.to_slice, writable: false)
    req_mem = HTTP::Request.new("PUT", "/b/k", HTTP::Headers{"Host" => "s3.us-east-1.amazonaws.com"}, mem)
    ObjectStore::S3SigV4.sign(
      request: req_mem,
      region: "us-east-1",
      access_key: "AKIA",
      secret_key: "SECRET",
    )
    req_mem.headers["X-Amz-Content-Sha256"].should eq(expected_hash)

    # IO::Memory with non-zero pos hashes only the unread tail
    partial = IO::Memory.new("prefix-payload".to_slice, writable: false)
    partial.pos = 7
    req_partial = HTTP::Request.new("PUT", "/b/k", HTTP::Headers{"Host" => "s3.us-east-1.amazonaws.com"}, partial)
    ObjectStore::S3SigV4.sign(
      request: req_partial,
      region: "us-east-1",
      access_key: "AKIA",
      secret_key: "SECRET",
    )
    req_partial.headers["X-Amz-Content-Sha256"].should eq(Digest::SHA256.hexdigest("payload"))
  end

  it "supports native list_with_delimiter using ListObjectsV2 delimiter=/ without HEAD calls" do
    bucket_name = "delim-bucket"
    head_calls = 0
    seen_delimiters = [] of String?

    mock = MockHttpServer.new do |ctx|
      if ctx.request.method == "HEAD"
        head_calls += 1
        ctx.response.status_code = 200
        next
      end

      qp = ctx.request.query_params
      seen_delimiters << qp["delimiter"]?
      token = qp["continuation-token"]?

      xml = if token.nil?
              <<-XML
              <?xml version="1.0" encoding="UTF-8"?>
              <ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
                <Name>#{bucket_name}</Name>
                <Prefix>data/</Prefix>
                <Delimiter>/</Delimiter>
                <IsTruncated>true</IsTruncated>
                <NextContinuationToken>page2</NextContinuationToken>
                <Contents>
                  <Key>data/b.parquet</Key>
                  <LastModified>2026-12-22T08:00:00Z</LastModified>
                  <ETag>"etag-b"</ETag>
                  <Size>2048</Size>
                </Contents>
                <CommonPrefixes><Prefix>data/year=2025/</Prefix></CommonPrefixes>
              </ListBucketResult>
              XML
            else
              <<-XML
              <?xml version="1.0" encoding="UTF-8"?>
              <ListBucketResult xmlns="http://s3.amazonaws.com/doc/2006-03-01/">
                <Name>#{bucket_name}</Name>
                <Prefix>data/</Prefix>
                <Delimiter>/</Delimiter>
                <IsTruncated>false</IsTruncated>
                <Contents>
                  <Key>data/a.parquet</Key>
                  <LastModified>2026-12-22T09:00:00Z</LastModified>
                  <ETag>"etag-a"</ETag>
                  <Size>1024</Size>
                </Contents>
                <CommonPrefixes><Prefix>data/year=2026/</Prefix></CommonPrefixes>
              </ListBucketResult>
              XML
            end

      ctx.response.headers["Content-Type"] = "application/xml"
      ctx.response.status_code = 200
      ctx.response.print(xml)
    end

    begin
      s3 = ObjectStore::S3ObjectStore.new(
        bucket: bucket_name,
        region: "us-east-1",
        access_key: "AKIA_DELIM",
        secret_key: "SECRET_DELIM",
        endpoint: mock.endpoint,
      )
      begin
        result = s3.list_with_delimiter("data/")
        head_calls.should eq(0)
        seen_delimiters.should eq(["/", "/"])
        result.common_prefixes.should eq(["data/year=2025/", "data/year=2026/"])
        result.objects.map(&.path).should eq(["data/a.parquet", "data/b.parquet"])
        result.objects[0].size.should eq(1024_i64)
        result.objects[0].e_tag.should eq(%("etag-a"))
        result.objects[0].last_modified.should eq(Time.utc(2026, 12, 22, 9, 0, 0))
        result.objects[1].size.should eq(2048_i64)
        result.objects[1].e_tag.should eq(%("etag-b"))
      ensure
        s3.close
      end
    ensure
      mock.close
    end
  end

  it "supports native server-side copy and copy_if_not_exists via x-amz-copy-source" do
    bucket_name = "copy-bucket"
    objects = {"src/year=2026/a.txt" => "hello-copy".to_slice}
    observed_copy_sources = [] of String?
    get_calls = 0

    mock = MockHttpServer.new do |ctx|
      key = URI.decode(ctx.request.path.lchop("/#{bucket_name}/"))
      case ctx.request.method
      when "GET"
        get_calls += 1
        if data = objects[key]?
          ctx.response.status_code = 200
          ctx.response.write(data)
        else
          ctx.response.status_code = 404
        end
      when "PUT"
        copy_src = ctx.request.headers["x-amz-copy-source"]?
        observed_copy_sources << copy_src
        inm = ctx.request.headers["If-None-Match"]?
        if copy_src
          src_key = URI.decode(copy_src.lchop("/#{bucket_name}/"))
          unless src_data = objects[src_key]?
            ctx.response.status_code = 404
            ctx.response.print("<Error><Code>NoSuchKey</Code></Error>")
            next
          end
          if inm == "*" && objects.has_key?(key)
            ctx.response.status_code = 412
            ctx.response.print("<Error><Code>PreconditionFailed</Code></Error>")
            next
          end
          objects[key] = src_data.dup
          ctx.response.status_code = 200
          ctx.response.print(%(<CopyObjectResult><ETag>"copied"</ETag></CopyObjectResult>))
        else
          objects[key] = ctx.request.body.try(&.getb_to_end) || Bytes.empty
          ctx.response.status_code = 200
        end
      end
    end

    begin
      s3 = ObjectStore::S3ObjectStore.new(
        bucket: bucket_name,
        region: "us-east-1",
        access_key: "AKIA_COPY",
        secret_key: "SECRET_COPY",
        endpoint: mock.endpoint,
        max_retries: 0,
      )
      begin
        # Server-side copy does not issue a GET
        s3.copy("src/year=2026/a.txt", "dst/b.txt")
        get_calls.should eq(0)
        observed_copy_sources.last.should eq("/copy-bucket/src/year%3D2026/a.txt")
        String.new(s3.get("dst/b.txt")).should eq("hello-copy")

        # copy_if_not_exists succeeds when destination is absent
        s3.copy_if_not_exists("src/year=2026/a.txt", "dst/c.txt")
        String.new(s3.get("dst/c.txt")).should eq("hello-copy")

        # copy_if_not_exists raises PreconditionFailedError when destination exists
        expect_raises(ObjectStore::PreconditionFailedError) do
          s3.copy_if_not_exists("src/year=2026/a.txt", "dst/c.txt")
        end

        # copy raises NotFoundError when source is missing
        expect_raises(ObjectStore::NotFoundError) do
          s3.copy("src/missing.txt", "dst/d.txt")
        end
      ensure
        s3.close
      end
    ensure
      mock.close
    end
  end

  it "supports single-RPC native get_opts with If-Match and If-None-Match" do
    bucket_name = "get-opts-bucket"
    objects = {"obj.txt" => {"payload-v1".to_slice, %("etag-v1")}}
    head_calls = 0

    mock = MockHttpServer.new do |ctx|
      key = URI.decode(ctx.request.path.lchop("/#{bucket_name}/"))
      if ctx.request.method == "HEAD"
        head_calls += 1
        ctx.response.status_code = 200
        next
      end

      entry = objects[key]?
      unless entry
        ctx.response.status_code = 404
        ctx.response.print("<Error><Code>NoSuchKey</Code></Error>")
        next
      end
      data, etag = entry
      if im = ctx.request.headers["If-Match"]?
        if im != etag
          ctx.response.status_code = 412
          ctx.response.print("<Error><Code>PreconditionFailed</Code></Error>")
          next
        end
      end
      if inm = ctx.request.headers["If-None-Match"]?
        if inm == etag
          ctx.response.status_code = 304
          next
        end
      end
      ctx.response.headers["ETag"] = etag
      ctx.response.status_code = 200
      ctx.response.write(data)
    end

    begin
      s3 = ObjectStore::S3ObjectStore.new(
        bucket: bucket_name,
        region: "us-east-1",
        access_key: "AKIA_GO",
        secret_key: "SECRET_GO",
        endpoint: mock.endpoint,
        max_retries: 0,
      )
      begin
        # Matching If-Match returns bytes
        String.new(s3.get_opts("obj.txt", ObjectStore::GetOptions.new(if_match: %("etag-v1")))).should eq("payload-v1")
        # Non-matching If-Match raises PreconditionFailedError
        expect_raises(ObjectStore::PreconditionFailedError) do
          s3.get_opts("obj.txt", ObjectStore::GetOptions.new(if_match: %("etag-other")))
        end
        # Matching If-None-Match raises NotModifiedError
        expect_raises(ObjectStore::NotModifiedError) do
          s3.get_opts("obj.txt", ObjectStore::GetOptions.new(if_none_match: %("etag-v1")))
        end
        # Non-matching If-None-Match returns bytes
        String.new(s3.get_opts("obj.txt", ObjectStore::GetOptions.new(if_none_match: %("etag-old")))).should eq("payload-v1")
        # Missing key raises NotFoundError
        expect_raises(ObjectStore::NotFoundError) do
          s3.get_opts("missing.txt", ObjectStore::GetOptions.new(if_match: %("etag-v1")))
        end
        head_calls.should eq(0)
      ensure
        s3.close
      end
    ensure
      mock.close
    end
  end

  it "raises IO::Error when checking out from a closed S3ConnectionPool and evicts idle-expired clients" do
    pool = ObjectStore::S3ConnectionPool.new(
      host: "127.0.0.1",
      port: 80,
      max_pool_size: 2,
      max_active_connections: 2,
      idle_timeout: 20.milliseconds,
    )
    c1 = pool.checkout
    pool.created_count.should eq(1_i64)
    pool.checkin(c1)
    pool.idle_size.should eq(1)

    # Wait past idle_timeout -> next checkout discards stale client and builds a fresh one
    sleep 35.milliseconds
    c2 = pool.checkout
    pool.created_count.should eq(2_i64)
    pool.checkin(c2)

    pool.close
    expect_raises(IO::Error, /closed/) { pool.checkout }
    pool.active_connections.should eq(0)
  end

  it "falls back to still-valid cached credentials on proactive refresh failure and caches active provider in chain" do
    calls = Atomic(Int32).new(0)
    prov = ObjectStore::ProcCredentialsProvider.new(refresh_buffer: 5.seconds) do
      n = calls.add(1) + 1
      if n == 1
        ObjectStore::S3Credentials.new("AK_1", "SK_1", expires_at: Time.utc + 2.seconds)
      else
        raise ObjectStore::Error.new("transient STS outage")
      end
    end

    c1 = prov.credentials
    c1.access_key_id.should eq("AK_1")
    prov.refresh_count.should eq(1_i64)

    # Within refresh_buffer (2s < 5s) but not hard-expired: refresh fails -> falls back to AK_1
    c2 = prov.credentials
    c2.access_key_id.should eq("AK_1")
    calls.get.should eq(2)

    # CredentialsProviderChain caches active working provider index
    failing_calls = Atomic(Int32).new(0)
    failing_prov = ObjectStore::ProcCredentialsProvider.new do
      failing_calls.add(1)
      raise ObjectStore::Error.new("unconfigured")
    end
    static_prov = ObjectStore::StaticCredentialsProvider.new("AK_STATIC", "SK_STATIC")
    chain = ObjectStore::CredentialsProviderChain.new([failing_prov, static_prov] of ObjectStore::CredentialsProvider)

    chain.credentials.access_key_id.should eq("AK_STATIC")
    chain.credentials.access_key_id.should eq("AK_STATIC")
    chain.credentials.access_key_id.should eq("AK_STATIC")
    failing_calls.get.should eq(1)
  end
end
