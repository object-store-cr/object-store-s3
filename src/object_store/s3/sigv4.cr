require "atomic"
require "http/request"
require "http/headers"
require "openssl/lib_crypto"
require "sync"
require "uri"

# :nodoc:
lib LibCrypto
  # :nodoc:
  struct S3SHA256Ctx
    h : UInt32[8]
    nl : UInt32
    nh : UInt32
    data : UInt32[16]
    num : UInt32
    md_len : UInt32
  end

  # :nodoc:
  fun s3_sha256_init = SHA256_Init(c : Void*) : Int32
  # :nodoc:
  fun s3_sha256_update = SHA256_Update(c : Void*, data : Void*, len : LibC::SizeT) : Int32
  # :nodoc:
  fun s3_sha256_final = SHA256_Final(md : UInt8*, c : Void*) : Int32
  # :nodoc:
  fun s3_sha256 = SHA256(d : UInt8*, n : LibC::SizeT, md : UInt8*) : UInt8*
end

module ObjectStore
  # High-performance AWS Signature Version 4 (`AWS4-HMAC-SHA256`) request signer.
  #
  # Key optimizations:
  # - Thread-safe daily signing-key cache storing precomputed HMAC-SHA256 ipad/opad
  #   SHA-256 midstates for `kSigning` (eliminates 4 of 5 HMACs and all EVP/HMAC_CTX
  #   allocations per request).
  # - Per-second UTC date stamp cache (zero `Time::Format` overhead).
  # - Precomputed empty-payload SHA-256 constant (`e3b0c442...`) and direct slice
  #   hashing for `IO::Memory` / `String` bodies.
  # - Zero-allocation stack-buffered canonical URI, query string, headers, and
  #   string-to-sign hashing directly into OpenSSL `SHA256_CTX`.
  #
  # ```
  # req = HTTP::Request.new(
  #   "GET",
  #   "/my-bucket/hello.txt",
  #   HTTP::Headers{"Host" => "s3.us-east-1.amazonaws.com"},
  # )
  # signer = ObjectStore::S3SigV4.new(
  #   region: "us-east-1",
  #   access_key: "AKIAIOSFODNN7EXAMPLE",
  #   secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
  # )
  # signer.sign(req)
  # req.headers["Authorization"] # => "AWS4-HMAC-SHA256 Credential=..."
  # ```
  class S3SigV4
    # SigV4 algorithm identifier (`"AWS4-HMAC-SHA256"`).
    ALGORITHM = "AWS4-HMAC-SHA256"
    # Precomputed lowercase hex SHA-256 digest of an empty request payload.
    EMPTY_PAYLOAD_SHA256 = "e3b0c44298fc1c149afbf4c8996fb92427ae41e4649b934ca495991b7852b855"

    private HEX_LOWER  = "0123456789abcdef".to_slice
    private HEX_UPPER  = "0123456789ABCDEF".to_slice
    private TWO_DIGITS = "00010203040506070809101112131415161718192021222324252627282930313233343536373839404142434445464748495051525354555657585960616263646566676869707172737475767778798081828384858687888990919293949596979899".to_slice

    # RFC 3986 unreserved characters: A-Z, a-z, 0-9, '-', '_', '.', '~'
    private UNRESERVED_TABLE = begin
      tbl = StaticArray(UInt8, 256).new(0_u8)
      ('A'.ord..'Z'.ord).each { |c| tbl[c] = 1_u8 }
      ('a'.ord..'z'.ord).each { |c| tbl[c] = 1_u8 }
      ('0'.ord..'9'.ord).each { |c| tbl[c] = 1_u8 }
      tbl['-'.ord] = 1_u8
      tbl['_'.ord] = 1_u8
      tbl['.'.ord] = 1_u8
      tbl['~'.ord] = 1_u8
      tbl
    end

    # Hex digit decode table (0..15 valid, 0xFF invalid)
    private HEX_DECODE_TABLE = begin
      tbl = StaticArray(UInt8, 256).new(0xff_u8)
      10.times { |i| tbl['0'.ord + i] = i.to_u8 }
      6.times { |i| tbl['A'.ord + i] = (10 + i).to_u8 }
      6.times { |i| tbl['a'.ord + i] = (10 + i).to_u8 }
      tbl
    end

    # Headers excluded from SigV4 signing (matches AWS SDK & `Awscr::Signer::HeaderCollection`).
    private BLACKLIST_HEADERS = StaticArray[
      "accept",
      "authorization",
      "cache-control",
      "content-length",
      "expect",
      "from",
      "if-match",
      "if-modified-since",
      "if-none-match",
      "if-range",
      "if-unmodified-since",
      "max-forwards",
      "pragma",
      "proxy-authorization",
      "referer",
      "te",
      "user-agent",
    ]

    private class CachedDate
      getter unix_sec : Int64
      getter amz_date : String
      getter date_stamp : String

      def initialize(@unix_sec : Int64, @amz_date : String, @date_stamp : String)
      end
    end

    private class CachedSigningKey
      getter secret_key : String
      getter date_stamp : String
      getter region : String
      getter service : String
      getter scope : String
      getter inner_ctx : LibCrypto::S3SHA256Ctx
      getter outer_ctx : LibCrypto::S3SHA256Ctx

      def initialize(
        @secret_key : String,
        @date_stamp : String,
        @region : String,
        @service : String,
      )
        @scope = "#{@date_stamp}/#{@region}/#{@service}/aws4_request"

        # kDate = HMAC("AWS4" + secret_key, date_stamp)
        aws4_len = 4 + @secret_key.bytesize
        k_date = if aws4_len <= 128
                   kbuf = uninitialized UInt8[128]
                   kbuf.to_unsafe[0] = 'A'.ord.to_u8
                   kbuf.to_unsafe[1] = 'W'.ord.to_u8
                   kbuf.to_unsafe[2] = 'S'.ord.to_u8
                   kbuf.to_unsafe[3] = '4'.ord.to_u8
                   (kbuf.to_unsafe + 4).copy_from(@secret_key.to_unsafe, @secret_key.bytesize) if @secret_key.bytesize > 0
                   S3SigV4.hmac_sha256_raw(kbuf.to_unsafe, aws4_len, @date_stamp.to_unsafe, @date_stamp.bytesize)
                 else
                   full = "AWS4#{@secret_key}"
                   S3SigV4.hmac_sha256_raw(full.to_unsafe, full.bytesize, @date_stamp.to_unsafe, @date_stamp.bytesize)
                 end

        # kRegion = HMAC(kDate, region)
        k_region = S3SigV4.hmac_sha256_raw(k_date.to_unsafe, 32, @region.to_unsafe, @region.bytesize)
        # kService = HMAC(kRegion, service)
        k_service = S3SigV4.hmac_sha256_raw(k_region.to_unsafe, 32, @service.to_unsafe, @service.bytesize)
        # kSigning = HMAC(kService, "aws4_request")
        req_term = "aws4_request"
        k_signing = S3SigV4.hmac_sha256_raw(k_service.to_unsafe, 32, req_term.to_unsafe, req_term.bytesize)

        # Precompute ipad/opad SHA-256 midstates for kSigning (32 bytes, zero-padded to 64)
        ipad = uninitialized UInt8[64]
        opad = uninitialized UInt8[64]
        i = 0
        while i < 32
          b = k_signing.to_unsafe[i]
          ipad.to_unsafe[i] = b ^ 0x36_u8
          opad.to_unsafe[i] = b ^ 0x5c_u8
          i += 1
        end
        while i < 64
          ipad.to_unsafe[i] = 0x36_u8
          opad.to_unsafe[i] = 0x5c_u8
          i += 1
        end

        inner = uninitialized LibCrypto::S3SHA256Ctx
        LibCrypto.s3_sha256_init(pointerof(inner))
        LibCrypto.s3_sha256_update(pointerof(inner), ipad.to_unsafe, 64)
        @inner_ctx = inner

        outer = uninitialized LibCrypto::S3SHA256Ctx
        LibCrypto.s3_sha256_init(pointerof(outer))
        LibCrypto.s3_sha256_update(pointerof(outer), opad.to_unsafe, 64)
        @outer_ctx = outer
      end

      @[AlwaysInline]
      def matches?(secret_key : String, date_stamp : String, region : String, service : String) : Bool
        (@date_stamp.same?(date_stamp) || @date_stamp == date_stamp) &&
          (@region.same?(region) || @region == region) &&
          (@service.same?(service) || @service == service) &&
          (@secret_key.same?(secret_key) || @secret_key == secret_key)
      end
    end

    private MAX_CACHED_KEYS = 32

    @@date_cache = Atomic(CachedDate?).new(nil)
    @@hot_key_cache = Atomic(CachedSigningKey?).new(nil)
    @@key_cache_mutex = Sync::Mutex.new
    @@key_cache = [] of CachedSigningKey

    private struct StackSha256Writer
      @ctx : LibCrypto::S3SHA256Ctx
      @buf : StaticArray(UInt8, 512)
      @pos : Int32

      def initialize
        @ctx = uninitialized LibCrypto::S3SHA256Ctx
        @buf = uninitialized UInt8[512]
        @pos = 0
        LibCrypto.s3_sha256_init(pointerof(@ctx))
      end

      @[AlwaysInline]
      def flush : Nil
        if @pos > 0
          LibCrypto.s3_sha256_update(pointerof(@ctx), @buf.to_unsafe, @pos)
          @pos = 0
        end
      end

      @[AlwaysInline]
      def write_byte(b : UInt8) : Nil
        flush if @pos == 512
        @buf.to_unsafe[@pos] = b
        @pos += 1
      end

      @[AlwaysInline]
      def write_bytes(ptr : Pointer(UInt8), len : Int32) : Nil
        return if len <= 0
        if @pos + len <= 512
          (@buf.to_unsafe + @pos).copy_from(ptr, len)
          @pos += len
        else
          flush
          if len >= 512
            LibCrypto.s3_sha256_update(pointerof(@ctx), ptr, len)
          else
            @buf.to_unsafe.copy_from(ptr, len)
            @pos = len
          end
        end
      end

      @[AlwaysInline]
      def write_str(str : String) : Nil
        write_bytes(str.to_unsafe, str.bytesize)
      end

      def final_hex_into(dest64 : Pointer(UInt8)) : Nil
        flush
        digest = uninitialized UInt8[32]
        LibCrypto.s3_sha256_final(digest.to_unsafe, pointerof(@ctx))
        S3SigV4.encode_hex_64(digest, dest64)
      end

      def write_canonical_uri(ptr : Pointer(UInt8), len : Int32, encode_path : Bool) : Nil
        if len == 0
          write_byte('/'.ord.to_u8)
          return
        end
        unless encode_path
          write_bytes(ptr, len)
          return
        end
        unres = UNRESERVED_TABLE.to_unsafe
        hex = HEX_UPPER.to_unsafe
        start = 0
        i = 0
        while i < len
          b = ptr[i]
          if unres[b] == 0_u8 && b != '/'.ord.to_u8
            write_bytes(ptr + start, i - start) if i > start
            write_byte('%'.ord.to_u8)
            write_byte(hex[b >> 4])
            write_byte(hex[b & 0x0f_u8])
            start = i + 1
          end
          i += 1
        end
        write_bytes(ptr + start, len - start) if start < len
      end

      def write_canonical_query(q_ptr : Pointer(UInt8), q_len : Int32) : Nil
        spans = uninitialized ParamSpan[32]
        enc_buf = uninitialized UInt8[2048]
        enc_ptr = enc_buf.to_unsafe
        enc_pos = 0
        count = 0

        p = 0
        overflow = false
        while p < q_len
          amp = p
          while amp < q_len && q_ptr[amp] != '&'.ord.to_u8
            amp += 1
          end
          seg_len = amp - p
          if seg_len > 0
            if count >= 32
              overflow = true
              break
            end
            eq = p
            while eq < amp && q_ptr[eq] != '='.ord.to_u8
              eq += 1
            end
            k_start = enc_pos
            k_end = S3SigV4.canonicalize_query_component(q_ptr + p, eq - p, enc_ptr, enc_pos, 2048)
            if k_end < 0
              overflow = true
              break
            end
            enc_pos = k_end
            v_start = enc_pos
            if eq < amp
              v_end = S3SigV4.canonicalize_query_component(q_ptr + eq + 1, amp - eq - 1, enc_ptr, enc_pos, 2048)
              if v_end < 0
                overflow = true
                break
              end
              enc_pos = v_end
            end
            spans.to_unsafe[count] = ParamSpan.new(k_start, k_end - k_start, v_start, enc_pos - v_start)
            count += 1
          end
          p = amp + 1
        end

        if overflow
          pairs = [] of {String, String}
          raw_q = String.new(Slice.new(q_ptr, q_len))
          URI::Params.parse(raw_q).each do |k, v|
            pairs << {URI.encode_www_form(k, space_to_plus: false), URI.encode_www_form(v, space_to_plus: false)}
          end
          pairs.sort!
          pairs.each_with_index do |(k, v), idx|
            write_byte('&'.ord.to_u8) if idx > 0
            write_str(k)
            write_byte('='.ord.to_u8)
            write_str(v)
          end
          return
        end

        return if count == 0

        sp = spans.to_unsafe
        i = 1
        while i < count
          cur = sp[i]
          j = i - 1
          while j >= 0
            prev = sp[j]
            cmp = S3SigV4.compare_slices(enc_ptr + prev.k_off, prev.k_len, enc_ptr + cur.k_off, cur.k_len)
            if cmp == 0
              cmp = S3SigV4.compare_slices(enc_ptr + prev.v_off, prev.v_len, enc_ptr + cur.v_off, cur.v_len)
            end
            break if cmp <= 0
            sp[j + 1] = prev
            j -= 1
          end
          sp[j + 1] = cur
          i += 1
        end

        i = 0
        while i < count
          write_byte('&'.ord.to_u8) if i > 0
          cur = sp[i]
          write_bytes(enc_ptr + cur.k_off, cur.k_len)
          write_byte('='.ord.to_u8)
          write_bytes(enc_ptr + cur.v_off, cur.v_len)
          i += 1
        end
      end

      def write_clean_header_value(val : String) : Nil
        ptr = val.to_unsafe
        len = val.bytesize
        s = 0
        e = len
        while s < e && (ptr[s] == ' '.ord.to_u8 || ptr[s] == '\t'.ord.to_u8 || ptr[s] == '\r'.ord.to_u8 || ptr[s] == '\n'.ord.to_u8)
          s += 1
        end
        while e > s && (ptr[e - 1] == ' '.ord.to_u8 || ptr[e - 1] == '\t'.ord.to_u8 || ptr[e - 1] == '\r'.ord.to_u8 || ptr[e - 1] == '\n'.ord.to_u8)
          e -= 1
        end

        i = s
        clean = true
        prev_space = false
        while i < e
          b = ptr[i]
          if b == ' '.ord.to_u8
            if prev_space
              clean = false
              break
            end
            prev_space = true
          elsif b == '\n'.ord.to_u8
            clean = false
            break
          else
            prev_space = false
          end
          i += 1
        end

        if clean
          write_bytes(ptr + s, e - s)
          return
        end

        first_line = true
        p = s
        while p < e
          nl = p
          while nl < e && ptr[nl] != '\n'.ord.to_u8
            nl += 1
          end
          ls = p
          le = nl
          while ls < le && (ptr[ls] == ' '.ord.to_u8 || ptr[ls] == '\t'.ord.to_u8 || ptr[ls] == '\r'.ord.to_u8)
            ls += 1
          end
          while le > ls && (ptr[le - 1] == ' '.ord.to_u8 || ptr[le - 1] == '\t'.ord.to_u8 || ptr[le - 1] == '\r'.ord.to_u8)
            le -= 1
          end
          write_byte(','.ord.to_u8) unless first_line
          first_line = false
          in_sp = false
          k = ls
          while k < le
            c = ptr[k]
            if c == ' '.ord.to_u8
              unless in_sp
                write_byte(c)
                in_sp = true
              end
            else
              write_byte(c)
              in_sp = false
            end
            k += 1
          end
          p = nl + 1
        end
      end

      def write_canonical_headers(
        headers : HTTP::Headers,
        signed_buf : Pointer(UInt8),
        signed_cap : Int32,
      ) : Int32
        entries = uninitialized HeaderSpan[32]
        name_buf = uninitialized UInt8[1024]
        name_ptr = name_buf.to_unsafe
        name_pos = 0
        count = 0
        overflow = false

        headers.each do |k, v|
          k_len = k.bytesize
          if count >= 32 || name_pos + k_len > 1024
            overflow = true
            break
          end
          k_ptr = k.to_unsafe
          i = 0
          while i < k_len
            b = k_ptr[i]
            name_ptr[name_pos + i] = (b >= 'A'.ord.to_u8 && b <= 'Z'.ord.to_u8) ? (b + 32_u8) : b
            i += 1
          end
          next if S3SigV4.blacklisted_header?(name_ptr + name_pos, k_len)

          entries.to_unsafe[count] = HeaderSpan.new(name_pos, k_len, v)
          name_pos += k_len
          count += 1
        end

        if overflow
          list = [] of {String, String | Array(String)}
          headers.each do |k, v|
            lk = k.downcase
            next if S3SigV4.blacklisted_header?(lk.to_unsafe, lk.bytesize)
            list << {lk, v}
          end
          list.sort_by!(&.[0])
          list.each do |lk, v|
            write_str(lk)
            write_byte(':'.ord.to_u8)
            case v
            when String
              write_clean_header_value(v)
            when Array(String)
              v.each_with_index do |item, idx|
                write_byte(','.ord.to_u8) if idx > 0
                write_clean_header_value(item)
              end
            end
            write_byte('\n'.ord.to_u8)
          end
          return -1
        end

        ep = entries.to_unsafe
        i = 1
        while i < count
          cur = ep[i]
          j = i - 1
          while j >= 0
            prev = ep[j]
            cmp = S3SigV4.compare_slices(name_ptr + prev.name_off, prev.name_len, name_ptr + cur.name_off, cur.name_len)
            break if cmp <= 0
            ep[j + 1] = prev
            j -= 1
          end
          ep[j + 1] = cur
          i += 1
        end

        sh_pos = 0
        i = 0
        while i < count
          cur = ep[i]
          n_ptr = name_ptr + cur.name_off
          n_len = cur.name_len

          write_bytes(n_ptr, n_len)
          write_byte(':'.ord.to_u8)
          val = cur.value
          case val
          when String
            write_clean_header_value(val)
          when Array(String)
            val.each_with_index do |item, idx|
              write_byte(','.ord.to_u8) if idx > 0
              write_clean_header_value(item)
            end
          end
          write_byte('\n'.ord.to_u8)

          if sh_pos >= 0
            need = (i > 0 ? 1 : 0) + n_len
            if sh_pos + need <= signed_cap
              if i > 0
                signed_buf[sh_pos] = ';'.ord.to_u8
                sh_pos += 1
              end
              (signed_buf + sh_pos).copy_from(n_ptr, n_len)
              sh_pos += n_len
            else
              sh_pos = -1
            end
          end

          i += 1
        end

        sh_pos
      end
    end

    private struct ParamSpan
      getter k_off : Int32
      getter k_len : Int32
      getter v_off : Int32
      getter v_len : Int32

      def initialize(@k_off : Int32, @k_len : Int32, @v_off : Int32, @v_len : Int32)
      end
    end

    private struct HeaderSpan
      getter name_off : Int32
      getter name_len : Int32
      getter value : String | Array(String)

      def initialize(@name_off : Int32, @name_len : Int32, @value : String | Array(String))
      end
    end

    # AWS SigV4 service name (defaults to `"s3"`).
    getter service : String
    # AWS region used in the credential scope (e.g. `"us-east-1"` or `"auto"`).
    getter region : String
    # AWS access key ID embedded in the `Authorization` header.
    getter access_key : String
    # AWS secret access key used to derive the daily signing key.
    getter secret_key : String
    # Optional STS session token sent via `X-Amz-Security-Token`.
    getter session_token : String?

    # Creates a reusable SigV4 signer bound to fixed credentials and scope.
    def initialize(
      @region : String,
      @access_key : String,
      @secret_key : String,
      @session_token : String? = nil,
      @service : String = "s3",
    )
    end

    # Signs *request* in-place with AWS SigV4 (`AWS4-HMAC-SHA256`) headers
    # (`Authorization`, `X-Amz-Date`, optional `X-Amz-Security-Token`, and
    # `X-Amz-Content-Sha256` when *add_sha* is `true`) and returns *request*.
    #
    # Set *encode_path* to `false` (default) when `request.resource` is already
    # RFC 3986 percent-encoded (matching S3 single-encoding rules). Pass *now*
    # to override the signing timestamp (useful in deterministic tests).
    def sign(
      request : HTTP::Request,
      add_sha : Bool = true,
      encode_path : Bool = false,
      now : Time = Time.utc,
    ) : HTTP::Request
      S3SigV4.sign(
        request: request,
        region: @region,
        access_key: @access_key,
        secret_key: @secret_key,
        session_token: @session_token,
        service: @service,
        add_sha: add_sha,
        encode_path: encode_path,
        now: now,
      )
    end

    # Stateless class-level entry point that signs *request* in-place while
    # sharing the thread-safe daily signing-key and per-second UTC date caches.
    #
    # - *add_sha*: When `true` (default), computes and sets `X-Amz-Content-Sha256`
    #   if not already present on `request.headers`.
    # - *encode_path*: When `true`, RFC 3986 percent-encodes the canonical URI
    #   path; keep `false` when the request path is already encoded.
    # - *now*: Signing timestamp (defaults to `Time.utc`) unless `X-Amz-Date`
    #   or `Date` is already set on `request.headers`.
    #
    # ```
    # req = HTTP::Request.new(
    #   "PUT",
    #   "/my-bucket/key.txt",
    #   HTTP::Headers{"Host" => "s3.us-east-1.amazonaws.com"},
    #   body: "payload",
    # )
    # ObjectStore::S3SigV4.sign(
    #   request: req,
    #   region: "us-east-1",
    #   access_key: "AKIAIOSFODNN7EXAMPLE",
    #   secret_key: "wJalrXUtnFEMI/K7MDENG/bPxRfiCYEXAMPLEKEY",
    # )
    # ```
    def self.sign(
      request : HTTP::Request,
      region : String,
      access_key : String,
      secret_key : String,
      session_token : String? = nil,
      service : String = "s3",
      add_sha : Bool = true,
      encode_path : Bool = false,
      now : Time = Time.utc,
    ) : HTTP::Request
      headers = request.headers

      if token = session_token
        headers["X-Amz-Security-Token"] = token
      end

      # Match AWS / Awscr::Signer Date -> X-Amz-Date handling
      amz_date : String
      date_stamp : String
      if existing_amz = headers["X-Amz-Date"]?
        headers.delete("Date")
        amz_date = existing_amz
        date_stamp = amz_date.bytesize >= 8 ? amz_date.byte_slice(0, 8) : amz_date
      elsif date_hdr = headers.delete("Date")
        headers["X-Amz-Date"] = date_hdr
        amz_date = date_hdr
        date_stamp = amz_date.bytesize >= 8 ? amz_date.byte_slice(0, 8) : amz_date
      else
        cached_date = format_amz_date_cached(now)
        amz_date = cached_date.amz_date
        date_stamp = cached_date.date_stamp
        headers["X-Amz-Date"] = amz_date
      end

      # Payload SHA-256
      payload_hash = headers["X-Amz-Content-Sha256"]?
      if payload_hash.nil?
        payload_hash = compute_payload_sha256(request.body)
        headers["X-Amz-Content-Sha256"] = payload_hash if add_sha
      end

      # Build Canonical Request & stream directly into SHA-256
      w = StackSha256Writer.new
      w.write_str(request.method)
      w.write_byte('\n'.ord.to_u8)

      # Split resource into path and optional query string without allocating
      res = request.resource
      res_ptr = res.to_unsafe
      res_len = res.bytesize
      q_idx = find_byte(res_ptr, res_len, '?'.ord.to_u8)
      path_len = q_idx >= 0 ? q_idx : res_len

      w.write_canonical_uri(res_ptr, path_len, encode_path)
      w.write_byte('\n'.ord.to_u8)

      if q_idx >= 0 && q_idx + 1 < res_len
        w.write_canonical_query(res_ptr + q_idx + 1, res_len - q_idx - 1)
      end
      w.write_byte('\n'.ord.to_u8)

      # Canonical headers + signed headers list (stack-allocated for <= 32 headers)
      signed_hdrs_buf = uninitialized UInt8[1024]
      signed_hdrs_len = w.write_canonical_headers(headers, signed_hdrs_buf.to_unsafe, 1024)
      w.write_byte('\n'.ord.to_u8)

      if signed_hdrs_len >= 0
        w.write_bytes(signed_hdrs_buf.to_unsafe, signed_hdrs_len)
      else
        signed_hdrs_str = build_signed_headers_fallback(headers)
        w.write_str(signed_hdrs_str)
      end
      w.write_byte('\n'.ord.to_u8)
      w.write_str(payload_hash)

      canon_hash_hex = uninitialized UInt8[64]
      w.final_hex_into(canon_hash_hex.to_unsafe)

      # Look up cached daily signing key (eliminates 4 of 5 HMACs per request!)
      signing_key = lookup_signing_key(secret_key, date_stamp, region, service)
      scope = signing_key.scope

      # Stream String-to-Sign directly into kSigning's precomputed HMAC inner_ctx:
      # "AWS4-HMAC-SHA256\n<amz_date>\n<scope>\n<canon_hash_hex>"
      inner_ctx = signing_key.inner_ctx
      sts_buf = uninitialized UInt8[256]
      sts_len = 17 + amz_date.bytesize + 1 + scope.bytesize + 1 + 64
      if sts_len <= 256
        sp = sts_buf.to_unsafe
        p = 0
        sp.copy_from("AWS4-HMAC-SHA256\n".to_unsafe, 17)
        p = 17
        (sp + p).copy_from(amz_date.to_unsafe, amz_date.bytesize)
        p += amz_date.bytesize
        sp[p] = '\n'.ord.to_u8
        p += 1
        (sp + p).copy_from(scope.to_unsafe, scope.bytesize)
        p += scope.bytesize
        sp[p] = '\n'.ord.to_u8
        p += 1
        (sp + p).copy_from(canon_hash_hex.to_unsafe, 64)
        p += 64
        LibCrypto.s3_sha256_update(pointerof(inner_ctx), sp, p)
      else
        nl = '\n'.ord.to_u8
        LibCrypto.s3_sha256_update(pointerof(inner_ctx), "AWS4-HMAC-SHA256\n".to_unsafe, 17)
        LibCrypto.s3_sha256_update(pointerof(inner_ctx), amz_date.to_unsafe, amz_date.bytesize)
        LibCrypto.s3_sha256_update(pointerof(inner_ctx), pointerof(nl), 1)
        LibCrypto.s3_sha256_update(pointerof(inner_ctx), scope.to_unsafe, scope.bytesize)
        LibCrypto.s3_sha256_update(pointerof(inner_ctx), pointerof(nl), 1)
        LibCrypto.s3_sha256_update(pointerof(inner_ctx), canon_hash_hex.to_unsafe, 64)
      end

      inner_hash = uninitialized UInt8[32]
      LibCrypto.s3_sha256_final(inner_hash.to_unsafe, pointerof(inner_ctx))

      outer_ctx = signing_key.outer_ctx
      LibCrypto.s3_sha256_update(pointerof(outer_ctx), inner_hash.to_unsafe, 32)
      sig_digest = uninitialized UInt8[32]
      LibCrypto.s3_sha256_final(sig_digest.to_unsafe, pointerof(outer_ctx))

      # Format Authorization header in a single exact-size String allocation
      if signed_hdrs_len >= 0
        sh_ptr = signed_hdrs_buf.to_unsafe
        sh_len = signed_hdrs_len
      else
        fallback_sh = build_signed_headers_fallback(headers)
        sh_ptr = fallback_sh.to_unsafe
        sh_len = fallback_sh.bytesize
      end

      # "AWS4-HMAC-SHA256 Credential=" (28) + access_key + "/" (1) + scope + ", SignedHeaders=" (16) + sh + ", Signature=" (12) + 64
      auth_len = 28 + access_key.bytesize + 1 + scope.bytesize + 16 + sh_len + 12 + 64
      auth_header = String.new(auth_len) do |buf|
        pos = 0
        buf.copy_from("AWS4-HMAC-SHA256 Credential=".to_unsafe, 28)
        pos = 28
        (buf + pos).copy_from(access_key.to_unsafe, access_key.bytesize) if access_key.bytesize > 0
        pos += access_key.bytesize
        buf[pos] = '/'.ord.to_u8
        pos += 1
        (buf + pos).copy_from(scope.to_unsafe, scope.bytesize)
        pos += scope.bytesize
        (buf + pos).copy_from(", SignedHeaders=".to_unsafe, 16)
        pos += 16
        (buf + pos).copy_from(sh_ptr, sh_len) if sh_len > 0
        pos += sh_len
        (buf + pos).copy_from(", Signature=".to_unsafe, 12)
        pos += 12
        encode_hex_64(sig_digest, buf + pos)
        pos += 64
        {pos, pos}
      end

      headers["Authorization"] = auth_header
      request
    end

    # :nodoc:
    @[AlwaysInline]
    protected def self.encode_hex_64(digest : StaticArray(UInt8, 32), dest : Pointer(UInt8)) : Nil
      hex_ptr = HEX_LOWER.to_unsafe
      d_ptr = digest.to_unsafe
      i = 0
      while i < 32
        b = d_ptr[i]
        dest[i << 1] = hex_ptr[b >> 4]
        dest[(i << 1) | 1] = hex_ptr[b & 0x0f_u8]
        i += 1
      end
    end

    # :nodoc:
    protected def self.hmac_sha256_raw(
      key_ptr : Pointer(UInt8),
      key_len : Int32,
      data_ptr : Pointer(UInt8),
      data_len : Int32,
    ) : StaticArray(UInt8, 32)
      key_block = StaticArray(UInt8, 64).new(0_u8)
      if key_len > 64
        LibCrypto.s3_sha256(key_ptr, key_len, key_block.to_unsafe)
      elsif key_len > 0
        key_block.to_unsafe.copy_from(key_ptr, key_len)
      end

      ipad = uninitialized UInt8[64]
      opad = uninitialized UInt8[64]
      64.times do |i|
        b = key_block.to_unsafe[i]
        ipad.to_unsafe[i] = b ^ 0x36_u8
        opad.to_unsafe[i] = b ^ 0x5c_u8
      end

      ctx = uninitialized LibCrypto::S3SHA256Ctx
      LibCrypto.s3_sha256_init(pointerof(ctx))
      LibCrypto.s3_sha256_update(pointerof(ctx), ipad.to_unsafe, 64)
      LibCrypto.s3_sha256_update(pointerof(ctx), data_ptr, data_len) if data_len > 0
      inner_hash = uninitialized UInt8[32]
      LibCrypto.s3_sha256_final(inner_hash.to_unsafe, pointerof(ctx))

      LibCrypto.s3_sha256_init(pointerof(ctx))
      LibCrypto.s3_sha256_update(pointerof(ctx), opad.to_unsafe, 64)
      LibCrypto.s3_sha256_update(pointerof(ctx), inner_hash.to_unsafe, 32)
      out_digest = uninitialized UInt8[32]
      LibCrypto.s3_sha256_final(out_digest.to_unsafe, pointerof(ctx))
      out_digest
    end

    private def self.lookup_signing_key(
      secret_key : String,
      date_stamp : String,
      region : String,
      service : String,
    ) : CachedSigningKey
      if hot = @@hot_key_cache.get(:acquire)
        return hot if hot.matches?(secret_key, date_stamp, region, service)
      end

      @@key_cache_mutex.synchronize do
        @@key_cache.each do |entry|
          if entry.matches?(secret_key, date_stamp, region, service)
            @@hot_key_cache.set(entry, :release)
            return entry
          end
        end

        created = CachedSigningKey.new(secret_key, date_stamp, region, service)
        @@key_cache.shift if @@key_cache.size >= MAX_CACHED_KEYS
        @@key_cache << created
        @@hot_key_cache.set(created, :release)
        created
      end
    end

    private def self.format_amz_date_cached(now : Time) : CachedDate
      ts_utc = now.utc? ? now : now.to_utc
      unix_sec = ts_utc.to_unix
      if cached = @@date_cache.get(:acquire)
        return cached if cached.unix_sec == unix_sec
      end

      amz_date : String
      date_stamp : String
      if unix_sec >= 0_i64 && unix_sec < 253_402_300_800_i64
        z = (unix_sec // 86_400_i64) + 719_468_i64
        era = z // 146_097_i64
        doe = z - era * 146_097_i64
        yoe = (doe - doe // 1460_i64 + doe // 36_524_i64 - doe // 146_096_i64) // 365_i64
        y = (yoe + era * 400_i64).to_i32
        doy = doe - (365_i64 * yoe + yoe // 4_i64 - yoe // 100_i64)
        mp = (5_i64 * doy + 2_i64) // 153_i64
        d = (doy - (153_i64 * mp + 2_i64) // 5_i64 + 1_i64).to_i32
        m = (mp < 10_i64 ? mp + 3_i64 : mp - 9_i64).to_i32
        y += 1 if m <= 2

        sec_of_day = (unix_sec % 86_400_i64).to_i32
        hour = sec_of_day // 3600
        rem = sec_of_day - hour * 3600
        minute = rem // 60
        second = rem - minute * 60

        td = TWO_DIGITS.to_unsafe
        yh = (y // 100) << 1
        yl = (y % 100) << 1
        mi = m << 1
        di = d << 1
        hi = hour << 1
        mni = minute << 1
        si = second << 1

        amz_date = String.new(16) do |b|
          b[0] = td[yh]
          b[1] = td[yh + 1]
          b[2] = td[yl]
          b[3] = td[yl + 1]
          b[4] = td[mi]
          b[5] = td[mi + 1]
          b[6] = td[di]
          b[7] = td[di + 1]
          b[8] = 'T'.ord.to_u8
          b[9] = td[hi]
          b[10] = td[hi + 1]
          b[11] = td[mni]
          b[12] = td[mni + 1]
          b[13] = td[si]
          b[14] = td[si + 1]
          b[15] = 'Z'.ord.to_u8
          {16, 16}
        end
        date_stamp = amz_date.byte_slice(0, 8)
      else
        amz_date = ts_utc.to_s("%Y%m%dT%H%M%SZ")
        date_stamp = amz_date.byte_slice(0, 8)
      end

      entry = CachedDate.new(unix_sec, amz_date, date_stamp)
      @@date_cache.set(entry, :release)
      entry
    end

    private def self.compute_payload_sha256(body : IO | String | Nil) : String
      case body
      when Nil
        EMPTY_PAYLOAD_SHA256
      when String
        return EMPTY_PAYLOAD_SHA256 if body.empty?
        digest = uninitialized UInt8[32]
        LibCrypto.s3_sha256(body.to_unsafe, body.bytesize, digest.to_unsafe)
        String.new(64) do |buf|
          encode_hex_64(digest, buf)
          {64, 64}
        end
      when IO::Memory
        raw = body.to_slice
        pos = body.pos
        slice = if pos <= 0
                  raw
                elsif pos >= raw.size
                  Bytes.empty
                else
                  raw[pos..]
                end
        return EMPTY_PAYLOAD_SHA256 if slice.empty?
        digest = uninitialized UInt8[32]
        LibCrypto.s3_sha256(slice.to_unsafe, slice.size, digest.to_unsafe)
        String.new(64) do |buf|
          encode_hex_64(digest, buf)
          {64, 64}
        end
      when IO
        ctx = uninitialized LibCrypto::S3SHA256Ctx
        LibCrypto.s3_sha256_init(pointerof(ctx))
        buf = uninitialized UInt8[16_384]
        total = 0_i64
        while (n = body.read(buf.to_slice)) > 0
          LibCrypto.s3_sha256_update(pointerof(ctx), buf.to_unsafe, n)
          total += n
        end
        body.rewind
        return EMPTY_PAYLOAD_SHA256 if total == 0_i64
        digest = uninitialized UInt8[32]
        LibCrypto.s3_sha256_final(digest.to_unsafe, pointerof(ctx))
        String.new(64) do |out_buf|
          encode_hex_64(digest, out_buf)
          {64, 64}
        end
      else
        EMPTY_PAYLOAD_SHA256
      end
    end

    @[AlwaysInline]
    private def self.find_byte(ptr : Pointer(UInt8), len : Int32, target : UInt8) : Int32
      i = 0
      while i < len
        return i if ptr[i] == target
        i += 1
      end
      -1
    end

    # :nodoc:
    # Decodes a `application/x-www-form-urlencoded` query component (`+` -> space, `%XX` -> byte)
    # and re-encodes it with AWS SigV4 RFC 3986 percent-encoding (`%20` for space, uppercase hex)
    # directly into `dest`. Returns new write offset, or -1 if `dest` capacity is exceeded.
    protected def self.canonicalize_query_component(
      src : Pointer(UInt8),
      len : Int32,
      dest : Pointer(UInt8),
      pos : Int32,
      cap : Int32,
    ) : Int32
      unres = UNRESERVED_TABLE.to_unsafe
      hex_dec = HEX_DECODE_TABLE.to_unsafe
      hex_up = HEX_UPPER.to_unsafe
      i = 0
      w = pos
      while i < len
        b = src[i]
        decoded : UInt8
        if b == '+'.ord.to_u8
          decoded = ' '.ord.to_u8
          i += 1
        elsif b == '%'.ord.to_u8 && i + 2 < len
          hi = hex_dec[src[i + 1]]
          lo = hex_dec[src[i + 2]]
          if hi != 0xff_u8 && lo != 0xff_u8
            decoded = (hi << 4) | lo
            i += 3
          else
            decoded = b
            i += 1
          end
        else
          decoded = b
          i += 1
        end

        if unres[decoded] != 0_u8
          return -1 if w + 1 > cap
          dest[w] = decoded
          w += 1
        else
          return -1 if w + 3 > cap
          dest[w] = '%'.ord.to_u8
          dest[w + 1] = hex_up[decoded >> 4]
          dest[w + 2] = hex_up[decoded & 0x0f_u8]
          w += 3
        end
      end
      w
    end

    # :nodoc:
    @[AlwaysInline]
    protected def self.compare_slices(a : Pointer(UInt8), a_len : Int32, b : Pointer(UInt8), b_len : Int32) : Int32
      min_len = a_len < b_len ? a_len : b_len
      i = 0
      while i < min_len
        diff = a[i].to_i32 - b[i].to_i32
        return diff unless diff == 0
        i += 1
      end
      a_len - b_len
    end

    # :nodoc:
    protected def self.blacklisted_header?(name_ptr : Pointer(UInt8), name_len : Int32) : Bool
      # Binary search over sorted BLACKLIST_HEADERS (17 entries)
      lo = 0
      hi = BLACKLIST_HEADERS.size - 1
      while lo <= hi
        mid = (lo + hi) >> 1
        entry = BLACKLIST_HEADERS.to_unsafe[mid]
        cmp = compare_slices(name_ptr, name_len, entry.to_unsafe, entry.bytesize)
        if cmp == 0
          return true
        elsif cmp < 0
          hi = mid - 1
        else
          lo = mid + 1
        end
      end
      false
    end

    private def self.build_signed_headers_fallback(headers : HTTP::Headers) : String
      names = [] of String
      headers.each do |k, _v|
        lk = k.downcase
        names << lk unless blacklisted_header?(lk.to_unsafe, lk.bytesize)
      end
      names.sort!
      names.join(';')
    end
  end
end
