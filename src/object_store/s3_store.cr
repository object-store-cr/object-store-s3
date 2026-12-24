require "base64"
require "digest/md5"
require "http/client"
require "openssl"
require "sync"
require "uri"
require "wait_group"
require "xml"
require "object-store"
require "./s3/credentials"
require "./s3/connection_pool"
require "./s3/multipart"
require "./s3/sigv4"

module ObjectStore
  # Production-ready AWS S3 / S3-compatible (MinIO, Cloudflare R2, LocalStack)
  # `ObjectStore` implementation (also aliased as `ObjectStore::S3`).
  #
  # ### Capabilities
  # - Streaming `RangeReadIO` for `#open_read` / `#open_read_io` (never buffers whole objects)
  # - Thread-safe `S3ConnectionPool` (`HttpConnectionPool`) with configurable timeouts & TLS
  # - Exponential backoff + jitter retries on transient network errors & `408`/`429`/`5xx`
  # - Pluggable `CredentialsProvider` (static, env, EKS IRSA / STS WebIdentity, EC2 IMDSv2)
  # - Automatic & streaming Multipart Upload (`MultipartWriter`) with abort-on-failure
  # - Atomic conditional writes (`#put_if_absent`, `#put_opts` with `PutMode`)
  # - Server-side copy (`#copy`, `#copy_if_not_exists`)
  # - Batch `#delete_many` (`POST /?delete` XML up to 1,000 keys/request with `Content-MD5`)
  # - Server-Side Encryption (`AES256` / `aws:kms` + KMS key ID)
  # - AWS SigV4 RFC 3986 path segment percent-encoding (e.g. `year=2026/...`)
  #
  # ```
  # require "object-store-s3"
  #
  # store = ObjectStore::S3.new(
  #   bucket: "analytics-lake",
  #   region: "us-east-1",
  #   path_style: false,
  # )
  # begin
  #   store.put("demo/hello.txt", "hello world".to_slice)
  #   puts String.new(store.get("demo/hello.txt"))
  # ensure
  #   store.close
  # end
  # ```
  class S3ObjectStore
    include ObjectStore

    # Default TCP/TLS connection timeout (10 seconds).
    DEFAULT_CONNECT_TIMEOUT = 10.seconds
    # Default socket read timeout (60 seconds).
    DEFAULT_READ_TIMEOUT = 60.seconds
    # Default socket write timeout (60 seconds).
    DEFAULT_WRITE_TIMEOUT = 60.seconds
    # Default maximum idle keep-alive connections retained in `S3ConnectionPool`.
    DEFAULT_MAX_POOL_SIZE = 32
    # Default maximum simultaneous in-flight HTTP connections across fibers.
    DEFAULT_MAX_ACTIVE_CONNECTIONS = 64
    # Default maximum retry attempts after the initial request.
    DEFAULT_MAX_RETRIES = 4
    # Default base delay in milliseconds for exponential backoff with jitter.
    DEFAULT_BASE_BACKOFF_MS = 100
    # Maximum backoff delay in milliseconds (30 seconds), including `Retry-After` clamping.
    DEFAULT_MAX_BACKOFF_MS = 30_000_i64
    # Default payload threshold above which `put` and `open_write` use Multipart Upload (16 MiB).
    DEFAULT_MULTIPART_THRESHOLD = 16_i64 * 1024 * 1024 # 16 MiB
    # Default part size for Multipart Upload (8 MiB).
    DEFAULT_MULTIPART_PART_SIZE = 8_i64 * 1024 * 1024 # 8 MiB
    # Default number of concurrent `UploadPart` fibers.
    DEFAULT_MULTIPART_CONCURRENCY = 4
    # Maximum number of object keys per S3 `DeleteObjects` batch request.
    MAX_BATCH_DELETE_KEYS = 1000

    # HTTP status codes automatically retried with exponential backoff.
    RETRIABLE_STATUS_CODES = {408, 429, 500, 502, 503, 504}
    # :nodoc:
    HEX_DIGITS = "0123456789ABCDEF"

    private UNRESERVED_OR_SLASH_TABLE = begin
      tbl = StaticArray(UInt8, 256).new(0_u8)
      ('A'.ord..'Z'.ord).each { |c| tbl[c] = 1_u8 }
      ('a'.ord..'z'.ord).each { |c| tbl[c] = 1_u8 }
      ('0'.ord..'9'.ord).each { |c| tbl[c] = 1_u8 }
      tbl['-'.ord] = 1_u8
      tbl['_'.ord] = 1_u8
      tbl['.'.ord] = 1_u8
      tbl['~'.ord] = 1_u8
      tbl['/'.ord] = 1_u8
      tbl
    end

    # Parsed page returned by `S3ObjectStore.parse_list_v2_xml` for an S3
    # `ListObjectsV2` XML response.
    struct ListV2Result
      # Object keys extracted from `<Key>` elements matching the requested prefix.
      getter keys : Array(String)
      # Returns `true` when `<IsTruncated>` is `true` and more pages remain.
      getter? truncated : Bool
      # Continuation token from `<NextContinuationToken>`, if present.
      getter next_continuation_token : String?

      # Creates a parsed `ListObjectsV2` page result.
      def initialize(@keys : Array(String), @truncated : Bool, @next_continuation_token : String?)
      end
    end

    # Target S3 bucket name.
    getter bucket : String
    # AWS region used for endpoint selection and SigV4 signing (e.g. `"us-east-1"` or `"auto"`).
    getter region : String
    # Optional custom S3-compatible endpoint URI (e.g. MinIO, LocalStack, Cloudflare R2).
    getter endpoint : String?
    # Returns `true` for path-style URLs (`/<bucket>/<key>`) and `false` for virtual-hosted URLs.
    getter? path_style : Bool
    # Active `CredentialsProvider` supplying SigV4 signing credentials.
    getter credentials_provider : CredentialsProvider
    # Underlying HTTP/1.1 keep-alive connection pool.
    getter connection_pool : S3ConnectionPool
    # Maximum retry attempts on transient errors and retriable status codes.
    getter max_retries : Int32
    # Base exponential-backoff delay in milliseconds.
    getter base_backoff_ms : Int32
    # Byte threshold at which uploads switch from single `PUT` to S3 Multipart Upload.
    getter multipart_threshold : Int64
    # Byte size of each uploaded part in Multipart Upload.
    getter multipart_part_size : Int64
    # Maximum concurrent `UploadPart` fibers for Multipart Upload.
    getter multipart_concurrency : Int32
    # Optional Server-Side Encryption algorithm (`"AES256"` or `"aws:kms"`).
    getter sse_algorithm : String?
    # Optional KMS key ID or ARN sent alongside `sse_algorithm: "aws:kms"`.
    getter sse_kms_key_id : String?
    # Returns `true` if HTTPS/TLS is enabled for requests.
    getter? use_tls : Bool
    # Block size (in bytes) fetched per `RangeReadIO` cache miss in `#open_read` / `#open_read_io`.
    getter range_chunk_size : Int32
    # Maximum number of chunks cached in each `RangeReadIO` LRU cache.
    getter range_max_cached_chunks : Int32

    @base_uri : URI
    @host_header : String
    @base_path : String
    @encoded_bucket : String
    @bucket_resource : String
    @object_prefix : String

    # AWS SigV4 RFC 3986 path encoding: percent-encodes every byte except
    # unreserved characters (`A-Z`, `a-z`, `0-9`, `-`, `_`, `.`, `~`) and `/`.
    # Preserves `/` segment separators while encoding `=`, spaces, `+`, `%`, etc.
    #
    # ```
    # ObjectStore::S3ObjectStore.encode_s3_path("year=2026/my file+1.parquet")
    # # => "year%3D2026/my%20file%2B1.parquet"
    # ```
    def self.encode_s3_path(path : String) : String
      len = path.bytesize
      return path if len == 0
      ptr = path.to_unsafe
      tbl = UNRESERVED_OR_SLASH_TABLE.to_unsafe

      encode_count = 0
      i = 0
      while i < len
        encode_count += 1 if tbl[ptr[i]] == 0_u8
        i += 1
      end
      return path if encode_count == 0

      out_len = len + (encode_count << 1)
      hex = HEX_DIGITS.to_unsafe
      String.new(out_len) do |buf|
        w = 0
        j = 0
        while j < len
          b = ptr[j]
          if tbl[b] != 0_u8
            buf[w] = b
            w += 1
          else
            buf[w] = '%'.ord.to_u8
            buf[w + 1] = hex[b >> 4]
            buf[w + 2] = hex[b & 0x0f_u8]
            w += 3
          end
          j += 1
        end
        {w, w}
      end
    end

    # Fast streaming XML parser for S3 `ListObjectsV2` responses.
    # Extracts `<Key>` entries (filtered by *prefix*), `<IsTruncated>`, and
    # `<NextContinuationToken>` without allocating a libxml2 DOM tree, while
    # supporting namespaces, attributes, comments, CDATA, and full XML 1.0 entities.
    #
    # When *keys* is provided, matching keys are appended into it directly to
    # avoid intermediate array allocations across paginated calls.
    #
    # ```
    # xml = %(<ListBucketResult><IsTruncated>false</IsTruncated><Contents><Key>a/1.txt</Key></Contents></ListBucketResult>)
    # result = ObjectStore::S3ObjectStore.parse_list_v2_xml(xml, prefix: "a/")
    # result.keys       # => ["a/1.txt"]
    # result.truncated? # => false
    # ```
    def self.parse_list_v2_xml(
      xml_body : String,
      prefix : String = "",
      keys : Array(String)? = nil,
    ) : ListV2Result
      out_keys = keys || Array(String).new(64)
      truncated = false
      next_token : String? = nil

      ptr = xml_body.to_unsafe
      len = xml_body.bytesize
      prefix_ptr = prefix.to_unsafe
      prefix_len = prefix.bytesize

      pos = 0
      while pos < len
        lt_ptr = LibC.memchr((ptr + pos).as(Void*), '<'.ord, (len - pos).to_u64)
        break if lt_ptr.null?
        pos = (lt_ptr.as(Pointer(UInt8)) - ptr).to_i32 + 1
        break if pos >= len

        first = ptr[pos]
        # Skip closing tags </...>, processing instructions <?...?>, and comments/CDATA <!...>
        if first == '/'.ord.to_u8 || first == '?'.ord.to_u8
          gt_ptr = LibC.memchr((ptr + pos).as(Void*), '>'.ord, (len - pos).to_u64)
          break if gt_ptr.null?
          pos = (gt_ptr.as(Pointer(UInt8)) - ptr).to_i32 + 1
          next
        elsif first == '!'.ord.to_u8
          if pos + 2 < len && ptr[pos + 1] == '-'.ord.to_u8 && ptr[pos + 2] == '-'.ord.to_u8
            # Comment <!-- ... -->
            pos += 3
            while pos + 2 < len
              if ptr[pos] == '-'.ord.to_u8 && ptr[pos + 1] == '-'.ord.to_u8 && ptr[pos + 2] == '>'.ord.to_u8
                pos += 3
                break
              end
              pos += 1
            end
          elsif pos + 7 < len && Slice.new(ptr + pos + 1, 7) == "[CDATA[".to_slice
            # CDATA <![CDATA[ ... ]]>
            pos += 8
            while pos + 2 < len
              if ptr[pos] == ']'.ord.to_u8 && ptr[pos + 1] == ']'.ord.to_u8 && ptr[pos + 2] == '>'.ord.to_u8
                pos += 3
                break
              end
              pos += 1
            end
          else
            gt_ptr = LibC.memchr((ptr + pos).as(Void*), '>'.ord, (len - pos).to_u64)
            break if gt_ptr.null?
            pos = (gt_ptr.as(Pointer(UInt8)) - ptr).to_i32 + 1
          end
          next
        end

        # Read tag name (strip namespace prefix `ns:` to get local-name)
        name_start = pos
        local_start = pos
        while pos < len
          b = ptr[pos]
          if b == '>'.ord.to_u8 || b == '/'.ord.to_u8 || b == ' '.ord.to_u8 || b == '\t'.ord.to_u8 || b == '\n'.ord.to_u8 || b == '\r'.ord.to_u8
            break
          elsif b == ':'.ord.to_u8
            local_start = pos + 1
          end
          pos += 1
        end
        local_len = pos - local_start

        # Advance to end of opening tag `>` (respecting quoted attributes)
        gt_pos = pos
        if gt_pos < len && ptr[gt_pos] != '>'.ord.to_u8
          in_quote = 0_u8
          while gt_pos < len
            c = ptr[gt_pos]
            if in_quote != 0_u8
              in_quote = 0_u8 if c == in_quote
            elsif c == '"'.ord.to_u8 || c == '\''.ord.to_u8
              in_quote = c
            elsif c == '>'.ord.to_u8
              break
            end
            gt_pos += 1
          end
        end
        break if gt_pos >= len

        self_closing = gt_pos > name_start && ptr[gt_pos - 1] == '/'.ord.to_u8
        content_start = gt_pos + 1
        pos = content_start
        next if self_closing

        # Match only the 3 local names needed for ListObjectsV2: Key (3), IsTruncated (11), NextContinuationToken (21)
        tag_kind = 0
        if local_len == 3 && ptr[local_start] == 'K'.ord.to_u8 && ptr[local_start + 1] == 'e'.ord.to_u8 && ptr[local_start + 2] == 'y'.ord.to_u8
          tag_kind = 1
        elsif local_len == 11 && Slice.new(ptr + local_start, 11) == "IsTruncated".to_slice
          tag_kind = 2
        elsif local_len == 21 && Slice.new(ptr + local_start, 21) == "NextContinuationToken".to_slice
          tag_kind = 3
        end
        next if tag_kind == 0

        # Extract element text until closing tag (supporting embedded CDATA sections)
        end_lt_ptr = LibC.memchr((ptr + content_start).as(Void*), '<'.ord, (len - content_start).to_u64)
        break if end_lt_ptr.null?
        content_end = (end_lt_ptr.as(Pointer(UInt8)) - ptr).to_i32

        if content_end + 1 < len && ptr[content_end + 1] == '/'.ord.to_u8
          # Common fast path: plain text directly before closing tag `</...>`
          raw_len = content_end - content_start
          # Advance past `</...>`
          close_gt = LibC.memchr((ptr + content_end + 2).as(Void*), '>'.ord, (len - content_end - 2).to_u64)
          pos = close_gt.null? ? len : ((close_gt.as(Pointer(UInt8)) - ptr).to_i32 + 1)

          case tag_kind
          when 1 # <Key>
            has_amp = !LibC.memchr((ptr + content_start).as(Void*), '&'.ord, raw_len.to_u64).null?
            if !has_amp
              if prefix_len == 0 || (raw_len >= prefix_len && Slice.new(ptr + content_start, prefix_len) == Slice.new(prefix_ptr, prefix_len))
                out_keys << slice_to_string_fast(ptr + content_start, raw_len)
              end
            else
              decoded = decode_xml_entities(ptr + content_start, raw_len)
              out_keys << decoded if prefix_len == 0 || decoded.starts_with?(prefix)
            end
          when 2 # <IsTruncated>
            if raw_len == 4
              b0 = ptr[content_start] | 0x20_u8
              b1 = ptr[content_start + 1] | 0x20_u8
              b2 = ptr[content_start + 2] | 0x20_u8
              b3 = ptr[content_start + 3] | 0x20_u8
              truncated = (b0 == 't'.ord.to_u8 && b1 == 'r'.ord.to_u8 && b2 == 'u'.ord.to_u8 && b3 == 'e'.ord.to_u8)
            else
              truncated = decode_xml_entities(ptr + content_start, raw_len).strip.downcase == "true"
            end
          when 3 # <NextContinuationToken>
            has_amp = !LibC.memchr((ptr + content_start).as(Void*), '&'.ord, raw_len.to_u64).null?
            next_token = has_amp ? decode_xml_entities(ptr + content_start, raw_len) : slice_to_string_fast(ptr + content_start, raw_len)
          end
        else
          # General path: element contains CDATA or comments before closing tag
          text, next_pos = read_xml_element_text_general(ptr, content_start, len)
          pos = next_pos
          case tag_kind
          when 1
            out_keys << text if prefix_len == 0 || text.starts_with?(prefix)
          when 2
            truncated = text.strip.downcase == "true"
          when 3
            next_token = text
          end
        end
      end

      ListV2Result.new(out_keys, truncated, next_token)
    end

    @[AlwaysInline]
    private def self.slice_to_string_fast(ptr : Pointer(UInt8), len : Int32) : String
      non_ascii = false
      i = 0
      while i < len
        if ptr[i] >= 0x80_u8
          non_ascii = true
          break
        end
        i += 1
      end
      String.new(len) do |buf|
        buf.copy_from(ptr, len) if len > 0
        {len, non_ascii ? 0 : len}
      end
    end

    private def self.decode_xml_entities(ptr : Pointer(UInt8), len : Int32) : String
      String.build(len) do |io|
        i = 0
        start = 0
        while i < len
          if ptr[i] == '&'.ord.to_u8
            io.write(Slice.new(ptr + start, i - start)) if i > start
            semi = i + 1
            while semi < len && ptr[semi] != ';'.ord.to_u8 && (semi - i) <= 12
              semi += 1
            end
            if semi < len && ptr[semi] == ';'.ord.to_u8
              ent_ptr = ptr + i + 1
              ent_len = semi - (i + 1)
              if ent_len == 3 && Slice.new(ent_ptr, 3) == "amp".to_slice
                io.write_byte('&'.ord.to_u8)
              elsif ent_len == 2 && Slice.new(ent_ptr, 2) == "lt".to_slice
                io.write_byte('<'.ord.to_u8)
              elsif ent_len == 2 && Slice.new(ent_ptr, 2) == "gt".to_slice
                io.write_byte('>'.ord.to_u8)
              elsif ent_len == 4 && Slice.new(ent_ptr, 4) == "quot".to_slice
                io.write_byte('"'.ord.to_u8)
              elsif ent_len == 4 && Slice.new(ent_ptr, 4) == "apos".to_slice
                io.write_byte('\''.ord.to_u8)
              elsif ent_len >= 2 && ent_ptr[0] == '#'.ord.to_u8
                cp = parse_xml_char_ref(ent_ptr + 1, ent_len - 1)
                if cp >= 0 && cp <= 0x10ffff && !(cp >= 0xd800 && cp <= 0xdfff)
                  io << cp.chr
                else
                  io.write(Slice.new(ptr + i, semi - i + 1))
                end
              else
                io.write(Slice.new(ptr + i, semi - i + 1))
              end
              i = semi + 1
              start = i
              next
            end
          end
          i += 1
        end
        io.write(Slice.new(ptr + start, len - start)) if start < len
      end
    end

    private def self.parse_xml_char_ref(ptr : Pointer(UInt8), len : Int32) : Int32
      return -1 if len <= 0
      if ptr[0] == 'x'.ord.to_u8 || ptr[0] == 'X'.ord.to_u8
        return -1 if len < 2
        val = 0
        i = 1
        while i < len
          c = ptr[i]
          d = if c >= '0'.ord.to_u8 && c <= '9'.ord.to_u8
                (c - '0'.ord.to_u8).to_i32
              elsif c >= 'a'.ord.to_u8 && c <= 'f'.ord.to_u8
                (c - 'a'.ord.to_u8 + 10).to_i32
              elsif c >= 'A'.ord.to_u8 && c <= 'F'.ord.to_u8
                (c - 'A'.ord.to_u8 + 10).to_i32
              else
                return -1
              end
          val = (val << 4) | d
          return -1 if val > 0x10ffff
          i += 1
        end
        val
      else
        val = 0
        i = 0
        while i < len
          c = ptr[i]
          return -1 unless c >= '0'.ord.to_u8 && c <= '9'.ord.to_u8
          val = val * 10 + (c - '0'.ord.to_u8).to_i32
          return -1 if val > 0x10ffff
          i += 1
        end
        val
      end
    end

    private def self.read_xml_element_text_general(ptr : Pointer(UInt8), start : Int32, len : Int32) : {String, Int32}
      pos = start
      text = String.build do |io|
        while pos < len
          lt_ptr = LibC.memchr((ptr + pos).as(Void*), '<'.ord, (len - pos).to_u64)
          if lt_ptr.null?
            io << decode_xml_entities(ptr + pos, len - pos)
            pos = len
            break
          end
          lt_pos = (lt_ptr.as(Pointer(UInt8)) - ptr).to_i32
          if lt_pos > pos
            io << decode_xml_entities(ptr + pos, lt_pos - pos)
          end
          if lt_pos + 1 < len && ptr[lt_pos + 1] == '/'.ord.to_u8
            gt_ptr = LibC.memchr((ptr + lt_pos + 2).as(Void*), '>'.ord, (len - lt_pos - 2).to_u64)
            pos = gt_ptr.null? ? len : ((gt_ptr.as(Pointer(UInt8)) - ptr).to_i32 + 1)
            break
          elsif lt_pos + 8 < len && Slice.new(ptr + lt_pos, 9) == "<![CDATA[".to_slice
            cdata_start = lt_pos + 9
            cdata_end = cdata_start
            while cdata_end + 2 < len
              if ptr[cdata_end] == ']'.ord.to_u8 && ptr[cdata_end + 1] == ']'.ord.to_u8 && ptr[cdata_end + 2] == '>'.ord.to_u8
                break
              end
              cdata_end += 1
            end
            io.write(Slice.new(ptr + cdata_start, cdata_end - cdata_start))
            pos = cdata_end + 3 <= len ? cdata_end + 3 : len
          elsif lt_pos + 3 < len && Slice.new(ptr + lt_pos, 4) == "<!--".to_slice
            c_pos = lt_pos + 4
            while c_pos + 2 < len
              if ptr[c_pos] == '-'.ord.to_u8 && ptr[c_pos + 1] == '-'.ord.to_u8 && ptr[c_pos + 2] == '>'.ord.to_u8
                c_pos += 3
                break
              end
              c_pos += 1
            end
            pos = c_pos
          else
            gt_ptr = LibC.memchr((ptr + lt_pos + 1).as(Void*), '>'.ord, (len - lt_pos - 1).to_u64)
            pos = gt_ptr.null? ? len : ((gt_ptr.as(Pointer(UInt8)) - ptr).to_i32 + 1)
          end
        end
      end
      {text, pos}
    end

    # Creates a new S3-compatible `ObjectStore` client for *bucket* in *region*.
    #
    # ### Credentials
    # Resolved in order:
    # 1. *credentials_provider*, if provided.
    # 2. *access_key* + *secret_key* (with optional *session_token*), wrapped in
    #    `StaticCredentialsProvider`. Raises `ArgumentError` if only one is passed.
    # 3. `CredentialsProviderChain.default(region: region)` (`EnvCredentialsProvider`
    #    -> `WebIdentityCredentialsProvider` -> `ImdsCredentialsProvider`).
    #
    # ### Addressing & TLS
    # - *path_style*: Defaults to `true` (`/<bucket>/<key>`), ideal for MinIO,
    #   LocalStack, and Cloudflare R2. Set `path_style: false` for virtual-hosted
    #   AWS S3 URLs (`<bucket>.s3.<region>.amazonaws.com`).
    # - *endpoint*: Custom S3-compatible endpoint URI (e.g. `"http://127.0.0.1:9000"`).
    # - *use_tls*: Defaults to `true` for AWS S3 (`endpoint == nil`), or inferred
    #   from *endpoint*'s URI scheme (`"http"` if omitted); pass `true`/`false` to override.
    # - *tls_context*: Optional preconfigured `OpenSSL::SSL::Context::Client`.
    # - *ca_certificates_path*: Path to a PEM CA bundle file or OpenSSL CA directory.
    #
    # ### Retries, Pooling, Multipart & SSE
    # - *connect_timeout*, *read_timeout*, *write_timeout*: Socket timeouts.
    # - *max_pool_size*, *max_active_connections*: `S3ConnectionPool` sizing.
    # - *max_retries*, *base_backoff_ms*: Exponential backoff with jitter (capped at
    #   `DEFAULT_MAX_BACKOFF_MS`).
    # - *multipart_threshold*, *multipart_part_size*, *multipart_concurrency*:
    #   Multipart upload settings for `#put`, `#put_if_absent`, `#put_opts`, and
    #   `#open_write`.
    # - *sse_algorithm*, *sse_kms_key_id*: Server-Side Encryption headers (`AES256`
    #   or `aws:kms`).
    # - *range_chunk_size*, *range_max_cached_chunks*: Default `RangeReadIO` block
    #   size and LRU cache capacity for `#open_read` / `#open_read_io`.
    #
    # ```
    # # AWS S3 with default credential chain and virtual-hosted URLs
    # aws = ObjectStore::S3.new(
    #   bucket: "analytics-lake",
    #   region: "us-east-1",
    #   path_style: false,
    #   sse_algorithm: "AES256",
    # )
    #
    # # Local MinIO with explicit keys (path_style defaults to true)
    # minio = ObjectStore::S3.new(
    #   bucket: "dev-bucket",
    #   region: "us-east-1",
    #   access_key: "minioadmin",
    #   secret_key: "minioadmin",
    #   endpoint: "http://127.0.0.1:9000",
    # )
    # ```
    def initialize(
      @bucket : String,
      @region : String,
      access_key : String? = nil,
      secret_key : String? = nil,
      session_token : String? = nil,
      @endpoint : String? = nil,
      @path_style : Bool = true,
      credentials_provider : CredentialsProvider? = nil,
      connect_timeout : Time::Span = DEFAULT_CONNECT_TIMEOUT,
      read_timeout : Time::Span = DEFAULT_READ_TIMEOUT,
      write_timeout : Time::Span = DEFAULT_WRITE_TIMEOUT,
      max_pool_size : Int32 = DEFAULT_MAX_POOL_SIZE,
      max_active_connections : Int32 = DEFAULT_MAX_ACTIVE_CONNECTIONS,
      @max_retries : Int32 = DEFAULT_MAX_RETRIES,
      @base_backoff_ms : Int32 = DEFAULT_BASE_BACKOFF_MS,
      @multipart_threshold : Int64 = DEFAULT_MULTIPART_THRESHOLD,
      @multipart_part_size : Int64 = DEFAULT_MULTIPART_PART_SIZE,
      @multipart_concurrency : Int32 = DEFAULT_MULTIPART_CONCURRENCY,
      @sse_algorithm : String? = nil,
      @sse_kms_key_id : String? = nil,
      use_tls : Bool? = nil,
      tls_context : OpenSSL::SSL::Context::Client? = nil,
      ca_certificates_path : String? = nil,
      @range_chunk_size : Int32 = RangeReadIO::DEFAULT_CHUNK_SIZE,
      @range_max_cached_chunks : Int32 = RangeReadIO::DEFAULT_MAX_CACHED_CHUNKS,
    )
      raise ArgumentError.new("max_retries must be non-negative") if @max_retries < 0
      raise ArgumentError.new("multipart_threshold must be positive") if @multipart_threshold <= 0_i64
      raise ArgumentError.new("multipart_part_size must be positive") if @multipart_part_size <= 0_i64
      raise ArgumentError.new("multipart_part_size must be <= #{Int32::MAX}") if @multipart_part_size > Int32::MAX.to_i64
      raise ArgumentError.new("multipart_concurrency must be positive") if @multipart_concurrency <= 0

      @credentials_provider = if prov = credentials_provider
                                prov
                              elsif access_key && secret_key
                                StaticCredentialsProvider.new(access_key, secret_key, session_token)
                              elsif access_key.nil? && secret_key.nil?
                                CredentialsProviderChain.default(region: @region)
                              else
                                raise ArgumentError.new("Both access_key and secret_key must be provided together")
                              end

      if ep = @endpoint
        parsed = URI.parse(ep)
        inferred_scheme = parsed.scheme || "http"
        scheme = case use_tls
                 when true  then "https"
                 when false then "http"
                 else            inferred_scheme
                 end
        raw_host = parsed.host || raise Error.new("Invalid S3 endpoint URI: #{ep.inspect}")
        host = @path_style ? raw_host : "#{@bucket}.#{raw_host}"
        @base_uri = URI.new(scheme: scheme, host: host, port: parsed.port)
        @base_path = parsed.path.rstrip('/')
      else
        scheme = (use_tls == false) ? "http" : "https"
        host = @path_style ? "s3.#{@region}.amazonaws.com" : "#{@bucket}.s3.#{@region}.amazonaws.com"
        @base_uri = URI.new(scheme: scheme, host: host)
        @base_path = ""
      end

      @use_tls = @base_uri.scheme == "https"

      default_port = @use_tls ? 443 : 80
      host_name = @base_uri.host.not_nil!
      formatted_host = (host_name.includes?(':') && !host_name.starts_with?('[')) ? "[#{host_name}]" : host_name
      port = @base_uri.port
      @host_header = (port && port != default_port) ? "#{formatted_host}:#{port}" : formatted_host

      @encoded_bucket = S3ObjectStore.encode_s3_path(@bucket)
      @bucket_resource = if @path_style
                           "#{@base_path}/#{@encoded_bucket}"
                         else
                           @base_path.empty? ? "/" : @base_path
                         end
      @object_prefix = if @path_style
                         "#{@base_path}/#{@encoded_bucket}/"
                       else
                         "#{@base_path}/"
                       end

      tls_param : Bool | OpenSSL::SSL::Context::Client = if @use_tls
        ctx = tls_context || OpenSSL::SSL::Context::Client.new
        if ca_path = ca_certificates_path
          if File.directory?(ca_path)
            ctx.ca_certificates_path = ca_path
          else
            ctx.ca_certificates = ca_path
          end
        end
        ctx
      else
        false
      end

      @connection_pool = S3ConnectionPool.new(
        host: host_name,
        port: port,
        tls: tls_param,
        connect_timeout: connect_timeout,
        read_timeout: read_timeout,
        write_timeout: write_timeout,
        max_pool_size: max_pool_size,
        max_active_connections: max_active_connections,
      )
    end

    # Closes the underlying `S3ConnectionPool`, releasing all idle keep-alive
    # HTTP connections.
    def close : Nil
      @connection_pool.close
    end

    # Yields a streaming, seekable `RangeReadIO` for *path* and ensures it is
    # closed when the block returns. Never downloads or buffers the full object.
    #
    # ```
    # store.open_read("data/table.parquet") do |io|
    #   io.seek(-8, IO::Seek::End)
    #   magic = Bytes.new(8)
    #   io.read_fully(magic)
    # end
    # ```
    def open_read(path : String, &)
      io = open_read_io(path)
      begin
        yield io
      ensure
        io.close
      end
    end

    # Opens and returns a seekable `RangeReadIO` for *path* configured with
    # `#range_chunk_size` and `#range_max_cached_chunks`. The caller is
    # responsible for calling `#close` on the returned `IO`.
    def open_read_io(path : String) : IO
      RangeReadIO.new(
        self,
        path,
        chunk_size: @range_chunk_size,
        max_cached_chunks: @range_max_cached_chunks,
      )
    end

    # Yields a streaming `MultipartWriter` for *path* that performs a single
    # `PUT` for payloads smaller than `#multipart_threshold` and seamlessly
    # spills to concurrent S3 Multipart Upload once `#multipart_threshold` is
    # reached.
    #
    # Commits on normal block exit and automatically calls `AbortMultipartUpload`
    # if an exception is raised.
    #
    # ```
    # store.open_write("logs/2026-01-01.ndjson") do |io|
    #   io << %({"event":"started"}\n)
    # end
    # ```
    def open_write(path : String, &) : Nil
      writer = MultipartWriter.new(
        store: self,
        path: path,
        part_size: @multipart_part_size,
        single_put_threshold: @multipart_threshold,
        concurrency: @multipart_concurrency,
      )
      begin
        yield writer
        writer.close
      rescue ex
        begin
          writer.abort unless writer.aborted?
        rescue
          # Preserve the original exception if AbortMultipartUpload also fails.
        end
        raise ex
      end
    end

    # Opens and returns an explicit streaming `MultipartWriter` for *path*.
    #
    # Unlike `#open_write`, writes are always committed via S3 Multipart Upload
    # (unless zero bytes are written before `#close`). Caller must call
    # `MultipartWriter#close` to complete or `MultipartWriter#abort` to cancel.
    #
    # ```
    # writer = store.multipart_writer(
    #   "exports/dump.bin",
    #   part_size: 8_i64 * 1024 * 1024,
    #   content_type: "application/octet-stream",
    # )
    # begin
    #   writer.write(payload)
    #   writer.close
    # rescue ex
    #   writer.abort
    #   raise ex
    # end
    # ```
    def multipart_writer(
      path : String,
      part_size : Int64 = @multipart_part_size,
      content_type : String = "application/octet-stream",
      if_none_match : String? = nil,
      concurrency : Int32 = @multipart_concurrency,
    ) : MultipartWriter
      MultipartWriter.new(
        store: self,
        path: path,
        part_size: part_size,
        content_type: content_type,
        if_none_match: if_none_match,
        concurrency: concurrency,
      )
    end

    # Block form of `#multipart_writer`: yields a `MultipartWriter`, completes
    # the upload on normal exit, and aborts it if an exception is raised.
    #
    # ```
    # store.open_multipart_write(
    #   "exports/archive.tar.gz",
    #   content_type: "application/gzip",
    #   if_none_match: "*",
    # ) do |writer|
    #   File.open("archive.tar.gz", "r") { |f| IO.copy(f, writer) }
    # end
    # ```
    def open_multipart_write(
      path : String,
      part_size : Int64 = @multipart_part_size,
      content_type : String = "application/octet-stream",
      if_none_match : String? = nil,
      concurrency : Int32 = @multipart_concurrency,
      &
    ) : Nil
      writer = multipart_writer(
        path,
        part_size: part_size,
        content_type: content_type,
        if_none_match: if_none_match,
        concurrency: concurrency,
      )
      begin
        yield writer
        writer.close
      rescue ex
        begin
          writer.abort unless writer.aborted?
        rescue
          # Preserve the original exception if AbortMultipartUpload also fails.
        end
        raise ex
      end
    end

    # Downloads and returns the full contents of the object at *path*.
    #
    # Raises `ObjectStore::NotFoundError` on HTTP 404 or `ObjectStore::Error`
    # on other non-success responses.
    #
    # ```
    # bytes = store.get("demo/hello.txt")
    # puts String.new(bytes)
    # ```
    def get(path : String) : Bytes
      resource = object_resource(path)
      execute_signed("GET", resource) do |resp|
        unless resp.success?
          body = read_body_string(resp)
          if resp.status_code == 404
            raise NotFoundError.new("S3ObjectStore GET #{path.inspect} failed (404): #{body}")
          end
          raise Error.new("S3ObjectStore GET #{path.inspect} failed (#{resp.status_code}): #{body}")
        end
        read_body_bytes(resp)
      end
    end

    # Single-RPC conditional `GET`: returns object bytes if found, or `nil` on
    # HTTP 404 without issuing a preceding `HEAD` round-trip.
    #
    # ```
    # if data = store.get_if_exists("optional/config.json")
    #   puts String.new(data)
    # end
    # ```
    def get_if_exists(path : String) : Bytes?
      resource = object_resource(path)
      execute_signed("GET", resource) do |resp|
        if resp.status_code == 404
          drain_response_body_quietly(resp)
          nil
        elsif resp.success?
          read_body_bytes(resp)
        else
          body = read_body_string(resp)
          raise Error.new("S3ObjectStore GET #{path.inspect} failed (#{resp.status_code}): #{body}")
        end
      end
    end

    # Single-RPC conditional `GET` supporting `GetOptions#if_match` (raises
    # `PreconditionFailedError` on HTTP 412) and `GetOptions#if_none_match`
    # (raises `NotModifiedError` on HTTP 304). Raises `NotFoundError` on HTTP 404.
    #
    # ```
    # meta = store.head("state/checkpoint.json")
    # bytes = store.get_opts(
    #   "state/checkpoint.json",
    #   ObjectStore::GetOptions.new(if_match: meta.e_tag),
    # )
    # ```
    def get_opts(path : String, options : GetOptions) : Bytes
      resource = object_resource(path)
      headers : HTTP::Headers? = nil
      if options.if_match || options.if_none_match
        hdrs = HTTP::Headers.new
        if im = options.if_match
          hdrs["If-Match"] = im
        end
        if inm = options.if_none_match
          hdrs["If-None-Match"] = inm
        end
        headers = hdrs
      end

      execute_signed("GET", resource, headers: headers) do |resp|
        case resp.status_code
        when 304
          drain_response_body_quietly(resp)
          raise NotModifiedError.new("S3ObjectStore GET #{path.inspect} not modified (304)")
        when 412
          body = read_body_string(resp)
          raise PreconditionFailedError.new("S3ObjectStore GET #{path.inspect} precondition failed (412): #{body}")
        when 404
          body = read_body_string(resp)
          raise NotFoundError.new("S3ObjectStore GET #{path.inspect} failed (404): #{body}")
        else
          if resp.success?
            read_body_bytes(resp)
          else
            body = read_body_string(resp)
            raise Error.new("S3ObjectStore GET #{path.inspect} failed (#{resp.status_code}): #{body}")
          end
        end
      end
    end

    # Reads up to *length* bytes starting at *offset* using an HTTP `Range`
    # request (`Range: bytes=<start>-<end>`).
    #
    # Returns `Bytes.empty` if *length* `<= 0` or the offset is past EOF (HTTP 416).
    # Raises `ObjectStore::NotFoundError` on HTTP 404.
    #
    # ```
    # header = store.get_range("data/file.parquet", offset: 0_i64, length: 4_i64)
    # String.new(header) # => "PAR1"
    # ```
    def get_range(path : String, offset : Int64, length : Int64) : Bytes
      return Bytes.empty if length <= 0_i64
      start = offset < 0_i64 ? 0_i64 : offset
      end_byte = if (length - 1_i64) > (Int64::MAX - start)
                   Int64::MAX
                 else
                   start + length - 1_i64
                 end

      resource = object_resource(path)
      headers = HTTP::Headers.new
      headers["Range"] = "bytes=#{start}-#{end_byte}"

      execute_signed("GET", resource, headers: headers) do |resp|
        case resp.status_code
        when 206
          read_body_bytes(resp)
        when 200
          data = read_body_bytes(resp)
          if start >= data.size.to_i64
            Bytes.empty
          else
            actual_len = Math.min(length, data.size.to_i64 - start).to_i32
            result = Bytes.new(actual_len)
            data[start.to_i32, actual_len].copy_to(result)
            result
          end
        when 416
          # S3/MinIO returns an XML <Error><Code>InvalidRange</Code>... body on 416;
          # drain it so the pooled keep-alive connection stays synchronized.
          drain_response_body_quietly(resp)
          Bytes.empty
        when 404
          body = read_body_string(resp)
          raise NotFoundError.new("S3ObjectStore range GET #{path.inspect} failed (404): #{body}")
        else
          body = read_body_string(resp)
          raise Error.new("S3ObjectStore range GET #{path.inspect} failed (#{resp.status_code}): #{body}")
        end
      end
    end

    # Fetches object metadata (`ObjectMeta`: `path`, `size`, `last_modified`,
    # `e_tag`, `version`) via HTTP `HEAD`.
    #
    # Raises `ObjectStore::NotFoundError` on HTTP 404.
    #
    # ```
    # meta = store.head("demo/hello.txt")
    # puts "#{meta.size} bytes (ETag: #{meta.e_tag})"
    # ```
    def head(path : String) : ObjectMeta
      resource = object_resource(path)
      execute_signed("HEAD", resource) do |resp|
        unless resp.success?
          if resp.status_code == 404
            raise NotFoundError.new("S3ObjectStore HEAD #{path.inspect} failed (404)")
          end
          raise Error.new("S3ObjectStore HEAD #{path.inspect} failed (#{resp.status_code})")
        end
        size = if cl = resp.headers["Content-Length"]?
                 cl.to_i64
               else
                 raise Error.new("S3ObjectStore HEAD #{path.inspect} missing Content-Length header")
               end
        last_mod = resp.headers["Last-Modified"]?.try { |lm| HTTP.parse_time(lm) rescue nil }
        etag = resp.headers["ETag"]?
        version = resp.headers["x-amz-version-id"]?
        ObjectMeta.new(
          path: path.lstrip('/'),
          size: size,
          last_modified: last_mod,
          e_tag: etag,
          version: version,
        )
      end
    end

    # Returns the object's byte size via `#head`, raising `NotFoundError` if absent.
    def head_size(path : String) : Int64
      head(path).size
    end

    # Writes *data* to *path*, automatically using concurrent S3 Multipart Upload
    # when `data.size >= multipart_threshold`, or a single `PUT` otherwise.
    #
    # ```
    # store.put("demo/hello.txt", "hello world".to_slice)
    # ```
    def put(path : String, data : Bytes) : Nil
      if data.size.to_i64 >= @multipart_threshold && data.size > 0
        put_multipart(path, data)
      else
        put_single_object(path, data)
      end
    end

    # Conditional atomic `PUT` using `If-None-Match: *`.
    #
    # Returns `true` if the object was created, or `false` if an object already
    # exists at *path* (HTTP 412 / 409). Automatically uses Multipart Upload
    # with `If-None-Match: *` on `CompleteMultipartUpload` for payloads at or
    # above `#multipart_threshold`.
    #
    # ```
    # created = store.put_if_absent("locks/job-1.lock", "owner-a".to_slice)
    # ```
    def put_if_absent(path : String, data : Bytes) : Bool
      if data.size.to_i64 >= @multipart_threshold && data.size > 0
        begin
          put_multipart(path, data, if_none_match: "*")
          true
        rescue PreconditionFailedError
          false
        end
      else
        put_single_object_conditional(path, data)
      end
    end

    # Conditional write supporting `PutMode::Overwrite`, `PutMode::Create`
    # (`If-None-Match: *`), and `PutMode.update(e_tag)` (`If-Match: <etag>`),
    # returning the written object's `ObjectMeta`.
    #
    # Raises `ObjectStore::PreconditionFailedError` if the precondition is not met.
    #
    # ```
    # meta = store.put_opts("state/v1.json", "{}".to_slice, mode: ObjectStore::PutMode::Create)
    # updated = store.put_opts(
    #   "state/v1.json",
    #   %({"rev":2}).to_slice,
    #   mode: ObjectStore::PutMode.update(meta.e_tag.not_nil!),
    # )
    # ```
    def put_opts(path : String, data : Bytes, mode : PutMode = PutMode::Overwrite) : ObjectMeta
      case mode.kind
      when .overwrite?
        if data.size.to_i64 >= @multipart_threshold && data.size > 0
          put_multipart(path, data)
        else
          put_single_object_meta(path, data)
        end
      when .create?
        if data.size.to_i64 >= @multipart_threshold && data.size > 0
          put_multipart(path, data, if_none_match: "*")
        else
          put_single_object_meta(path, data, if_none_match: "*")
        end
      when .update?
        expected = mode.e_tag.not_nil!
        if data.size.to_i64 >= @multipart_threshold && data.size > 0
          put_multipart(path, data, if_match: expected)
        else
          put_single_object_meta(path, data, if_match: expected)
        end
      else
        raise ArgumentError.new("Unsupported PutMode: #{mode.kind}")
      end
    end

    # Returns `true` if the object at *path* exists (HTTP `HEAD` returns 2xx),
    # or `false` on HTTP 404.
    def exists?(path : String) : Bool
      resource = object_resource(path)
      execute_signed("HEAD", resource) do |resp|
        if resp.success?
          true
        elsif resp.status_code == 404
          false
        else
          raise Error.new("S3ObjectStore HEAD #{path.inspect} failed (#{resp.status_code})")
        end
      end
    end

    # Server-side S3 `CopyObject` (`PUT` with `x-amz-copy-source`) within the
    # same bucket, overwriting *to* if it already exists.
    #
    # Raises `ObjectStore::NotFoundError` if *from* does not exist.
    #
    # ```
    # store.copy("staging/batch.parquet", "prod/batch.parquet")
    # ```
    def copy(from : String, to : String) : Nil
      copy_object(from, to, if_none_match: nil)
    end

    # Server-side conditional S3 `CopyObject` (`PUT` with `x-amz-copy-source`
    # and `If-None-Match: *`), raising `PreconditionFailedError` if *to* exists
    # or `NotFoundError` if *from* does not exist.
    def copy_if_not_exists(from : String, to : String) : Nil
      copy_object(from, to, if_none_match: "*")
    end

    # Deletes the object at *path* (idempotent: HTTP 404 is treated as success).
    def delete(path : String) : Nil
      resource = object_resource(path)
      execute_signed("DELETE", resource) do |resp|
        unless resp.success? || resp.status_code == 404
          body = read_body_string(resp)
          raise Error.new("S3ObjectStore DELETE #{path.inspect} failed (#{resp.status_code}): #{body}")
        end
        drain_response_body_quietly(resp)
        nil
      end
    end

    # S3 batch `DeleteObjects` (`POST /<bucket>?delete`), chunking up to
    # `MAX_BATCH_DELETE_KEYS` (1,000) keys per request with a `Content-MD5`
    # integrity header. Returns the total count of deleted objects.
    #
    # ```
    # deleted = store.delete_many(["tmp/a.txt", "tmp/b.txt"])
    # ```
    def delete_many(paths : Array(String)) : Int32
      return 0 if paths.empty?

      total_deleted = 0
      paths.each_slice(MAX_BATCH_DELETE_KEYS) do |batch|
        xml_payload = build_delete_objects_xml(batch).to_slice
        content_md5 = Base64.strict_encode(Digest::MD5.digest(xml_payload))

        headers = HTTP::Headers.new
        headers["Content-Type"] = "application/xml"
        headers["Content-MD5"] = content_md5
        resource = "#{bucket_resource}?delete"

        resp_body = execute_signed("POST", resource, headers: headers, body: xml_payload) do |resp|
          body = read_body_string(resp)
          unless resp.success?
            raise Error.new("S3ObjectStore DeleteObjects failed (#{resp.status_code}): #{body}")
          end
          body
        end

        if resp_body.strip.empty?
          total_deleted += batch.size
        else
          doc = XML.parse(resp_body)
          error_nodes = doc.xpath_nodes("//*[local-name()='Error']")
          unless error_nodes.empty?
            details = error_nodes.map do |err|
              k = err.xpath_node("*[local-name()='Key']").try(&.content) || "?"
              c = err.xpath_node("*[local-name()='Code']").try(&.content) || "Error"
              m = err.xpath_node("*[local-name()='Message']").try(&.content) || ""
              "#{k}: #{c} (#{m})"
            end
            raise Error.new("S3ObjectStore DeleteObjects partial errors: #{details.join(", ")}")
          end
          deleted_nodes = doc.xpath_nodes("//*[local-name()='Deleted']")
          total_deleted += deleted_nodes.empty? ? batch.size : deleted_nodes.size
        end
      end

      total_deleted
    end

    # Lists all object keys under *prefix* using paginated S3 `ListObjectsV2`
    # requests, returning the keys sorted lexicographically.
    #
    # Pass *max_keys* (must be positive) to control the per-page `max-keys`
    # query parameter across continuation pages.
    #
    # ```
    # keys = store.list("warehouse/2026/")
    # ```
    def list(prefix : String = "", max_keys : Int32? = nil) : Array(String)
      if mk = max_keys
        raise ArgumentError.new("max_keys must be positive") if mk <= 0
      end

      clean_prefix = prefix.lstrip('/')
      keys = [] of String
      continuation_token : String? = nil

      loop do
        params = URI::Params.new
        params["list-type"] = "2"
        params["prefix"] = clean_prefix unless clean_prefix.empty?
        if mk = max_keys
          params["max-keys"] = mk.to_s
        end
        if token = continuation_token
          params["continuation-token"] = token
        end
        resource = "#{bucket_resource}?#{params}"

        xml_body = execute_signed("GET", resource) do |resp|
          body = read_body_string(resp)
          unless resp.success?
            raise Error.new("S3ObjectStore LIST #{prefix.inspect} failed (#{resp.status_code}): #{body}")
          end
          body
        end

        parsed = S3ObjectStore.parse_list_v2_xml(xml_body, clean_prefix, keys)
        next_token = parsed.next_continuation_token
        if parsed.truncated? && next_token && !next_token.empty?
          continuation_token = next_token
        else
          break
        end
      end

      keys.sort!
    end

    # Native S3 `ListObjectsV2` with `delimiter=/`, returning immediate child
    # `ObjectMeta` entries and common `/`-delimited directory prefixes without
    # issuing per-object `HEAD` RPCs.
    #
    # ```
    # res = store.list_with_delimiter("warehouse/")
    # res.common_prefixes # => ["warehouse/2025/", "warehouse/2026/"]
    # res.objects.map(&.path)
    # ```
    def list_with_delimiter(prefix : String = "") : ListResult
      clean_prefix = prefix.lstrip('/')
      objects = [] of ObjectMeta
      prefixes = Set(String).new
      continuation_token : String? = nil

      loop do
        params = URI::Params.new
        params["list-type"] = "2"
        params["delimiter"] = "/"
        params["prefix"] = clean_prefix unless clean_prefix.empty?
        if token = continuation_token
          params["continuation-token"] = token
        end
        resource = "#{bucket_resource}?#{params}"

        xml_body = execute_signed("GET", resource) do |resp|
          body = read_body_string(resp)
          unless resp.success?
            raise Error.new("S3ObjectStore LIST_WITH_DELIMITER #{prefix.inspect} failed (#{resp.status_code}): #{body}")
          end
          body
        end

        doc = XML.parse(xml_body)
        doc.xpath_nodes("//*[local-name()='Contents']").each do |node|
          key = node.xpath_node("*[local-name()='Key']").try(&.content)
          next if key.nil? || key.empty?
          next unless clean_prefix.empty? || key.starts_with?(clean_prefix)
          size = node.xpath_node("*[local-name()='Size']").try(&.content.to_i64?) || 0_i64
          last_mod = node.xpath_node("*[local-name()='LastModified']").try { |n| Time.parse_rfc3339(n.content) rescue nil }
          etag = node.xpath_node("*[local-name()='ETag']").try(&.content)
          etag = nil if etag && etag.empty?
          objects << ObjectMeta.new(
            path: key,
            size: size,
            last_modified: last_mod,
            e_tag: etag,
          )
        end

        doc.xpath_nodes("//*[local-name()='CommonPrefixes']/*[local-name()='Prefix']").each do |pnode|
          p = pnode.content
          next if p.empty?
          next unless clean_prefix.empty? || p.starts_with?(clean_prefix)
          prefixes << p
        end

        truncated = doc.xpath_node("//*[local-name()='IsTruncated']").try(&.content.strip.downcase) == "true"
        next_token = doc.xpath_node("//*[local-name()='NextContinuationToken']").try(&.content)
        if truncated && next_token && !next_token.empty?
          continuation_token = next_token
        else
          break
        end
      end

      objects.sort_by!(&.path)
      ListResult.new(objects: objects, common_prefixes: prefixes.to_a.sort!)
    end

    # --- Low-level multipart primitives (used by `put` and `MultipartWriter`) ---

    # :nodoc:
    protected def put_single_object(
      path : String,
      data : Bytes,
      content_type : String = "application/octet-stream",
      if_none_match : String? = nil,
      if_match : String? = nil,
    ) : Nil
      put_single_object_meta(
        path,
        data,
        content_type: content_type,
        if_none_match: if_none_match,
        if_match: if_match,
      )
      nil
    end

    # :nodoc:
    protected def put_single_object_meta(
      path : String,
      data : Bytes,
      content_type : String = "application/octet-stream",
      if_none_match : String? = nil,
      if_match : String? = nil,
    ) : ObjectMeta
      resource = object_resource(path)
      headers = HTTP::Headers.new
      headers["Content-Type"] = content_type
      headers["If-None-Match"] = if_none_match if if_none_match
      headers["If-Match"] = if_match if if_match
      apply_sse_headers(headers)

      execute_signed("PUT", resource, headers: headers, body: data) do |resp|
        if (if_none_match || if_match) && (resp.status_code == 412 || resp.status_code == 409 || (if_match && resp.status_code == 404))
          body = read_body_string(resp)
          raise PreconditionFailedError.new("S3ObjectStore PUT #{path.inspect} precondition failed (#{resp.status_code}): #{body}")
        end
        unless resp.success?
          body = read_body_string(resp)
          raise Error.new("S3ObjectStore PUT #{path.inspect} failed (#{resp.status_code}): #{body}")
        end
        drain_response_body_quietly(resp)
        etag = resp.headers["ETag"]?
        last_mod = resp.headers["Last-Modified"]?.try { |lm| HTTP.parse_time(lm) rescue nil }
        version = resp.headers["x-amz-version-id"]?
        ObjectMeta.new(
          path: path.lstrip('/'),
          size: data.size.to_i64,
          last_modified: last_mod,
          e_tag: etag,
          version: version,
        )
      end
    end

    # :nodoc:
    protected def put_single_object_conditional(
      path : String,
      data : Bytes,
      content_type : String = "application/octet-stream",
    ) : Bool
      resource = object_resource(path)
      headers = HTTP::Headers.new
      headers["Content-Type"] = content_type
      headers["If-None-Match"] = "*"
      apply_sse_headers(headers)

      execute_signed("PUT", resource, headers: headers, body: data) do |resp|
        if resp.success?
          drain_response_body_quietly(resp)
          true
        elsif resp.status_code == 412 || resp.status_code == 409
          drain_response_body_quietly(resp)
          false
        else
          body = read_body_string(resp)
          raise Error.new("S3ObjectStore conditional PUT #{path.inspect} failed (#{resp.status_code}): #{body}")
        end
      end
    end

    # :nodoc:
    protected def create_multipart_upload(
      path : String,
      content_type : String = "application/octet-stream",
    ) : String
      resource = "#{object_resource(path)}?uploads"
      headers = HTTP::Headers.new
      headers["Content-Type"] = content_type
      apply_sse_headers(headers)

      xml_body = execute_signed("POST", resource, headers: headers) do |resp|
        body = read_body_string(resp)
        unless resp.success?
          raise Error.new("S3ObjectStore CreateMultipartUpload #{path.inspect} failed (#{resp.status_code}): #{body}")
        end
        body
      end

      doc = XML.parse(xml_body)
      upload_id = doc.xpath_node("//*[local-name()='UploadId']").try(&.content)
      if upload_id.nil? || upload_id.empty?
        raise Error.new("S3ObjectStore CreateMultipartUpload #{path.inspect} response missing UploadId")
      end
      upload_id
    end

    # :nodoc:
    protected def upload_part(
      path : String,
      upload_id : String,
      part_number : Int32,
      data : Bytes,
    ) : String
      params = URI::Params.new
      params["partNumber"] = part_number.to_s
      params["uploadId"] = upload_id
      resource = "#{object_resource(path)}?#{params}"

      execute_signed("PUT", resource, body: data) do |resp|
        unless resp.success?
          body = read_body_string(resp)
          raise Error.new("S3ObjectStore UploadPart #{path.inspect} part=#{part_number} failed (#{resp.status_code}): #{body}")
        end
        drain_response_body_quietly(resp)
        etag = resp.headers["ETag"]?
        if etag.nil? || etag.empty?
          raise Error.new("S3ObjectStore UploadPart #{path.inspect} part=#{part_number} missing ETag header")
        end
        etag
      end
    end

    # :nodoc:
    protected def complete_multipart_upload(
      path : String,
      upload_id : String,
      parts : Array({Int32, String}),
      if_none_match : String? = nil,
      if_match : String? = nil,
      size : Int64 = 0_i64,
    ) : ObjectMeta
      params = URI::Params.new
      params["uploadId"] = upload_id
      resource = "#{object_resource(path)}?#{params}"

      xml_payload = build_complete_multipart_xml(parts).to_slice
      headers = HTTP::Headers.new
      headers["Content-Type"] = "application/xml"
      headers["If-None-Match"] = if_none_match if if_none_match
      headers["If-Match"] = if_match if if_match

      attempt = 0
      loop do
        should_retry = false
        meta = execute_signed("POST", resource, headers: headers, body: xml_payload) do |resp|
          body = read_body_string(resp)
          if (if_none_match || if_match) && (resp.status_code == 412 || resp.status_code == 409 || (if_match && resp.status_code == 404))
            raise PreconditionFailedError.new("S3ObjectStore CompleteMultipartUpload #{path.inspect} precondition failed (#{resp.status_code}): #{body}")
          end
          unless resp.success?
            raise Error.new("S3ObjectStore CompleteMultipartUpload #{path.inspect} failed (#{resp.status_code}): #{body}")
          end

          etag : String? = nil
          unless body.strip.empty?
            doc = XML.parse(body)
            # S3 may return HTTP 200 with an <Error> (or namespaced <ns:Error>) body
            if err = doc.xpath_node("//*[local-name()='Error']")
              code = err.xpath_node("*[local-name()='Code']").try(&.content) || "InternalError"
              msg = err.xpath_node("*[local-name()='Message']").try(&.content) || body
              if attempt < @max_retries && (code == "InternalError" || code == "SlowDown" || code == "ServiceUnavailable")
                should_retry = true
                next nil
              end
              raise Error.new("S3ObjectStore CompleteMultipartUpload #{path.inspect} error (#{code}): #{msg}")
            end
            etag = doc.xpath_node("//*[local-name()='ETag']").try(&.content)
            etag = nil if etag && etag.empty?
          end

          etag ||= resp.headers["ETag"]?
          last_mod = resp.headers["Last-Modified"]?.try { |lm| HTTP.parse_time(lm) rescue nil }
          version = resp.headers["x-amz-version-id"]?
          ObjectMeta.new(
            path: path.lstrip('/'),
            size: size,
            last_modified: last_mod,
            e_tag: etag,
            version: version,
          )
        end

        if should_retry
          sleep_backoff(attempt, nil)
          attempt += 1
          next
        end

        return meta.not_nil!
      end
    end

    # :nodoc:
    protected def abort_multipart_upload(path : String, upload_id : String) : Nil
      params = URI::Params.new
      params["uploadId"] = upload_id
      resource = "#{object_resource(path)}?#{params}"

      execute_signed("DELETE", resource) do |resp|
        # S3/MinIO returns 204 No Content (where resp.body_io? is nil) on success.
        body = read_body_string(resp)
        unless resp.success? || resp.status_code == 404
          raise Error.new("S3ObjectStore AbortMultipartUpload #{path.inspect} failed (#{resp.status_code}): #{body}")
        end
        nil
      end
    end

    private def copy_object(from : String, to : String, if_none_match : String? = nil) : Nil
      resource = object_resource(to)
      encoded_src_key = S3ObjectStore.encode_s3_path(from.lstrip('/'))
      headers = HTTP::Headers.new
      headers["x-amz-copy-source"] = "/#{@encoded_bucket}/#{encoded_src_key}"
      headers["If-None-Match"] = if_none_match if if_none_match
      apply_sse_headers(headers)

      execute_signed("PUT", resource, headers: headers) do |resp|
        body = read_body_string(resp)
        if if_none_match && (resp.status_code == 412 || resp.status_code == 409)
          raise PreconditionFailedError.new("S3ObjectStore COPY #{from.inspect} -> #{to.inspect} precondition failed (#{resp.status_code}): #{body}")
        end
        if resp.status_code == 404
          raise NotFoundError.new("S3ObjectStore COPY #{from.inspect} -> #{to.inspect} failed (404): #{body}")
        end
        unless resp.success?
          raise Error.new("S3ObjectStore COPY #{from.inspect} -> #{to.inspect} failed (#{resp.status_code}): #{body}")
        end
        if body.includes?("<Error") || body.includes?(":Error")
          doc = XML.parse(body)
          if err = doc.xpath_node("//*[local-name()='Error']")
            code = err.xpath_node("*[local-name()='Code']").try(&.content) || "InternalError"
            msg = err.xpath_node("*[local-name()='Message']").try(&.content) || body
            case code
            when "NoSuchKey", "NotFound"
              raise NotFoundError.new("S3ObjectStore COPY #{from.inspect} -> #{to.inspect} error (#{code}): #{msg}")
            when "PreconditionFailed"
              raise PreconditionFailedError.new("S3ObjectStore COPY #{from.inspect} -> #{to.inspect} error (#{code}): #{msg}")
            else
              raise Error.new("S3ObjectStore COPY #{from.inspect} -> #{to.inspect} error (#{code}): #{msg}")
            end
          end
        end
        nil
      end
    end

    private def put_multipart(
      path : String,
      data : Bytes,
      if_none_match : String? = nil,
      if_match : String? = nil,
    ) : ObjectMeta
      part_size = @multipart_part_size
      data_size = data.size.to_i64
      total_parts_i64 = (data_size + part_size - 1_i64) // part_size
      if total_parts_i64 > 10_000_i64
        raise Error.new("S3ObjectStore multipart upload exceeds maximum 10,000 parts (#{total_parts_i64})")
      end
      total_parts = total_parts_i64.to_i32

      upload_id = create_multipart_upload(path)

      begin
        if total_parts <= 1 || @multipart_concurrency <= 1
          parts = Array({Int32, String}).new(total_parts)
          offset = 0_i64
          part_number = 1
          while offset < data_size
            len = Math.min(part_size, data_size - offset).to_i32
            etag = upload_part(path, upload_id, part_number, data[offset.to_i32, len])
            parts << {part_number, etag}
            offset += len.to_i64
            part_number += 1
          end
        else
          worker_count = Math.min(@multipart_concurrency, total_parts)
          etags = Array(String?).new(total_parts, nil)
          next_idx = Atomic(Int32).new(0)
          cancelled = Atomic(Bool).new(false)
          error_mutex = Sync::Mutex.new
          first_error : Exception? = nil

          WaitGroup.wait do |wg|
            worker_count.times do
              wg.spawn do
                begin
                  loop do
                    break if cancelled.get
                    idx = next_idx.add(1)
                    break if idx >= total_parts
                    part_number = idx + 1
                    offset = idx.to_i64 * part_size
                    len = Math.min(part_size, data_size - offset).to_i32
                    etags[idx] = upload_part(path, upload_id, part_number, data[offset.to_i32, len])
                  end
                rescue ex
                  cancelled.set(true)
                  error_mutex.synchronize { first_error ||= ex }
                end
              end
            end
          end

          if err = first_error
            raise err
          end

          parts = Array({Int32, String}).new(total_parts) do |idx|
            {idx + 1, etags[idx].not_nil!}
          end
        end

        complete_multipart_upload(
          path,
          upload_id,
          parts,
          if_none_match: if_none_match,
          if_match: if_match,
          size: data_size,
        )
      rescue ex
        abort_multipart_upload(path, upload_id) rescue nil
        raise ex
      end
    end

    private def apply_sse_headers(headers : HTTP::Headers) : Nil
      if alg = @sse_algorithm
        headers["x-amz-server-side-encryption"] = alg
        if kms_key = @sse_kms_key_id
          headers["x-amz-server-side-encryption-aws-kms-key-id"] = kms_key
        end
      end
    end

    private def object_resource(path : String) : String
      clean = path.lstrip('/')
      encoded_key = S3ObjectStore.encode_s3_path(clean)
      "#{@object_prefix}#{encoded_key}"
    end

    private def bucket_resource : String
      @bucket_resource
    end

    private def sign_request(request : HTTP::Request) : Nil
      creds = @credentials_provider.credentials
      S3SigV4.sign(
        request: request,
        region: @region,
        access_key: creds.access_key_id,
        secret_key: creds.secret_access_key,
        session_token: creds.session_token,
        service: "s3",
        encode_path: false,
      )
    end

    private def execute_signed(
      method : String,
      resource : String,
      headers : HTTP::Headers? = nil,
      body : Bytes? = nil,
      &block : HTTP::Client::Response -> T
    ) : T forall T
      attempt = 0

      loop do
        req_headers = headers ? headers.dup : HTTP::Headers.new
        req_headers["Host"] = @host_header
        req_body = if b = body
                     req_headers["Content-Length"] = b.size.to_s
                     IO::Memory.new(b, writable: false)
                   else
                     nil
                   end

        request = HTTP::Request.new(method, resource, req_headers, req_body)
        # Path segments are already RFC 3986 percent-encoded by `encode_s3_path`;
        # disable double-encoding in `S3SigV4` to match AWS S3 SigV4 rules.
        sign_request(request)

        client = @connection_pool.checkout
        reusable = false
        retry_after : Time::Span? = nil
        should_retry = false
        handled_client = false
        user_error : Exception? = nil

        begin
          result = client.exec(request) do |resp|
            # Catch exceptions inside the `client.exec` block so Crystal's
            # internal `HTTP::Client#retry_once` does not mistake a user
            # exception on a reused keep-alive connection for a stale-socket
            # EOF and silently replay the HTTP request.
            begin
              if attempt < @max_retries && retriable_status?(resp.status_code)
                retry_after = parse_retry_after(resp.headers["Retry-After"]?)
                drained = drain_response_body_quietly(resp)
                should_retry = true
                reusable = resp.keep_alive? && drained && resp.status_code < 500
                nil
              else
                val = yield resp
                drained = drain_response_body_quietly(resp)
                reusable = resp.keep_alive? && drained
                val
              end
            rescue ex : Exception
              user_error = ex
              reusable = false
              nil
            end
          end

          handled_client = true
          if reusable && user_error.nil?
            @connection_pool.checkin(client)
          else
            @connection_pool.discard(client)
          end

          if err = user_error
            raise err
          end

          if should_retry
            sleep_backoff(attempt, retry_after)
            attempt += 1
            next
          end

          return result.as(T)
        rescue ex : IO::Error | IO::TimeoutError | Socket::Error | OpenSSL::SSL::Error
          unless handled_client
            handled_client = true
            @connection_pool.discard(client)
          end
          if attempt < @max_retries
            sleep_backoff(attempt, nil)
            attempt += 1
            next
          end
          raise ex
        ensure
          unless handled_client
            @connection_pool.discard(client)
          end
        end
      end
    end

    private def read_body_string(resp : HTTP::Client::Response) : String
      HttpTransport.read_body_string(resp)
    end

    private def read_body_bytes(resp : HTTP::Client::Response) : Bytes
      HttpTransport.read_body_bytes(resp)
    end

    private def drain_response_body_quietly(resp : HTTP::Client::Response) : Bool
      HttpTransport.drain_body_quietly(resp)
    end

    private def retriable_status?(status_code : Int32) : Bool
      HttpTransport.retryable_status?(status_code)
    end

    private def parse_retry_after(header : String?) : Time::Span?
      HttpTransport.parse_retry_after(header, max_backoff_ms: DEFAULT_MAX_BACKOFF_MS)
    end

    private def sleep_backoff(attempt : Int32, retry_after : Time::Span?) : Nil
      return if retry_after.nil? && @base_backoff_ms <= 0
      HttpTransport.sleep_backoff(
        attempt,
        base_backoff_ms: @base_backoff_ms.to_i64,
        max_backoff_ms: DEFAULT_MAX_BACKOFF_MS,
        retry_after: retry_after,
      )
    end

    private def build_complete_multipart_xml(parts : Array({Int32, String})) : String
      String.build do |io|
        io << "<CompleteMultipartUpload>"
        parts.each do |part_number, etag|
          io << "<Part><PartNumber>" << part_number << "</PartNumber><ETag>"
          escape_xml(etag, io)
          io << "</ETag></Part>"
        end
        io << "</CompleteMultipartUpload>"
      end
    end

    private def build_delete_objects_xml(keys : Array(String)) : String
      String.build do |io|
        io << %(<?xml version="1.0" encoding="UTF-8"?>)
        io << %(<Delete xmlns="http://s3.amazonaws.com/doc/2006-03-01/">)
        io << "<Quiet>true</Quiet>"
        keys.each do |key|
          io << "<Object><Key>"
          escape_xml(key.lstrip('/'), io)
          io << "</Key></Object>"
        end
        io << "</Delete>"
      end
    end

    private def escape_xml(str : String, io : IO) : Nil
      str.each_char do |ch|
        case ch
        when '&'  then io << "&amp;"
        when '<'  then io << "&lt;"
        when '>'  then io << "&gt;"
        when '"'  then io << "&quot;"
        when '\'' then io << "&apos;"
        when '\r' then io << "&#xD;"
        else           io << ch
        end
      end
    end
  end

  # Concise alias for `S3ObjectStore`.
  #
  # ```
  # store = ObjectStore::S3.new(bucket: "my-bucket", region: "us-east-1")
  # ```
  alias S3 = S3ObjectStore
end
