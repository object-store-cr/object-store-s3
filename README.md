# object-store-s3

S3-compatible `ObjectStore` driver for Crystal (AWS S3, Cloudflare R2, MinIO, and LocalStack)—built on [`object-store`](https://github.com/object-store-cr/object-store).

## Features

- **AWS SigV4 request signing:** Built-in `ObjectStore::S3SigV4` (`AWS4-HMAC-SHA256`) with daily signing-key caching, RFC 3986 path segment encoding, and support for both path-style and virtual-hosted-style addressing.
- **Full `ObjectStore` support:** Implements `get`, `get_if_exists`, `get_opts` (`If-Match` / `If-None-Match`), `get_range` (HTTP `Range` reads & seekable `RangeReadIO`), `put`, conditional `put_if_absent` / `put_opts` (`PutMode`), `head`, `head_size`, `exists?`, `copy`, `copy_if_not_exists`, `ListObjectsV2` pagination (`list` & `list_with_delimiter`), `delete`, and batch `delete_many` (up to 1,000 keys per request with `Content-MD5`).
- **Automatic & streaming multipart uploads:** Transparent multipart uploads for large `put` payloads and concurrent streaming via `ObjectStore::MultipartWriter` (`open_write`, `open_multipart_write`, `multipart_writer`) with automatic `AbortMultipartUpload` on error.
- **Pluggable credentials & production transport:** Direct keys or `CredentialsProviderChain.default` (`EnvCredentialsProvider` -> `WebIdentityCredentialsProvider` -> `ImdsCredentialsProvider`), custom TLS/CA configuration, Server-Side Encryption (`AES256` / `aws:kms`), HTTP keep-alive connection pooling, and exponential-backoff retries with jitter.

## Installation

Add this to your application's `shard.yml`:

```yaml
dependencies:
  object-store-s3:
    github: object-store-cr/object-store-s3
    version: ~> 1.0.0
```

**Requirements:** Crystal `>= 1.22.0` and OpenSSL (`libssl-dev` / `openssl`) for HTTPS/TLS and SHA-256/HMAC SigV4 signing.

## Quick Start

```crystal
require "object-store-s3"

# `ObjectStore::S3` is an alias for `ObjectStore::S3ObjectStore`.
store = ObjectStore::S3.new(
  bucket: "analytics-lake",
  region: "us-east-1",
  path_style: false, # Use virtual-hosted-style URLs for AWS S3
)

begin
  store.put("demo/hello.txt", "hello from object-store-s3".to_slice)
  puts String.new(store.get("demo/hello.txt"))

  # Byte-range read (HTTP Range header)
  slice = store.get_range("demo/hello.txt", offset: 6_i64, length: 4_i64)
  puts String.new(slice) # => "from"

  # Conditional write (atomic create-if-absent via If-None-Match: *)
  created = store.put_if_absent("demo/hello.txt", "overwrite?".to_slice)
  puts created # => false

  # Paginated ListObjectsV2 and batch delete
  keys = store.list("demo/")
  store.delete_many(keys)
ensure
  store.close
end
```

## Addressing Modes (`path_style`)

`S3ObjectStore.new` defaults to **`path_style: true`** so custom S3-compatible endpoints (MinIO, LocalStack, Cloudflare R2) work out of the box without wildcard DNS:

| `path_style` | `endpoint` | Request URL format |
| --- | --- | --- |
| `true` *(default)* | `nil` (AWS S3) | `https://s3.<region>.amazonaws.com/<bucket>/<key>` |
| `true` *(default)* | `"http://localhost:9000"` | `http://localhost:9000/<bucket>/<key>` |
| `false` *(virtual-hosted)* | `nil` (AWS S3) | `https://<bucket>.s3.<region>.amazonaws.com/<key>` |
| `false` *(virtual-hosted)* | `"https://s3.example.com"` | `https://<bucket>.s3.example.com/<key>` |

```crystal
# AWS S3 with virtual-hosted-style addressing
aws_store = ObjectStore::S3.new(
  bucket: "my-prod-bucket",
  region: "us-west-2",
  path_style: false,
)

# MinIO / LocalStack (path_style defaults to true)
minio_store = ObjectStore::S3.new(
  bucket: "dev-bucket",
  region: "us-east-1",
  access_key: "minioadmin",
  secret_key: "minioadmin",
  endpoint: "http://127.0.0.1:9000",
)

# Cloudflare R2 (path_style defaults to true)
r2_store = ObjectStore::S3.new(
  bucket: "edge-assets",
  region: "auto",
  endpoint: "https://<account-id>.r2.cloudflarestorage.com",
)
```

## Credentials

`S3ObjectStore.new` resolves credentials in the following order:

1. **Explicit `credentials_provider:`** — any `ObjectStore::CredentialsProvider` instance.
2. **Direct credentials (`access_key:` + `secret_key:`, optional `session_token:`)** — wrapped in `ObjectStore::StaticCredentialsProvider`. Providing only one of `access_key` or `secret_key` raises `ArgumentError`.
3. **Default credential chain (`CredentialsProviderChain.default(region: region)`)** — used automatically when neither `credentials_provider` nor `access_key`/`secret_key` is supplied.

### Default Provider Chain Order

`ObjectStore::CredentialsProviderChain.default(region: "us-east-1")` tries providers in this exact order and caches the active provider for subsequent requests:

1. **`ObjectStore::EnvCredentialsProvider`** — reads `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and optional `AWS_SESSION_TOKEN` from `ENV` on demand (so runtime environment rotations are picked up immediately).
2. **`ObjectStore::WebIdentityCredentialsProvider`** *(EKS IRSA)* — included when both `AWS_ROLE_ARN` and `AWS_WEB_IDENTITY_TOKEN_FILE` are set and non-empty. Calls STS `AssumeRoleWithWebIdentity` and re-reads the projected service-account JWT file on every refresh.
3. **`ObjectStore::ImdsCredentialsProvider`** *(EC2 IMDSv2)* — performs the 3-step IMDSv2 flow against `http://169.254.169.254` (`PUT /latest/api/token` -> role discovery -> role credentials JSON).

### Built-in Credential Providers

All expiring providers inherit from `ObjectStore::RefreshingCredentialsProvider`, which caches credentials behind an RWLock, performs single-flight proactive refreshes before expiration (`refresh_buffer: 5.minutes` by default), and falls back to still-valid cached credentials on transient refresh errors.

```crystal
# Direct static credentials (optional STS session_token)
store = ObjectStore::S3.new(
  bucket: "my-bucket",
  region: "us-east-1",
  access_key: ENV["AWS_ACCESS_KEY_ID"],
  secret_key: ENV["AWS_SECRET_ACCESS_KEY"],
  session_token: ENV["AWS_SESSION_TOKEN"]?,
)

# Custom callback-backed refreshing credentials (e.g., Vault or custom STS broker)
broker = ObjectStore::ProcCredentialsProvider.new(refresh_buffer: 2.minutes) do
  ObjectStore::S3Credentials.new(
    access_key_id: "ASIA...",
    secret_access_key: "secret...",
    session_token: "token...",
    expires_at: Time.utc + 1.hour,
  )
end

store = ObjectStore::S3.new(
  bucket: "my-bucket",
  region: "us-east-1",
  credentials_provider: broker,
)

# Custom ordered fallback chain
chain = ObjectStore::CredentialsProviderChain.new([
  ObjectStore::EnvCredentialsProvider.new,
  ObjectStore::ImdsCredentialsProvider.new(role_name: "app-worker-role", timeout: 3.seconds),
] of ObjectStore::CredentialsProvider)
```

## TLS Configuration

- **`use_tls : Bool? = nil`**:
  - When `endpoint` is `nil` (AWS S3), defaults to `true` (`https`). Pass `use_tls: false` to force plaintext `http`.
  - When `endpoint` is provided, inferred from the endpoint URI scheme (defaulting to `"http"` if omitted) unless explicitly overridden with `use_tls: true` or `use_tls: false`.
- **`ca_certificates_path : String? = nil`**: Path to a custom CA certificate bundle file (PEM) or a directory of OpenSSL-hashed CA certificates.
- **`tls_context : OpenSSL::SSL::Context::Client? = nil`**: Supply a preconfigured `OpenSSL::SSL::Context::Client` (e.g., for mutual TLS client certificates or custom cipher/verification settings). If `ca_certificates_path` is also given, it is applied to this context.

```crystal
tls = OpenSSL::SSL::Context::Client.new
tls.certificate_chain = "/etc/certs/client.pem"
tls.private_key = "/etc/certs/client.key"

store = ObjectStore::S3.new(
  bucket: "secure-bucket",
  region: "us-east-1",
  endpoint: "https://s3.internal.example.com",
  use_tls: true,
  tls_context: tls,
  ca_certificates_path: "/etc/certs/internal-ca.pem",
)
```

## Server-Side Encryption (SSE)

Configure `sse_algorithm` (sent as `x-amz-server-side-encryption`) and optional `sse_kms_key_id` (sent as `x-amz-server-side-encryption-aws-kms-key-id`). SSE headers are automatically attached to single PUTs, conditional PUTs, `CreateMultipartUpload`, and server-side `copy` / `copy_if_not_exists` requests.

```crystal
# SSE-S3 (AES256)
sse_s3_store = ObjectStore::S3.new(
  bucket: "encrypted-bucket",
  region: "us-east-1",
  path_style: false,
  sse_algorithm: "AES256",
)

# SSE-KMS with a customer-managed KMS key
sse_kms_store = ObjectStore::S3.new(
  bucket: "encrypted-bucket",
  region: "us-east-1",
  path_style: false,
  sse_algorithm: "aws:kms",
  sse_kms_key_id: "arn:aws:kms:us-east-1:123456789012:key/1234abcd-12ab-34cd-56ef-1234567890ab",
)
```

## Multipart Uploads & Streaming I/O

### Multipart Options

| Parameter | Default | Description |
| --- | --- | --- |
| `multipart_threshold` | `16 MiB` (`DEFAULT_MULTIPART_THRESHOLD`) | Minimum payload size before `put`, `put_if_absent`, `put_opts`, and `open_write` switch from single PUT to S3 Multipart Upload. |
| `multipart_part_size` | `8 MiB` (`DEFAULT_MULTIPART_PART_SIZE`) | Size of each uploaded part (must be `> 0` and `<= Int32::MAX`; S3 enforces a maximum of 10,000 parts). |
| `multipart_concurrency` | `4` (`DEFAULT_MULTIPART_CONCURRENCY`) | Maximum number of `UploadPart` requests executed concurrently across fibers. |

### Streaming Uploads with `ObjectStore::MultipartWriter`

- **`open_write(path) { |writer| ... }`**: Yields an `ObjectStore::MultipartWriter` configured with `single_put_threshold: multipart_threshold`. Small payloads complete in a single `PUT`; payloads reaching `multipart_threshold` seamlessly spill to concurrent `UploadPart` calls and abort cleanly on error.
- **`open_multipart_write(path, part_size:, content_type:, if_none_match:, concurrency:) { |writer| ... }`**: Always streams via `ObjectStore::MultipartWriter`, calling `CompleteMultipartUpload` when the block exits normally and `AbortMultipartUpload` if an exception is raised.
- **`multipart_writer(path, ...)`**: Returns a `MultipartWriter` directly when you need manual lifecycle control (`write`, `close`, `abort`).

```crystal
store = ObjectStore::S3.new(
  bucket: "warehouse",
  region: "us-east-1",
  multipart_threshold: 16_i64 * 1024 * 1024,
  multipart_part_size: 8_i64 * 1024 * 1024,
  multipart_concurrency: 4,
)

# Automatic single-PUT vs multipart streaming via open_write
store.open_write("exports/events.ndjson") do |io|
  100_000.times { |i| io << %({"id":#{i}}\n) }
end

# Explicit multipart streaming with custom part size, content type, and CAS guard
store.open_multipart_write(
  "exports/dataset.parquet",
  part_size: 16_i64 * 1024 * 1024,
  content_type: "application/vnd.apache.parquet",
  if_none_match: "*",
  concurrency: 8,
) do |writer|
  File.open("local.parquet", "r") { |file| IO.copy(file, writer) }
end

# Manual MultipartWriter lifecycle (supports explicit abort)
writer = store.multipart_writer("exports/manual.bin", part_size: 8_i64 * 1024 * 1024)
begin
  writer.write(chunk_bytes)
  writer.close
rescue ex
  writer.abort
  raise ex
end
```

### Generic `ObjectStore#put_multipart` Interface

`S3ObjectStore` also inherits the backend-agnostic `ObjectStore#put_multipart` API (`ObjectStore::MultipartUpload`), which delegates to `open_write` on `#complete`:

```crystal
store.put_multipart("exports/chunks.bin") do |upload|
  upload.put_part(part_one)
  upload.put_part(part_two)
end
```

### Streaming Random-Access Reads (`RangeReadIO`)

`open_read` and `open_read_io` return a seekable `ObjectStore::RangeReadIO` backed by `HEAD` + HTTP `Range` requests with an LRU block cache (`range_chunk_size` defaults to `256 KiB`; `range_max_cached_chunks` defaults to `16`), so callers can seek directly to file footers without downloading the entire object:

```crystal
store.open_read("exports/dataset.parquet") do |io|
  io.seek(-8, IO::Seek::End)
  footer_magic = Bytes.new(8)
  io.read_fully(footer_magic)
end
```

## Retries, Timeouts & Connection Pooling

| Parameter | Default | Description |
| --- | --- | --- |
| `max_retries` | `4` (`DEFAULT_MAX_RETRIES`) | Maximum retry attempts after the initial request (set `0` to disable retries). |
| `base_backoff_ms` | `100` (`DEFAULT_BASE_BACKOFF_MS`) | Base delay in milliseconds for exponential backoff with 50%–100% jitter, capped at `30_000` ms (`DEFAULT_MAX_BACKOFF_MS`). |
| `connect_timeout` | `10.seconds` (`DEFAULT_CONNECT_TIMEOUT`) | TCP/TLS connection establishment timeout. |
| `read_timeout` | `60.seconds` (`DEFAULT_READ_TIMEOUT`) | Per-socket read timeout. |
| `write_timeout` | `60.seconds` (`DEFAULT_WRITE_TIMEOUT`) | Per-socket write timeout. |
| `max_pool_size` | `32` (`DEFAULT_MAX_POOL_SIZE`) | Maximum idle HTTP/1.1 keep-alive connections retained in `S3ConnectionPool`. |
| `max_active_connections` | `64` (`DEFAULT_MAX_ACTIVE_CONNECTIONS`) | Maximum concurrent in-flight HTTP connections enforced by the pool semaphore. |

- **Retriable conditions:** HTTP status codes `408`, `429`, and `5xx` (honoring RFC 7231 `Retry-After` headers), transient transport/TLS exceptions (`IO::Error`, `IO::TimeoutError`, `Socket::Error`, `OpenSSL::SSL::Error`), and S3 HTTP 200 XML `<Error>` responses (`InternalError`, `SlowDown`, `ServiceUnavailable`) during `CompleteMultipartUpload`.
- **Connection pool lifecycle:** `store.connection_pool` exposes the underlying `ObjectStore::S3ConnectionPool` (alias for `ObjectStore::HttpConnectionPool`, idle TTL `60.seconds`). Always call `store.close` during shutdown to close idle keep-alive sockets.

```crystal
store = ObjectStore::S3.new(
  bucket: "high-throughput",
  region: "us-east-1",
  path_style: false,
  connect_timeout: 5.seconds,
  read_timeout: 30.seconds,
  write_timeout: 30.seconds,
  max_pool_size: 64,
  max_active_connections: 128,
  max_retries: 5,
  base_backoff_ms: 200,
)
```

## URI Routing with `ObjectStore::Registry`

Wire an `ObjectStore::S3` instance into `ObjectStore::Registry` to route `s3://` URIs alongside `file://` and `mem://`:

```crystal
require "object-store-s3"

s3 = ObjectStore::S3.new(
  bucket: "analytics-lake",
  region: "us-east-1",
  path_style: false,
)

registry = ObjectStore::Registry.new
registry.register("s3", s3)

store, path = registry.resolve("s3://warehouse/2026/events.parquet")
meta = store.head(path)
puts "#{meta.path}: #{meta.size} bytes (ETag: #{meta.e_tag})"
```

## Direct SigV4 Signing

`ObjectStore::S3SigV4` can also be used standalone to sign any Crystal `HTTP::Request`:

```crystal
require "object-store-s3"

req = HTTP::Request.new(
  "GET",
  "/my-bucket/path/to/object.txt",
  HTTP::Headers{"Host" => "s3.us-east-1.amazonaws.com"},
)

ObjectStore::S3SigV4.sign(
  request: req,
  region: "us-east-1",
  access_key: ENV["AWS_ACCESS_KEY_ID"],
  secret_key: ENV["AWS_SECRET_ACCESS_KEY"],
  session_token: ENV["AWS_SESSION_TOKEN"]?,
)
```

## Testing & Benchmarking

```bash
crystal spec
crystal spec -Dexecution_context
crystal run --release -Dexecution_context bench/benchmark.cr
```
