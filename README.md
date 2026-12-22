# object-store-s3

S3-compatible `ObjectStore` driver for Crystal (AWS S3, Cloudflare R2, MinIO, and LocalStack)—built on [`object-store`](https://github.com/object-store-cr/object-store).

## Features

- **AWS SigV4 request signing:** Built-in `ObjectStore::S3SigV4` signing for virtual-hosted and path-style endpoints.
- **Full `ObjectStore` support:** Implements `get`, `get_range` (HTTP `Range` reads & `RangeReadIO`), `put`, conditional `put_if_absent` / `PutMode`, `head`, `ListObjectsV2` pagination, `delete`, and batch `delete_many`.
- **Streaming multipart uploads:** `ObjectStore::MultipartWriter` streams large payloads concurrently via S3 Multipart Upload without buffering entire files in memory, aborting cleanly on error.
- **Pluggable credentials & pooling:** Supports `StaticCredentialsProvider`, `EnvCredentialsProvider`, `ImdsCredentialsProvider` (EC2 IMDSv2), `WebIdentityCredentialsProvider` (EKS IRSA), `ProcCredentialsProvider`, `CredentialsProviderChain`, HTTP connection pooling, SSE (`AES256`/`aws:kms`), and exponential-backoff retries.

## Installation

Add this to your application's `shard.yml`:

```yaml
dependencies:
  object-store-s3:
    github: object-store-cr/object-store-s3
    branch: main
```

**Native prerequisites:** `libssl-dev` (required for HTTPS/TLS and SHA-256/HMAC SigV4 signing).

## Quick Example

```crystal
require "object-store-s3"

store = ObjectStore::S3.new(
  bucket: "analytics-lake",
  region: "us-east-1",
  endpoint: ENV["S3_ENDPOINT"]?,
  credentials_provider: ObjectStore::EnvCredentialsProvider.new,
)

store.put("demo/hello.txt", "hello from object-store-s3".to_slice)
puts String.new(store.get("demo/hello.txt"))
```

## Testing & Benchmarking

```bash
crystal spec
crystal spec -Dexecution_context
crystal run --release -Dexecution_context bench/benchmark.cr
```
