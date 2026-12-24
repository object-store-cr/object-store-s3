# Main entrypoint for the `object-store-s3` shard.
#
# Requiring `"object-store-s3"` loads the core `object-store` interface and the
# S3-compatible driver (`ObjectStore::S3ObjectStore`, aliased as
# `ObjectStore::S3`), along with AWS SigV4 signing (`ObjectStore::S3SigV4`),
# pluggable credential providers (`ObjectStore::CredentialsProvider`,
# `ObjectStore::CredentialsProviderChain`, etc.), streaming multipart uploads
# (`ObjectStore::MultipartWriter`), and HTTP connection pooling
# (`ObjectStore::S3ConnectionPool`).
#
# ```
# require "object-store-s3"
#
# store = ObjectStore::S3.new(
#   bucket: "my-bucket",
#   region: "us-east-1",
#   path_style: false,
# )
# store.put("hello.txt", "world".to_slice)
# store.close
# ```
require "object-store"
require "./object_store/s3_store"
