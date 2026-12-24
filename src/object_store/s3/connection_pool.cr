require "object-store"

module ObjectStore
  # Thread-safe HTTP/1.1 keep-alive connection pool used by `S3ObjectStore`.
  #
  # This is an alias for `ObjectStore::HttpConnectionPool` from the core
  # `object-store` shard, providing bounded concurrency
  # (`max_active_connections`), idle connection reuse (`max_pool_size` and
  # `idle_timeout`), and configurable connect/read/write timeouts.
  #
  # ```
  # pool = ObjectStore::S3ConnectionPool.new(
  #   host: "s3.us-east-1.amazonaws.com",
  #   tls: true,
  #   max_pool_size: 32,
  #   max_active_connections: 64,
  # )
  # begin
  #   client = pool.checkout
  #   pool.checkin(client)
  # ensure
  #   pool.close
  # end
  # ```
  alias S3ConnectionPool = HttpConnectionPool
end
