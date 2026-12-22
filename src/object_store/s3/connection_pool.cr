require "http/client"
require "openssl"
require "sync"
require "uri"

module ObjectStore
  # Thread-safe pool of reusable `HTTP::Client` connections for `S3ObjectStore`.
  #
  # Reuses HTTP/1.1 keep-alive connections across fibers/threads, bounds total
  # simultaneous in-flight connections via a counting semaphore
  # (`max_active_connections`, default 64) so concurrent bursts cannot exhaust
  # file descriptors, applies connect/read/write timeouts and optional custom
  # TLS contexts, and automatically discards clients on error, EOF, or
  # `Connection: close`.
  class S3ConnectionPool
    DEFAULT_MAX_POOL_SIZE          = 32
    DEFAULT_MAX_ACTIVE_CONNECTIONS = 64

    getter host : String
    getter port : Int32?
    getter connect_timeout : Time::Span
    getter read_timeout : Time::Span
    getter write_timeout : Time::Span
    getter max_pool_size : Int32
    getter max_active_connections : Int32
    getter created_count : Int64 = 0_i64

    @tls : Bool | OpenSSL::SSL::Context::Client
    @mutex = Sync::Mutex.new
    @idle = Array(HTTP::Client).new
    @permits : Channel(Nil)
    @active_count = Atomic(Int64).new(0_i64)
    @closed = false

    def initialize(
      @host : String,
      @port : Int32? = nil,
      @tls : Bool | OpenSSL::SSL::Context::Client = false,
      @connect_timeout : Time::Span = 10.seconds,
      @read_timeout : Time::Span = 60.seconds,
      @write_timeout : Time::Span = 60.seconds,
      @max_pool_size : Int32 = DEFAULT_MAX_POOL_SIZE,
      @max_active_connections : Int32 = DEFAULT_MAX_ACTIVE_CONNECTIONS,
    )
      raise ArgumentError.new("max_pool_size must be non-negative") if @max_pool_size < 0
      raise ArgumentError.new("max_active_connections must be positive") if @max_active_connections <= 0
      @permits = Channel(Nil).new(@max_active_connections)
      @max_active_connections.times { @permits.send(nil) }
    end

    def idle_size : Int32
      @mutex.synchronize { @idle.size }
    end

    def active_connections : Int32
      @active_count.get.to_i32
    end

    def checkout : HTTP::Client
      @permits.receive
      @active_count.add(1_i64)
      begin
        client = @mutex.synchronize do
          if idle = @idle.pop?
            idle
          else
            @created_count += 1_i64
            nil
          end
        end
        client || build_client
      rescue ex
        @active_count.sub(1_i64)
        @permits.send(nil)
        raise ex
      end
    end

    def checkin(client : HTTP::Client) : Nil
      should_close = false
      begin
        @mutex.synchronize do
          if @closed || @idle.size >= @max_pool_size
            should_close = true
          else
            @idle << client
          end
        end
        close_client(client) if should_close
      ensure
        @active_count.sub(1_i64)
        @permits.send(nil)
      end
    end

    def discard(client : HTTP::Client) : Nil
      begin
        close_client(client)
      ensure
        @active_count.sub(1_i64)
        @permits.send(nil)
      end
    end

    def close : Nil
      clients = @mutex.synchronize do
        @closed = true
        drained = @idle.dup
        @idle.clear
        drained
      end
      clients.each { |c| close_client(c) }
    end

    private def close_client(client : HTTP::Client) : Nil
      client.close
    rescue
    end

    private def build_client : HTTP::Client
      client = HTTP::Client.new(@host, port: @port, tls: @tls)
      client.connect_timeout = @connect_timeout
      client.read_timeout = @read_timeout
      client.write_timeout = @write_timeout
      client.compress = false
      client
    end
  end
end
