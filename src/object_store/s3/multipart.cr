require "sync"
require "wait_group"

module ObjectStore
  # Streaming write-only `IO` that uploads data to S3 via Multipart Upload
  # (`CreateMultipartUpload` -> `UploadPart` -> `CompleteMultipartUpload`),
  # uploading parts concurrently up to `concurrency` fibers while preserving
  # exact part ordering and automatically aborting (`AbortMultipartUpload`) on error.
  #
  # Instances are typically obtained through `S3ObjectStore#open_write`,
  # `S3ObjectStore#open_multipart_write`, or `S3ObjectStore#multipart_writer`.
  #
  # ```
  # store.open_multipart_write(
  #   "exports/archive.bin",
  #   part_size: 8_i64 * 1024 * 1024,
  #   concurrency: 4,
  # ) do |writer|
  #   writer.write(chunk_1)
  #   writer.write(chunk_2)
  # end
  # ```
  class MultipartWriter < IO
    # Default multipart part size (8 MiB).
    DEFAULT_PART_SIZE = 8_i64 * 1024 * 1024 # 8 MiB

    # Target `S3ObjectStore` backing this upload.
    getter store : S3ObjectStore
    # Destination object key within `store`.
    getter path : String
    # Target byte size for each uploaded part (except the trailing final part).
    getter part_size : Int64
    # MIME `Content-Type` sent on `CreateMultipartUpload` (or single-object `PUT`).
    getter content_type : String
    # Maximum number of `UploadPart` requests allowed in flight concurrently.
    getter concurrency : Int32
    # S3 multipart `UploadId`, populated lazily when the first part is initiated.
    getter upload_id : String?
    # Total number of bytes accepted by `#write` so far.
    getter bytes_written : Int64 = 0_i64
    # Returns `true` if this upload has been aborted.
    getter? aborted : Bool = false

    @buffer : IO::Memory
    @buf_pos : Int32 = 0
    @parts : Array({Int32, String})
    @next_part_number : Int32 = 1
    @closed : Bool = false
    @single_put_threshold : Int64?
    @if_none_match : String?
    @mutex = Sync::Mutex.new
    @slots : Channel(Nil)? = nil
    @in_flight = WaitGroup.new
    @cancelled = Atomic(Bool).new(false)
    @first_error : Exception? = nil

    # Creates a streaming `MultipartWriter` for *path* in *store*.
    #
    # - *part_size*: Size of each part in bytes (default `8 MiB`; must be `> 0`
    #   and `<= Int32::MAX`). Note that S3 limits multipart uploads to 10,000 parts.
    # - *content_type*: `Content-Type` header for the resulting object.
    # - *single_put_threshold*: When set, payloads smaller than this threshold
    #   are buffered and committed as a single `PUT` on `#close` instead of
    #   initiating a multipart upload.
    # - *if_none_match*: Optional `If-None-Match` precondition header (e.g. `"*"`
    #   for atomic create-if-absent on completion).
    # - *concurrency*: Maximum concurrent `UploadPart` fibers (defaults to
    #   `store.multipart_concurrency`).
    #
    # Raises `ArgumentError` if *part_size* or *concurrency* is out of range.
    #
    # ```
    # writer = ObjectStore::MultipartWriter.new(
    #   store: store,
    #   path: "logs/stream.bin",
    #   part_size: 8_i64 * 1024 * 1024,
    #   concurrency: 4,
    # )
    # writer.write(bytes)
    # writer.close
    # ```
    def initialize(
      @store : S3ObjectStore,
      @path : String,
      @part_size : Int64 = DEFAULT_PART_SIZE,
      @content_type : String = "application/octet-stream",
      @single_put_threshold : Int64? = nil,
      @if_none_match : String? = nil,
      concurrency : Int32? = nil,
    )
      raise ArgumentError.new("part_size must be positive, got #{@part_size}") if @part_size <= 0_i64
      raise ArgumentError.new("part_size must be <= #{Int32::MAX}, got #{@part_size}") if @part_size > Int32::MAX.to_i64
      @concurrency = concurrency || @store.multipart_concurrency
      raise ArgumentError.new("concurrency must be positive, got #{@concurrency}") if @concurrency <= 0
      @buffer = IO::Memory.new
      @parts = Array({Int32, String}).new
      if @concurrency > 1
        slots = Channel(Nil).new(@concurrency)
        @concurrency.times { slots.send(nil) }
        @slots = slots
      end
    end

    # Returns the number of parts dispatched for upload so far.
    def parts_uploaded : Int32
      @next_part_number - 1
    end

    # Returns the number of parts whose `UploadPart` RPC has completed.
    def parts_completed : Int32
      @mutex.synchronize { @parts.size }
    end

    # Returns `true` after `#close` or `#abort` has been called.
    def closed? : Bool
      @closed
    end

    # Returns the total number of bytes written so far (alias of `#bytes_written`).
    def pos : Int64
      @bytes_written
    end

    # Always raises `IO::Error` because `MultipartWriter` is write-only.
    def read(slice : Bytes) : Int32
      raise IO::Error.new("MultipartWriter is write-only")
    end

    # Appends *slice* to the upload stream, initiating the multipart upload and
    # dispatching concurrent `UploadPart` requests whenever buffered data
    # reaches `#part_size` (and exceeds `single_put_threshold`, if configured).
    #
    # On any upload error, the multipart upload is automatically aborted before
    # re-raising the exception.
    #
    # ```
    # writer = store.multipart_writer("data/output.bin")
    # writer.write("hello ".to_slice)
    # writer.write("world".to_slice)
    # writer.close
    # ```
    def write(slice : Bytes) : Nil
      check_open
      return if slice.empty?

      if err = fetch_first_error
        raise err
      end

      @bytes_written += slice.size.to_i64

      threshold = @single_put_threshold
      if @upload_id.nil? && threshold && (buffered_size.to_i64 + slice.size.to_i64) < threshold
        @buffer.write(slice)
        return
      end

      part_len = @part_size.to_i32

      # Drain full part_size chunks already in @buffer by advancing @buf_pos
      # (avoiding O(N^2) tail copies when flushing large buffers).
      while buffered_size >= part_len
        flush_buffered_chunk(part_len)
      end

      offset = 0
      remaining = slice.size

      if buffered_size > 0
        rem_buf = buffered_size
        if rem_buf.to_i64 + remaining.to_i64 >= @part_size
          need = part_len - rem_buf
          part_copy = Bytes.new(part_len)
          @buffer.to_slice[@buf_pos, rem_buf].copy_to(part_copy[0, rem_buf])
          slice[offset, need].copy_to(part_copy[rem_buf, need])
          reset_buffer
          upload_part_bytes(part_copy)
          offset += need
          remaining -= need
        else
          compact_buffer if @buf_pos >= part_len
          @buffer.write(slice[offset, remaining])
          return
        end
      end

      while remaining >= part_len
        chunk = if @concurrency == 1
                  slice[offset, part_len]
                else
                  part_copy = Bytes.new(part_len)
                  slice[offset, part_len].copy_to(part_copy)
                  part_copy
                end
        upload_part_bytes(chunk)
        offset += part_len
        remaining -= part_len
      end

      if remaining > 0
        @buffer.write(slice[offset, remaining])
      end
    rescue ex
      abort_silently
      raise ex
    end

    # Cancels any in-flight part uploads, waits for worker fibers to finish,
    # and issues `AbortMultipartUpload` if an upload was initiated.
    #
    # Safe to call multiple times; subsequent calls are no-ops.
    #
    # ```
    # writer = store.multipart_writer("tmp/cancelled.bin")
    # writer.write(partial_chunk)
    # writer.abort
    # ```
    def abort : Nil
      return if @aborted
      @aborted = true
      @closed = true
      @cancelled.set(true)
      wait_all_in_flight
      reset_buffer
      if uid = @upload_id
        @store.abort_multipart_upload(@path, uid)
      end
    end

    # Flushes any remaining buffered bytes, waits for all in-flight parts to
    # finish, and commits the object via `CompleteMultipartUpload` (or a single
    # `PUT` if no multipart upload was initiated and the payload is empty or
    # below `single_put_threshold`).
    #
    # Safe to call multiple times; subsequent calls are no-ops. Automatically
    # aborts the multipart upload if completion fails.
    def close : Nil
      return if @closed
      begin
        rem = buffered_size
        if @upload_id.nil?
          data = @buffer.to_slice[@buf_pos, rem]
          threshold = @single_put_threshold
          if data.empty? || (threshold && data.size.to_i64 < threshold)
            @store.put_single_object(@path, data, content_type: @content_type, if_none_match: @if_none_match)
            reset_buffer
            @closed = true
            return
          end
          # Explicit multipart upload with data smaller than part_size
          flush_buffered_chunk(rem)
        elsif rem > 0
          flush_buffered_chunk(rem)
        end

        wait_all_in_flight
        if err = fetch_first_error
          raise err
        end

        uid = @upload_id.not_nil!
        ordered_parts = @mutex.synchronize { @parts.sort_by(&.[0]) }
        @store.complete_multipart_upload(@path, uid, ordered_parts, if_none_match: @if_none_match, size: @bytes_written)
        reset_buffer
        @closed = true
      rescue ex
        abort_silently
        raise ex
      end
    end

    private def buffered_size : Int32
      @buffer.size - @buf_pos
    end

    private def reset_buffer : Nil
      @buffer.clear
      @buf_pos = 0
    end

    private def compact_buffer : Nil
      return if @buf_pos == 0
      rem = buffered_size
      if rem <= 0
        reset_buffer
      else
        rest = Bytes.new(rem)
        @buffer.to_slice[@buf_pos, rem].copy_to(rest)
        reset_buffer
        @buffer.write(rest)
      end
    end

    private def ensure_initiated : String
      @upload_id ||= @store.create_multipart_upload(@path, content_type: @content_type)
    end

    private def flush_buffered_chunk(chunk_len : Int32) : Nil
      if @concurrency == 1
        part_slice = @buffer.to_slice[@buf_pos, chunk_len]
        upload_part_bytes(part_slice)
        @buf_pos += chunk_len
        if @buf_pos >= @buffer.size
          reset_buffer
        end
      else
        part_copy = Bytes.new(chunk_len)
        @buffer.to_slice[@buf_pos, chunk_len].copy_to(part_copy)
        @buf_pos += chunk_len
        if @buf_pos >= @buffer.size
          reset_buffer
        end
        upload_part_bytes(part_copy)
      end
    end

    private def upload_part_bytes(part_copy : Bytes) : Nil
      if err = fetch_first_error
        raise err
      end

      part_number = @next_part_number
      if part_number > 10_000
        raise Error.new("S3 multipart upload exceeds maximum 10,000 parts")
      end

      uid = ensure_initiated
      @next_part_number += 1

      if slots = @slots
        slots.receive
        if err = fetch_first_error
          slots.send(nil)
          raise err
        end

        @in_flight.add(1)
        begin
          spawn do
            begin
              unless @cancelled.get
                etag = @store.upload_part(@path, uid, part_number, part_copy)
                @mutex.synchronize { @parts << {part_number, etag} }
              end
            rescue ex
              @cancelled.set(true)
              @mutex.synchronize { @first_error ||= ex }
            ensure
              slots.send(nil)
              @in_flight.done
            end
          end
        rescue ex
          @in_flight.done
          slots.send(nil)
          raise ex
        end
      else
        etag = @store.upload_part(@path, uid, part_number, part_copy)
        @mutex.synchronize { @parts << {part_number, etag} }
      end
    end

    private def wait_all_in_flight : Nil
      @in_flight.wait
    end

    private def fetch_first_error : Exception?
      @mutex.synchronize { @first_error }
    end

    private def abort_silently : Nil
      return if @aborted
      @aborted = true
      @closed = true
      @cancelled.set(true)
      wait_all_in_flight
      reset_buffer
      if uid = @upload_id
        @store.abort_multipart_upload(@path, uid) rescue nil
      end
    end
  end
end
