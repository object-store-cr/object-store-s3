require "atomic"
require "http/client"
require "json"
require "openssl"
require "sync"
require "uri"
require "xml"
require "object-store"

module ObjectStore
  # Immutable AWS credentials snapshot with optional session token & expiration.
  struct S3Credentials
    getter access_key_id : String
    getter secret_access_key : String
    getter session_token : String?
    getter expires_at : Time?

    def initialize(
      @access_key_id : String,
      @secret_access_key : String,
      @session_token : String? = nil,
      @expires_at : Time? = nil,
    )
    end

    # Returns `true` if the credentials have an expiration timestamp and are
    # within `buffer` of expiring (or already expired).
    def expired?(buffer : Time::Span = 60.seconds, now : Time = Time.utc) : Bool
      if exp = @expires_at
        now + buffer >= exp
      else
        false
      end
    end
  end

  # Interface for pluggable AWS credential providers (static, env, IMDSv2,
  # EKS IRSA / STS WebIdentity, custom brokers).
  module CredentialsProvider
    abstract def credentials : S3Credentials
  end

  # Static long-lived or pre-fetched AWS credentials.
  class StaticCredentialsProvider
    include CredentialsProvider

    def initialize(
      access_key_id : String,
      secret_access_key : String,
      session_token : String? = nil,
      expires_at : Time? = nil,
    )
      @credentials = S3Credentials.new(
        access_key_id: access_key_id,
        secret_access_key: secret_access_key,
        session_token: session_token,
        expires_at: expires_at,
      )
    end

    def initialize(@credentials : S3Credentials)
    end

    def credentials : S3Credentials
      @credentials
    end
  end

  # Reads `AWS_ACCESS_KEY_ID`, `AWS_SECRET_ACCESS_KEY`, and optional
  # `AWS_SESSION_TOKEN` from process environment variables on demand so
  # runtime env rotations are observed immediately.
  class EnvCredentialsProvider
    include CredentialsProvider

    def credentials : S3Credentials
      credentials? || raise Error.new("EnvCredentialsProvider: AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY must be set")
    end

    def credentials? : S3Credentials?
      ak = ENV["AWS_ACCESS_KEY_ID"]?
      sk = ENV["AWS_SECRET_ACCESS_KEY"]?
      return nil if ak.nil? || ak.empty? || sk.nil? || sk.empty?
      token = ENV["AWS_SESSION_TOKEN"]?
      token = nil if token && token.empty?
      S3Credentials.new(
        access_key_id: ak,
        secret_access_key: sk,
        session_token: token,
      )
    end
  end

  # Thread-safe caching base class that automatically refreshes temporary
  # credentials before they expire.
  abstract class RefreshingCredentialsProvider
    include CredentialsProvider

    getter refresh_buffer : Time::Span

    @refresh_count = Atomic(Int64).new(0_i64)
    @lock = Sync::RWLock.new
    @refresh_mutex = Sync::Mutex.new
    @refreshing = Atomic(Bool).new(false)
    @cached : S3Credentials?

    def initialize(@refresh_buffer : Time::Span = 5.minutes)
    end

    def refresh_count : Int64
      @refresh_count.get
    end

    def credentials : S3Credentials
      cached = @lock.read { @cached }
      if cached && !cached.expired?(buffer: @refresh_buffer)
        return cached
      end

      # If cached credentials are still valid (not hard-expired), perform a
      # single-flight proactive refresh without holding @lock across network I/O.
      # Concurrent readers continue serving the still-valid cached token while
      # one refresh runs, and transient refresh errors fall back to the cached token.
      if cached && !cached.expired?(buffer: 0.seconds)
        unless @refreshing.compare_and_set(false, true)[1]
          return cached
        end
        begin
          return @refresh_mutex.synchronize do
            current = @lock.read { @cached }
            if current && !current.expired?(buffer: @refresh_buffer)
              return current
            end
            begin
              fresh = fetch_credentials
              @lock.write { @cached = fresh }
              @refresh_count.add(1_i64)
              fresh
            rescue ex
              fallback = @lock.read { @cached } || cached
              if !fallback.expired?(buffer: 0.seconds)
                fallback
              else
                raise ex
              end
            end
          end
        ensure
          @refreshing.set(false)
        end
      end

      # Hard-expired or uninitialized: block callers until fresh credentials arrive,
      # still without holding @lock across network I/O.
      @refresh_mutex.synchronize do
        current = @lock.read { @cached }
        if current && !current.expired?(buffer: @refresh_buffer)
          return current
        end
        @refreshing.set(true)
        begin
          fresh = fetch_credentials
          @lock.write { @cached = fresh }
          @refresh_count.add(1_i64)
          fresh
        ensure
          @refreshing.set(false)
        end
      end
    end

    def invalidate : Nil
      @lock.write { @cached = nil }
    end

    protected abstract def fetch_credentials : S3Credentials
  end

  # Custom callback-backed refreshing credentials provider.
  class ProcCredentialsProvider < RefreshingCredentialsProvider
    @fetcher : Proc(S3Credentials)

    def initialize(refresh_buffer : Time::Span = 5.minutes, &block : -> S3Credentials)
      super(refresh_buffer)
      @fetcher = block
    end

    protected def fetch_credentials : S3Credentials
      @fetcher.call
    end
  end

  # AWS EC2 Instance Metadata Service v2 (IMDSv2) credentials provider.
  #
  # Performs the 3-step IMDSv2 flow:
  # 1. `PUT /latest/api/token` with `X-aws-ec2-metadata-token-ttl-seconds`
  # 2. `GET /latest/meta-data/iam/security-credentials/` (unless `role_name` given)
  # 3. `GET /latest/meta-data/iam/security-credentials/<role>`
  class ImdsCredentialsProvider < RefreshingCredentialsProvider
    DEFAULT_ENDPOINT  = "http://169.254.169.254"
    DEFAULT_TOKEN_TTL = 21_600

    getter endpoint : String
    getter role_name : String?
    getter token_ttl : Int32
    getter timeout : Time::Span

    def initialize(
      @endpoint : String = DEFAULT_ENDPOINT,
      @role_name : String? = nil,
      @token_ttl : Int32 = DEFAULT_TOKEN_TTL,
      refresh_buffer : Time::Span = 5.minutes,
      @timeout : Time::Span = 2.seconds,
    )
      super(refresh_buffer)
    end

    protected def fetch_credentials : S3Credentials
      uri = URI.parse(@endpoint)
      host = uri.host || raise Error.new("Invalid IMDS endpoint: #{@endpoint.inspect}")
      port = uri.port
      tls = uri.scheme == "https"
      base_path = uri.path.rstrip('/')

      client = HTTP::Client.new(host, port: port, tls: tls)
      client.connect_timeout = @timeout
      client.read_timeout = @timeout
      client.write_timeout = @timeout
      begin
        # 1. Fetch IMDSv2 session token
        token_headers = HTTP::Headers{
          "X-aws-ec2-metadata-token-ttl-seconds" => @token_ttl.to_s,
        }
        token_resp = client.put("#{base_path}/latest/api/token", headers: token_headers)
        unless token_resp.success?
          raise Error.new("IMDSv2 token request failed (#{token_resp.status_code}): #{token_resp.body}")
        end
        imds_token = token_resp.body.strip
        raise Error.new("IMDSv2 returned empty session token") if imds_token.empty?

        auth_headers = HTTP::Headers{"X-aws-ec2-metadata-token" => imds_token}

        # 2. Discover IAM role name if not explicitly configured
        role = @role_name
        if role.nil? || role.empty?
          role_resp = client.get("#{base_path}/latest/meta-data/iam/security-credentials/", headers: auth_headers)
          unless role_resp.success?
            raise Error.new("IMDSv2 role lookup failed (#{role_resp.status_code}): #{role_resp.body}")
          end
          role = role_resp.body.each_line.map(&.strip).find { |line| !line.empty? }
          if role.nil? || role.empty?
            raise Error.new("IMDSv2 returned no IAM role name")
          end
        end

        # 3. Fetch role credentials JSON
        encoded_role = URI.encode_path_segment(role)
        cred_resp = client.get(
          "#{base_path}/latest/meta-data/iam/security-credentials/#{encoded_role}",
          headers: auth_headers,
        )
        unless cred_resp.success?
          raise Error.new("IMDSv2 credentials fetch failed (#{cred_resp.status_code}): #{cred_resp.body}")
        end

        parsed = JSON.parse(cred_resp.body)
        ak = parsed["AccessKeyId"]?.try(&.as_s) || raise Error.new("IMDSv2 response missing AccessKeyId")
        sk = parsed["SecretAccessKey"]?.try(&.as_s) || raise Error.new("IMDSv2 response missing SecretAccessKey")
        tok = parsed["Token"]?.try(&.as_s)
        tok = nil if tok && tok.empty?
        exp_str = parsed["Expiration"]?.try(&.as_s)
        expires_at = exp_str ? Time.parse_rfc3339(exp_str) : nil

        S3Credentials.new(
          access_key_id: ak,
          secret_access_key: sk,
          session_token: tok,
          expires_at: expires_at,
        )
      ensure
        client.close rescue nil
      end
    end
  end

  # AWS EKS IRSA / STS `AssumeRoleWithWebIdentity` credentials provider.
  #
  # Re-reads `AWS_WEB_IDENTITY_TOKEN_FILE` on every refresh to seamlessly pick
  # up Kubernetes projected service account token rotations.
  class WebIdentityCredentialsProvider < RefreshingCredentialsProvider
    getter role_arn : String
    getter token_file : String
    getter role_session_name : String
    getter region : String
    getter sts_endpoint : String
    getter duration_seconds : Int32?
    getter timeout : Time::Span

    @tls_context : OpenSSL::SSL::Context::Client?

    def initialize(
      @role_arn : String = ENV["AWS_ROLE_ARN"]? || "",
      @token_file : String = ENV["AWS_WEB_IDENTITY_TOKEN_FILE"]? || "",
      @role_session_name : String = ENV["AWS_ROLE_SESSION_NAME"]? || "object-store-s3-session",
      @region : String = ENV["AWS_REGION"]? || ENV["AWS_DEFAULT_REGION"]? || "us-east-1",
      sts_endpoint : String? = nil,
      @duration_seconds : Int32? = nil,
      refresh_buffer : Time::Span = 5.minutes,
      @timeout : Time::Span = 10.seconds,
      @tls_context : OpenSSL::SSL::Context::Client? = nil,
    )
      super(refresh_buffer)
      @sts_endpoint = sts_endpoint || "https://sts.#{@region}.amazonaws.com"
    end

    protected def fetch_credentials : S3Credentials
      if @role_arn.empty? || @token_file.empty?
        raise Error.new("WebIdentityCredentialsProvider requires role_arn and token_file (AWS_ROLE_ARN and AWS_WEB_IDENTITY_TOKEN_FILE)")
      end

      jwt = File.read(@token_file).strip
      raise Error.new("WebIdentityCredentialsProvider: token file #{@token_file.inspect} is empty") if jwt.empty?

      params = URI::Params.new
      params["Action"] = "AssumeRoleWithWebIdentity"
      params["Version"] = "2011-06-15"
      params["RoleArn"] = @role_arn
      params["RoleSessionName"] = @role_session_name
      params["WebIdentityToken"] = jwt
      if dur = @duration_seconds
        params["DurationSeconds"] = dur.to_s
      end
      form_body = params.to_s

      uri = URI.parse(@sts_endpoint)
      host = uri.host || raise Error.new("Invalid STS endpoint: #{@sts_endpoint.inspect}")
      port = uri.port
      tls : Bool | OpenSSL::SSL::Context::Client = if uri.scheme == "https"
        @tls_context || true
      else
        false
      end
      req_path = uri.path.empty? ? "/" : uri.path

      client = HTTP::Client.new(host, port: port, tls: tls)
      client.connect_timeout = @timeout
      client.read_timeout = @timeout
      client.write_timeout = @timeout
      begin
        headers = HTTP::Headers{
          "Content-Type" => "application/x-www-form-urlencoded; charset=utf-8",
          "Accept"       => "application/xml",
        }
        resp = client.post(req_path, headers: headers, body: form_body)
        unless resp.success?
          raise Error.new("STS AssumeRoleWithWebIdentity failed (#{resp.status_code}): #{resp.body}")
        end

        doc = XML.parse(resp.body)
        ak = doc.xpath_node("//*[local-name()='Credentials']/*[local-name()='AccessKeyId']").try(&.content)
        sk = doc.xpath_node("//*[local-name()='Credentials']/*[local-name()='SecretAccessKey']").try(&.content)
        tok = doc.xpath_node("//*[local-name()='Credentials']/*[local-name()='SessionToken']").try(&.content)
        tok = nil if tok && tok.empty?
        exp_str = doc.xpath_node("//*[local-name()='Credentials']/*[local-name()='Expiration']").try(&.content)

        if ak.nil? || ak.empty? || sk.nil? || sk.empty?
          raise Error.new("STS AssumeRoleWithWebIdentity response missing AccessKeyId or SecretAccessKey")
        end

        expires_at = (exp_str && !exp_str.empty?) ? Time.parse_rfc3339(exp_str) : nil

        S3Credentials.new(
          access_key_id: ak,
          secret_access_key: sk,
          session_token: tok,
          expires_at: expires_at,
        )
      ensure
        client.close rescue nil
      end
    end
  end

  # Tries multiple `CredentialsProvider`s in order until one succeeds.
  class CredentialsProviderChain
    include CredentialsProvider

    getter providers : Array(CredentialsProvider)

    @active_index = Atomic(Int32).new(-1)

    def initialize(@providers : Array(CredentialsProvider))
    end

    def self.default(region : String = "us-east-1") : self
      chain = [] of CredentialsProvider
      chain << EnvCredentialsProvider.new
      role_arn = ENV["AWS_ROLE_ARN"]?
      token_file = ENV["AWS_WEB_IDENTITY_TOKEN_FILE"]?
      if role_arn && !role_arn.empty? && token_file && !token_file.empty?
        chain << WebIdentityCredentialsProvider.new(
          role_arn: role_arn,
          token_file: token_file,
          region: region,
        )
      end
      chain << ImdsCredentialsProvider.new
      new(chain)
    end

    def credentials : S3Credentials
      active = @active_index.get(:acquire)
      if active >= 0 && active < @providers.size
        provider = @providers[active]
        if provider.is_a?(EnvCredentialsProvider)
          if creds = provider.credentials?
            return creds
          end
        else
          begin
            return provider.credentials
          rescue
            # Fall through to probe all providers
          end
        end
      end

      errors = [] of String
      @providers.each_with_index do |provider, idx|
        if provider.is_a?(EnvCredentialsProvider)
          if creds = provider.credentials?
            @active_index.set(idx, :release)
            return creds
          else
            errors << "#{provider.class.name}: AWS_ACCESS_KEY_ID and AWS_SECRET_ACCESS_KEY must be set"
            next
          end
        end
        begin
          creds = provider.credentials
          @active_index.set(idx, :release)
          return creds
        rescue ex
          errors << "#{provider.class.name}: #{ex.message}"
        end
      end
      @active_index.set(-1, :release)
      raise Error.new("No credentials available from provider chain (#{errors.join("; ")})")
    end
  end
end
