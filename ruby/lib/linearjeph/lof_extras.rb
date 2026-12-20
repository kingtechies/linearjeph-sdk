# frozen_string_literal: true

require "logger"

module Linearjeph
  module Lof
    # Strict integer-kobo input check. Money must never be a Float: 12.5, "12.50", "1e3", true, nil, NaN and numbers beyond
    # int64 are all refused. Digits-only strings ("250000") are accepted because form and JSON inputs often arrive as strings.
    module Kobo
      INT64_MAX = (2**63) - 1

      module_function

      def check(value, allow_negative: false)
        n = if value.is_a?(Integer) then value
            elsif value.is_a?(String) && value.match?(/\A-?(0|[1-9]\d{0,18})\z/) then value.to_i
            else raise Error, "amount must be a whole number of kobo (an integer, never a float)"
            end
        raise Error, "amount is outside the int64 range" if n > INT64_MAX || n < -(2**63)
        raise Error, "amount cannot be negative" if n.negative? && !allow_negative

        n
      end

      def valid?(value, allow_negative: false)
        check(value, allow_negative: allow_negative)
        true
      rescue Error
        false
      end
    end

    # ActiveRecord / ActiveModel attribute type for integer-kobo columns: reads as Integer, refuses to write a Float or a
    # decimal string. Without ActiveModel it is a plain class with the same cast / serialize / deserialize methods.
    #
    #   attribute :amount_kobo, Linearjeph::Lof::KoboType.new        # or after KoboType.register!: attribute :amount_kobo, :kobo
    #   tx.amount_kobo = 12.5     # raises Lof::Error instead of silently rounding money
    class KoboType < (defined?(::ActiveModel::Type::Integer) ? ::ActiveModel::Type::Integer : Object)
      def type = :kobo

      def cast(value) = value.nil? ? nil : Kobo.check(value, allow_negative: true)

      def serialize(value) = value.nil? ? nil : Kobo.check(value, allow_negative: true)

      def deserialize(value) = value.nil? ? nil : Kobo.check(value, allow_negative: true)

      def changed?(old_value, new_value, _new_value_before_type_cast = nil) = old_value != new_value

      # Registers :kobo with ActiveRecord when it is loaded. Returns true when it registered.
      def self.register!
        return false unless defined?(::ActiveRecord::Type) && ::ActiveRecord::Type.respond_to?(:register)

        ::ActiveRecord::Type.register(:kobo, self)
        true
      end
    end

    # Validation shared by KoboValidator.
    module KoboValidation
      def validate_each(record, attribute, value)
        opts = options.is_a?(Hash) ? options : {}
        min = opts.fetch(:min, 0)
        n = begin
          Kobo.check(value, allow_negative: !min.nil? && min.negative?)
        rescue Error
          return record.errors.add(attribute, "must be a whole number of kobo (an integer, never a decimal)")
        end
        record.errors.add(attribute, "must be at least #{min} kobo") if min && n < min
        record.errors.add(attribute, "must be at most #{opts[:max]} kobo") if opts[:max] && n > opts[:max]
      end
    end

    # Validator for +validates :amount_kobo, kobo: true+ (or kobo: { min: 100, max: 500_000_000 }). Refuses Floats and
    # decimal strings. An ActiveModel::EachValidator when ActiveModel is loaded, a plain class otherwise.
    if defined?(::ActiveModel::EachValidator)
      class KoboValidator < ::ActiveModel::EachValidator
        include KoboValidation
      end
    else
      class KoboValidator
        include KoboValidation
        attr_reader :options

        def initialize(options = {})
          @options = options
        end
      end
    end

    # PII redaction for logs. Replaces BVN/NIN-shaped 11 digit numbers, Nigerian phone numbers, emails, card numbers (Luhn
    # checked), 10 digit account numbers next to the word "account", ljk_ API keys, bearer tokens and JWTs.
    #
    #   logger.formatter = Linearjeph::Lof::RedactingFormatter.new          # wraps Logger::Formatter, or pass your own
    #   Linearjeph::Lof::Redact.text("bvn 22212345678")                     # "bvn [ID REDACTED]"
    module Redact
      SECRET_KEYS = /\A(password|passwd|pin|secret|token|api_?key|authorization|cookie|set-cookie|bvn|nin|card|cvv|cvc|pan|otp)\z/i

      module_function

      def text(str)
        s = str.to_s.dup
        s.gsub!(/\bljk_[A-Za-z0-9_]{8,}/, "ljk_[REDACTED]")
        s.gsub!(/\b(lofbk_|whsec_|lofc_|lofr1\.|lofs1\.)[A-Za-z0-9_.\-]{8,}/) { "#{Regexp.last_match(1)}[REDACTED]" }
        s.gsub!(/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]*/, "[JWT REDACTED]")
        s.gsub!(%r{\b(Bearer|Basic)\s+[A-Za-z0-9._~+/=-]{8,}}i) { "#{Regexp.last_match(1)} [REDACTED]" }
        s.gsub!(/\b[\w.+-]+@[\w-]+(\.[\w-]+)+\b/) { |m| mask_email(m) }
        s.gsub!(/(?<!\d)(?:\d[ -]?){12,18}\d(?!\d)/) { |m| LofVaultApi.card_number?(m) ? "[CARD REDACTED]" : m }
        s.gsub!(/(?<![\d+])(?:\+?234[ -]?|0)[789][01]\d[ -]?\d{3}[ -]?\d{4}(?!\d)/, "[PHONE REDACTED]")
        s.gsub!(%r{\b(account|acct|a/c|nuban)(\s*(?:no\.?|number|num)?\s*[:#=-]?\s*)(\d{10})\b}i) { "#{Regexp.last_match(1)}#{Regexp.last_match(2)}[ACCOUNT REDACTED]" }
        s.gsub!(/(?<!\d)\d{11}(?!\d)/, "[ID REDACTED]")
        s
      end

      def value(v, depth = 0)
        case v
        when String then text(v)
        when Hash
          return v if depth >= 8

          v.each_with_object({}) { |(k, x), o| o[k] = (k.is_a?(String) || k.is_a?(Symbol)) && k.to_s.match?(SECRET_KEYS) ? "[REDACTED]" : value(x, depth + 1) }
        when Array then depth >= 8 ? v : v.map { |x| value(x, depth + 1) }
        else v
        end
      end

      def mask_email(email)
        at = email.rindex("@")
        at.nil? || at < 1 ? "[EMAIL REDACTED]" : "#{email[0]}***#{email[at..]}"
      end
    end

    # Logger formatter that redacts PII from every message before it is written.
    class RedactingFormatter
      def initialize(inner = nil)
        @inner = inner || ::Logger::Formatter.new
      end

      def call(severity, time, progname, msg)
        text = msg.is_a?(String) ? msg : (msg.is_a?(Exception) ? "#{msg.message} (#{msg.class})" : msg.inspect)
        @inner.call(severity, time, progname, Redact.text(text))
      end
    end

    # Idempotency for your own money endpoints. A client that retries a transfer with the same Idempotency-Key gets the
    # first response back instead of moving money twice; the same key with a different request is refused (422); a retry
    # while the first call is still running gets 409. Responses with status 5xx are not stored. The key must be 8 to 200
    # characters of letters, digits and . _ : -
    #
    #   res = Lof::Idempotency.run(store, request.headers["Idempotency-Key"], "#{method} #{path} #{body}") { [201, {}, json] }
    #   # res = {status:, body:, headers:, replayed:}
    module Idempotency
      # In-process store for tests and single-process tools. Implement begin/get/finish/abort over Redis for a fleet.
      class MemoryStore
        def initialize(clock: nil)
          @rows = {}
          @clock = clock
          @lock = Mutex.new
        end

        def begin(key, fingerprint, lock_ttl)
          @lock.synchronize do
            row = @rows[key]
            return false if row && row[:exp] > tick

            @rows[key] = { fingerprint: fingerprint, done: false, response: nil, exp: tick + lock_ttl }
            true
          end
        end

        def get(key)
          @lock.synchronize do
            row = @rows[key]
            row && row[:exp] > tick ? row.slice(:fingerprint, :done, :response) : nil
          end
        end

        def finish(key, response, ttl)
          @lock.synchronize { @rows[key]&.merge!(done: true, response: response, exp: tick + ttl) }
        end

        def abort(key) = @lock.synchronize { @rows.delete(key) if @rows[key] && !@rows[key][:done] }

        private

        def tick = @clock ? @clock.call.to_i : Time.now.to_i
      end

      KEY_RE = /\A[A-Za-z0-9._:-]{8,200}\z/

      module_function

      # The block returns [status, headers, body_string]. Returns {status:, body:, headers:, replayed:}.
      def run(store, key, fingerprint_source, ttl: 86_400, lock_ttl: 60)
        return error(400, "idempotency_key_invalid", "Idempotency-Key must be 8 to 200 letters, digits or . _ : -") unless key.to_s.match?(KEY_RE)

        fp = OpenSSL::Digest::SHA256.hexdigest(fingerprint_source.to_s)
        unless store.begin(key, fp, lock_ttl)
          row = store.get(key)
          return error(409, "idempotency_conflict", "A request with this key is in progress.") if row.nil?
          return error(422, "idempotency_key_reused", "This Idempotency-Key was used with a different request.") unless Secure.equal?(row[:fingerprint], fp)
          return error(409, "idempotency_in_progress", "A request with this key is still running.") unless row[:done] && row[:response]

          r = row[:response]
          return { status: r[:status], body: r[:body], headers: (r[:headers] || {}).merge("Idempotent-Replayed" => "true"), replayed: true }
        end
        begin
          status, headers, body = yield
        rescue StandardError
          store.abort(key)
          raise
        end
        if status.to_i >= 500
          store.abort(key)
        else
          store.finish(key, { status: status.to_i, body: body.to_s, headers: headers || {} }, ttl)
        end
        { status: status.to_i, body: body.to_s, headers: headers || {}, replayed: false }
      end

      def error(status, code, message)
        { status: status, body: JSON.generate({ "error" => { "code" => code, "message" => message } }), headers: { "Content-Type" => "application/json" }, replayed: false }
      end
    end

    # Rack middleware applying Idempotency to unsafe methods (POST, PUT, PATCH, DELETE). With required: true a missing
    # Idempotency-Key is a 400; otherwise requests without one pass straight through.
    #
    #   use Linearjeph::Lof::IdempotencyRack, Linearjeph::Lof::Idempotency::MemoryStore.new
    class IdempotencyRack
      UNSAFE = %w[POST PUT PATCH DELETE].freeze

      def initialize(app, store, required: false, max_body: 1_048_576)
        @app = app
        @store = store
        @required = required
        @max_body = max_body
      end

      def call(env)
        return @app.call(env) unless UNSAFE.include?(env["REQUEST_METHOD"].to_s.upcase)

        key = env["HTTP_IDEMPOTENCY_KEY"]
        return @app.call(env) if key.nil? && !@required

        input = env["rack.input"]
        body = input ? input.read(@max_body + 1).to_s : ""
        input.rewind if input.respond_to?(:rewind)
        res = Idempotency.run(@store, key, "#{env['REQUEST_METHOD']} #{env['PATH_INFO']}?#{env['QUERY_STRING']} #{body}") do
          status, headers, rbody = @app.call(env)
          chunks = +""
          rbody.each { |c| chunks << c.to_s }
          rbody.close if rbody.respond_to?(:close)
          [status, headers.to_h, chunks]
        end
        [res[:status], res[:headers].merge("Content-Length" => res[:body].bytesize.to_s), [res[:body]]]
      end
    end
  end
end
