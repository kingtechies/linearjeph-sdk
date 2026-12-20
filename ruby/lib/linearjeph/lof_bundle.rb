# frozen_string_literal: true

module Linearjeph
  module Lof
    # The signed policy bundle (contract sections O and R). signature = hex(HMAC-SHA256(bundle_key, canonical(bundle
    # without "signature"))); the HMAC key is the UTF-8 bytes of the whole lofbk_... string.
    module Bundle
      KEY_RE = /\Alofbk_[A-Za-z0-9_-]{43}\z/

      module_function

      def check_key!(key)
        raise Error, "bundle key must be lofbk_ followed by 43 base64url characters" unless key.to_s.match?(KEY_RE)
      end

      # Verifies a bundle (a Hash, or its raw JSON text) and returns it as a Hash with string keys. Raises Lof::Error when
      # the signature is missing or wrong, or the bundle holds a float.
      def verify(bundle, key)
        check_key!(key)
        doc = if bundle.is_a?(String)
                begin
                  JSON.parse(bundle, max_nesting: 64, decimal_class: nil)
                rescue JSON::ParserError
                  raise Error, "bundle is not JSON"
                end
              else
                bundle.transform_keys(&:to_s)
              end
        raise Error, "bundle is not a JSON object" unless doc.is_a?(Hash)

        sig = doc["signature"]
        raise Error, "bundle has no signature" unless sig.is_a?(String) && sig.match?(/\A\h{64}\z/)

        body = doc.reject { |k, _| k == "signature" }
        raise Error, "bundle signature does not verify" unless Secure.equal?(Canonical.hmac(key, body), sig.downcase)

        doc
      end

      # Signs a bundle (for tests and mock servers).
      def sign(bundle, key)
        check_key!(key)
        b = bundle.transform_keys(&:to_s).reject { |k, _| k == "signature" }
        b.merge("signature" => Canonical.hmac(key, b))
      end
    end

    # Fetches, verifies and caches the signed policy bundle. Cached for +ttl+ seconds (default 60), refreshed with
    # If-None-Match, and an older version never replaces a newer one (replay protection). On a fetch error the last good
    # bundle keeps serving; with none, get returns nil and the guard decides (fail-open by default).
    class BundleClient
      attr_reader :last_error

      def initialize(lof, bundle_key, ttl: 60, clock: nil, timeout: 5.0, max_stale: 86_400)
        Bundle.check_key!(bundle_key)
        @lof = lof
        @key = bundle_key
        @ttl = ttl
        @clock = clock
        @timeout = timeout
        @max_stale = max_stale
        @bundle = nil
        @etag = nil
        @fetched_at = 0
        @good_at = 0
        @last_error = nil
        @lock = Mutex.new
      end

      # The verified bundle, or nil when none could be loaded (or the cached one is older than max_stale).
      def get
        @lock.synchronize do
          now = tick
          return @bundle if @bundle && now - @fetched_at < @ttl

          begin
            refresh_locked
          rescue StandardError => e
            @last_error = e.message
            @fetched_at = now - [@ttl - 5, 0].max # retry in about five seconds, keep serving the old bundle
          end
          return nil if @bundle && now - @good_at > @max_stale

          @bundle
        end
      end

      # Forces a fetch. Raises ApiError or Lof::Error.
      def refresh = @lock.synchronize { refresh_locked }

      private

      def refresh_locked
        client = @lof.client
        headers = @etag ? { "If-None-Match" => @etag } : nil
        raw = client.with_options(timeout: @timeout, retries: 0) { client.download("/api/v1/lof/net/policy-bundle", nil, headers) }
        new_bundle = Bundle.verify(raw, @key)
        old = @bundle && @bundle["version"]
        ver = new_bundle["version"]
        raise Error, "bundle is older than the one in use" if old.is_a?(Integer) && ver.is_a?(Integer) && ver < old

        @bundle = new_bundle
        @etag = client.last_headers["etag"]
        @fetched_at = @good_at = tick
        @last_error = nil
      rescue ApiError => e
        raise unless e.status == 304 && @bundle

        @fetched_at = @good_at = tick
      end

      def tick = @clock ? @clock.call.to_i : Time.now.to_i
    end
  end
end
