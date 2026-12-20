# frozen_string_literal: true

module Linearjeph
  module Lof
    # Signed session values and cookie options.
    #
    #   cookie = Lof::Session.sign("user:42", secret, 3600)    # lofs1.<b64u(canonical({exp,iat,v}))>.<b64u(mac)>
    #   Lof::Session.verify(cookie, secret)                     # "user:42", or nil when tampered or expired
    #   headers["Set-Cookie"] = Lof::Session.cookie("__Host-sid", cookie, max_age: 3600)
    #
    # Wire format (contract v2, shared by every SDK): payload = canonical JSON of {"exp","iat","v"}; mac = HMAC-SHA256(secret,
    # "lofs1." + b64u(payload)), base64url without padding. A token is valid while now < exp. +secret+ may be an Array for
    # rotation: the first signs, all verify. The value is signed, not encrypted.
    module Session
      module_function

      def sign(value, secret, ttl, now = nil)
        raise Error, "ttl must be at least 1 second" if ttl.to_i < 1

        iat = (now || Time.now.to_i).to_i
        payload = B64.enc(Canonical.encode({ "exp" => iat + ttl.to_i, "iat" => iat, "v" => value.to_s }))
        body = "lofs1.#{payload}"
        "#{body}.#{B64.enc(OpenSSL::HMAC.digest('SHA256', first_secret(secret), body))}"
      end

      # The value, or nil when the token is forged, malformed or expired.
      def verify(token, secret, now = nil) = verify_full(token, secret, now)&.fetch(:value)

      # {value:, iat:, exp:} or nil.
      def verify_full(token, secret, now = nil)
        p = token.to_s.split(".", -1)
        return nil unless p.size == 3 && p[0] == "lofs1"

        mac = B64.dec(p[2])
        raw = B64.dec(p[1])
        return nil if mac.nil? || raw.nil?

        body = "lofs1.#{p[1]}"
        ok = false
        Array(secret).each { |s| ok = true if Secure.equal?(OpenSSL::HMAC.digest("SHA256", s.to_s, body), mac) }
        return nil unless ok

        doc = JSON.parse(raw.force_encoding("UTF-8"), max_nesting: 8)
        return nil unless doc.is_a?(Hash) && doc["v"].is_a?(String) && doc["exp"].is_a?(Integer) && doc["iat"].is_a?(Integer)
        return nil if doc["exp"] <= (now || Time.now.to_i).to_i

        { value: doc["v"], iat: doc["iat"], exp: doc["exp"] }
      rescue JSON::ParserError, EncodingError
        nil
      end

      # Set-Cookie header value. Defaults: Secure, HttpOnly, SameSite=Lax, Path=/. A +__Host-+ name forces Secure, Path=/
      # and no Domain (and refuses a domain option); +__Secure-+ forces Secure.
      def cookie(name, value, max_age: nil, path: "/", domain: nil, secure: true, http_only: true, same_site: "Lax", partitioned: false)
        raise Error, "cookie name is not valid" unless name.to_s.match?(/\A[!#$%&'*+.^_`|~0-9A-Za-z-]+\z/)
        raise Error, "cookie value has characters that need encoding" if value.to_s.match?(/[\x00-\x20;,"\\\x7f]/n)

        site = same_site.to_s.capitalize
        raise Error, "same_site must be Lax, Strict or None" unless %w[Lax Strict None].include?(site)

        secure = true if site == "None"
        if name.to_s.start_with?("__Host-")
          raise Error, "__Host- cookies cannot have a Domain" if domain

          secure = true
          path = "/"
        end
        secure = true if name.to_s.start_with?("__Secure-")
        raise Error, "path or domain has invalid characters" if "#{path}#{domain}".match?(/[;\x00-\x1f]/)

        parts = ["#{name}=#{value}", "Path=#{path}"]
        parts << "Domain=#{domain}" if domain
        parts << "Max-Age=#{max_age.to_i}" if max_age
        parts << "Secure" if secure
        parts << "HttpOnly" if http_only
        parts << "SameSite=#{site}"
        parts << "Partitioned" if partitioned
        parts.join("; ")
      end

      def first_secret(secret)
        s = (secret.is_a?(Array) ? secret.first : secret).to_s
        raise Error, "session secret must be at least 16 bytes" if s.bytesize < 16

        s
      end
    end

    # Storage for refresh tokens: implement find/save/consume/revoke_family/revoked? over Redis or your database. Only
    # SHA-256 hashes of tokens are stored. In-memory version for tests and single-process tools.
    class MemoryRefreshStore
      def initialize
        @rows = {}
        @revoked = {}
        @lock = Mutex.new
      end

      # {family:, used:, exp:} or nil
      def find(hash) = @lock.synchronize { @rows[hash]&.dup }

      def save(hash, family, exp) = @lock.synchronize { @rows[hash] = { family: family, used: false, exp: exp } }

      # Atomically marks the token used; true only for the one caller that flipped it.
      def consume(hash)
        @lock.synchronize do
          row = @rows[hash]
          return false if row.nil? || row[:used]

          row[:used] = true
        end
      end

      def revoke_family(family) = @lock.synchronize { @revoked[family] = true }
      def revoked?(family) = @lock.synchronize { @revoked.key?(family) }
    end

    # Refresh-token rotation with reuse detection. Each refresh token is single use; presenting an old one again revokes
    # every token in its family (the thief and the owner both have to log in again).
    #
    #   first = Lof::Refresh.issue(store)                    # new login: new family
    #   nxt = Lof::Refresh.rotate(first[:token], store)      # {token:, family:, expires_at:}
    #   Lof::Refresh.rotate(first[:token], store)            # raises RefreshReuseError, family revoked
    module Refresh
      module_function

      def issue(store, family = nil, ttl: 2_592_000, now: nil)
        raise Error, "ttl must be at least 1 second" if ttl.to_i < 1

        family ||= SecureRandom.hex(12)
        raise Error, "family must be 8 to 64 hex characters" unless family.to_s.match?(/\A[0-9a-f]{8,64}\z/)
        raise Error, "family is revoked" if store.revoked?(family)

        token = "lofr1.#{family}.#{B64.enc(SecureRandom.random_bytes(32))}"
        exp = (now || Time.now.to_i) + ttl.to_i
        store.save(digest(token), family, exp)
        { token: token, family: family, expires_at: exp }
      end

      def rotate(token, store, ttl: 2_592_000, now: nil)
        now ||= Time.now.to_i
        row = token.to_s.start_with?("lofr1.") ? store.find(digest(token)) : nil
        raise Error, "refresh token is not valid" if row.nil?
        raise Error, "refresh token family is revoked" if store.revoked?(row[:family])

        if row[:used]
          store.revoke_family(row[:family])
          raise RefreshReuseError, row[:family]
        end
        raise Error, "refresh token has expired" if row[:exp] <= now

        unless store.consume(digest(token))
          store.revoke_family(row[:family])
          raise RefreshReuseError, row[:family]
        end
        issue(store, row[:family], ttl: ttl, now: now)
      end

      # Logout: revokes the family of +token+.
      def revoke(token, store)
        row = store.find(digest(token))
        store.revoke_family(row[:family]) if row
      end

      def digest(token) = OpenSSL::Digest::SHA256.hexdigest(token.to_s)
    end

    # HMAC-bound double-submit CSRF tokens, bound to the session id.
    #
    #   token = Lof::Csrf.issue(session_id, secret)             # cookie AND form field / header
    #   Lof::Csrf.verify(session_id, secret, header_token)
    #   Lof::Csrf.verify_double_submit(session_id, secret, cookie_token, header_token)
    module Csrf
      module_function

      def issue(session_id, secret, nonce: nil)
        raise Error, "a session id and a secret of at least 16 bytes are required" if session_id.to_s.empty? || secret.to_s.bytesize < 16

        nonce ||= B64.enc(SecureRandom.random_bytes(16))
        "#{nonce}.#{mac(session_id, secret, nonce)}"
      end

      def verify(session_id, secret, token)
        return false if session_id.to_s.empty? || secret.to_s.bytesize < 16

        p = token.to_s.split(".", -1)
        return false unless p.size == 2 && p[0].length <= 64 && B64.dec(p[0])

        Secure.equal?(mac(session_id, secret, p[0]), p[1])
      end

      def verify_double_submit(session_id, secret, cookie_token, submitted)
        !cookie_token.to_s.empty? && Secure.equal?(cookie_token, submitted) && verify(session_id, secret, cookie_token)
      end

      def safe_method?(method) = %w[GET HEAD OPTIONS TRACE].include?(method.to_s.upcase)

      def mac(sid, secret, nonce)
        B64.enc(OpenSSL::HMAC.digest("SHA256", secret.to_s, "lofcsrf1|#{sid}|#{nonce}"))
      end
    end

    # In-process set-if-absent store and counter with expiry (tests, single-process servers). Not shared between
    # processes: implement add(key, ttl) and incr(key, ttl) / ttl(key) over Redis for a fleet.
    class MemoryStore
      def initialize(clock: nil, max_entries: 100_000)
        @rows = {}
        @clock = clock
        @max = max_entries
        @lock = Mutex.new
      end

      # true when the key was new (and is now stored for +ttl+ seconds), false when it already existed.
      def add(key, ttl)
        @lock.synchronize do
          now = tick
          gc(now)
          return false if @rows[key] && @rows[key][0] > now

          @rows[key] = [now + [ttl.to_i, 1].max, 1]
          true
        end
      end

      # Adds 1 to a counter that lives +ttl+ seconds from its first hit and returns the new value.
      def incr(key, ttl)
        @lock.synchronize do
          now = tick
          gc(now)
          @rows[key] = [now + [ttl.to_i, 1].max, 0] if @rows[key].nil? || @rows[key][0] <= now
          @rows[key][1] += 1
        end
      end

      # Seconds until the key expires (0 when absent).
      def ttl(key)
        @lock.synchronize { @rows[key] ? [@rows[key][0] - tick, 0].max : 0 }
      end

      private

      def tick = @clock ? @clock.call.to_i : Time.now.to_i

      def gc(now)
        return if @rows.size < @max

        @rows.delete_if { |_, r| r[0] <= now }
        @rows = @rows.to_a.last(@max * 3 / 4).to_h if @rows.size >= @max
      end
    end

    # Replay protection: each nonce may be used once inside its time window.
    module Nonce
      module_function

      # true the first time +nonce+ is seen, false for a replay. +store+ responds to add(key, ttl).
      def check(store, nonce, ttl = 300)
        n = nonce.to_s
        raise Error, "nonce must be 1 to 256 printable characters" if n.empty? || n.bytesize > 256 || n.match?(/[\x00-\x1f]/n)

        store.add("lofn1:#{OpenSSL::Digest::SHA256.hexdigest(n)}", ttl)
      end

      def generate = B64.enc(SecureRandom.random_bytes(16))
    end

    # Signed requests (contract v2). Header "LOF-Signature: t=<unix>,v1=<hex>" where
    # v1 = HMAC-SHA256(secret, "lofreq1\n" METHOD "\n" path_with_query "\n" t "\n" sha256hex(body)); valid within
    # +tolerance_s+ (default 300) of the timestamp. The same signature is accepted once when a +nonces+ store is given.
    module RequestSigning
      module_function

      def sign(method, path, body, secret, now: nil)
        raise Error, "signing secret must be at least 16 bytes" if secret.to_s.bytesize < 16

        t = (now || Time.now.to_i).to_i
        { "LOF-Signature" => "t=#{t},v1=#{mac(secret, method, path, t, body)}" }
      end

      # headers: request headers (any case) or the LOF-Signature header value itself. nonces: optional store; a
      # signature seen before is refused (replay).
      def verify(secret, method, path, body, headers, now: nil, tolerance_s: 300, nonces: nil)
        return false if secret.to_s.bytesize < 16

        raw = if headers.is_a?(String) then headers
              else headers.to_h.transform_keys { |k| k.to_s.downcase }.then { |h| h["lof-signature"].is_a?(Array) ? h["lof-signature"].first : h["lof-signature"] }
              end
        parts = raw.to_s.split(",").to_h { |kv| kv.strip.split("=", 2) }
        t = parts["t"].to_s
        sig = parts["v1"].to_s
        return false unless t.match?(/\A\d{1,12}\z/) && sig.match?(/\A\h{64}\z/)
        return false if ((now || Time.now.to_i) - t.to_i).abs > tolerance_s

        return false unless Secure.equal?(mac(secret, method, path, t.to_i, body), sig.downcase)

        nonces.nil? || Nonce.check(nonces, sig.downcase, [tolerance_s, 1].max * 2)
      end

      # Contract names (sign_request / verify_request).
      def sign_request(*args, **kw) = sign(*args, **kw)
      def verify_request(*args, **kw) = verify(*args, **kw)

      def mac(secret, method, path, t, body)
        OpenSSL::HMAC.hexdigest("SHA256", secret, "lofreq1\n#{method.to_s.upcase}\n#{path}\n#{t}\n#{OpenSSL::Digest::SHA256.hexdigest(body.to_s)}")
      end
    end

    # Security response headers.
    #
    #   r = Lof::Headers.secure(report_uri: "/csp-report")
    #   r[:nonce]     # put in <script nonce="..."> tags
    #   r[:headers]   # name => value
    #
    # Defaults: nonce-based CSP with default-src 'self', object-src 'none', base-uri 'none' and frame-ancestors 'none';
    # HSTS for two years with includeSubDomains; nosniff; Referrer-Policy; a locked-down Permissions-Policy; COOP, CORP.
    module Headers
      module_function

      # Options: csp (Hash of directive => value, String, or false), nonce, hsts_max_age (Integer or false), hsts_preload,
      # frame, referrer_policy, permissions_policy, coop, corp, report_uri, report_only, extra (Hash).
      def secure(csp: {}, nonce: nil, hsts_max_age: 63_072_000, hsts_preload: false, frame: "DENY", referrer_policy: "strict-origin-when-cross-origin",
                 permissions_policy: "camera=(), microphone=(), geolocation=(), payment=(self), usb=(), interest-cohort=()",
                 coop: "same-origin", corp: "same-origin", report_uri: nil, report_only: false, extra: {})
        nonce = (nonce || B64.enc(SecureRandom.random_bytes(16))).to_s
        raise Error, "nonce must be at least 16 URL-safe characters" unless nonce.match?(/\A[A-Za-z0-9_-]{16,}\z/)

        h = {}
        unless csp == false
          if csp.is_a?(Hash)
            d = { "default-src" => "'self'", "script-src" => "'self' 'nonce-#{nonce}'", "style-src" => "'self' 'nonce-#{nonce}'", "img-src" => "'self' data:",
                  "connect-src" => "'self'", "font-src" => "'self'", "object-src" => "'none'", "base-uri" => "'none'", "form-action" => "'self'",
                  "frame-ancestors" => "'none'" }.merge(csp.transform_keys(&:to_s))
            d["report-uri"] = report_uri.to_s if report_uri
            d.each { |k, v| raise Error, "CSP directives cannot contain newlines or semicolons" if "#{k}#{v}".match?(/[\r\n;]/) }
            csp = d.map { |k, v| v.to_s.empty? ? k : "#{k} #{v}" }.join("; ")
          end
          h[report_only ? "Content-Security-Policy-Report-Only" : "Content-Security-Policy"] = csp.to_s
        end
        h["Strict-Transport-Security"] = "max-age=#{hsts_max_age.to_i}; includeSubDomains#{'; preload' if hsts_preload}" unless hsts_max_age == false
        h["X-Content-Type-Options"] = "nosniff"
        h["X-Frame-Options"] = frame.to_s
        h["Referrer-Policy"] = referrer_policy.to_s
        h["Permissions-Policy"] = permissions_policy.to_s
        h["Cross-Origin-Opener-Policy"] = coop.to_s
        h["Cross-Origin-Resource-Policy"] = corp.to_s
        h["X-Permitted-Cross-Domain-Policies"] = "none"
        extra.each { |k, v| h[k.to_s] = v.to_s }
        h.each { |k, v| raise Error, "header values cannot contain newlines" if "#{k}#{v}".match?(/[\r\n]/) }
        { headers: h, nonce: nonce }
      end

      # Cache-Control for responses that carry money or identity data.
      def no_store = { "Cache-Control" => "no-store, max-age=0", "Pragma" => "no-cache" }
    end
  end
end
