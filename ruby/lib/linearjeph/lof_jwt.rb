# frozen_string_literal: true

module Linearjeph
  module Lof
    # JWT verify and sign (RFC 7519 / 7515) with a strict algorithm allowlist.
    #
    #   claims = Lof::Jwt.verify(token, secret, algorithms: ["HS256"], issuer: "https://id.example.ng", audience: "api")
    #
    # Algorithms: HS256/384/512, RS256/384/512, ES256/384/512 and EdDSA (Ed25519), all through OpenSSL. Rules that never
    # bend: +algorithms+ is required, must not contain "none" and is matched case-sensitively; the key type must fit the
    # algorithm (a PEM public key can never be used as an HMAC secret); any +crit+ header, JWE tokens, padded or
    # non-URL-safe base64 and tokens over 8 KiB are refused; +jku+, +x5u+ and embedded +jwk+ headers are ignored.
    #
    # Keys: a String (PEM or HMAC secret), a JWK Hash, a JWKS Hash ({"keys" => [...]}), an Array of keys, or a Hash of
    # kid => key. With more than one key the token needs a +kid+ header.
    module Jwt
      MAX_TOKEN_BYTES = 8192
      # alg => [family, digest, EC coordinate size]
      ALGS = {
        "HS256" => [:hmac, "SHA256", 0], "HS384" => [:hmac, "SHA384", 0], "HS512" => [:hmac, "SHA512", 0],
        "RS256" => [:rsa, "SHA256", 0], "RS384" => [:rsa, "SHA384", 0], "RS512" => [:rsa, "SHA512", 0],
        "ES256" => [:ec, "SHA256", 32], "ES384" => [:ec, "SHA384", 48], "ES512" => [:ec, "SHA512", 66],
        "EdDSA" => [:okp, nil, 0]
      }.freeze
      CURVES = { "ES256" => "prime256v1", "ES384" => "secp384r1", "ES512" => "secp521r1" }.freeze
      CRV = { "P-256" => "prime256v1", "P-384" => "secp384r1", "P-521" => "secp521r1" }.freeze
      ED25519_PREFIX = ["302a300506032b6570032100"].pack("H*").freeze
      ED25519_PKCS8_PREFIX = ["302e020100300506032b657004220420"].pack("H*").freeze
      EC_OIDS = {
        "prime256v1" => ["2a8648ce3d030107"].pack("H*"), "secp384r1" => ["2b81040022"].pack("H*"), "secp521r1" => ["2b81040023"].pack("H*")
      }.freeze
      EC_SIZES = { "prime256v1" => 32, "secp384r1" => 48, "secp521r1" => 66 }.freeze
      NEED = { hmac: "oct", rsa: "RSA", ec: "EC", okp: "OKP" }.freeze

      module_function

      # Verifies +token+ and returns its claims (a Hash with string keys).
      #
      # Options: algorithms: (required list), issuer: (String or Array), audience: (String or Array), max_age: (seconds
      # since iat), leeway: (0..60 seconds, default 0), now: (unix time, for tests), require_exp: (default true),
      # require: (list of claim names), min_secret_bytes: (HMAC floor, default 16).
      # Raises JwtError when the token is not acceptable and Lof::Error when the options are unsafe.
      def verify(token, keys, **opts) = verify_full(token, keys, **opts)[:claims]

      # Like verify but returns {header:, claims:}.
      def verify_full(token, keys, **opts)
        allowed = allowlist(opts)
        leeway = leeway_of(opts)
        token = token.to_s
        raise JwtError.new("token is too large", "jwt_too_large") if token.bytesize > (opts[:max_token_bytes] || MAX_TOKEN_BYTES)

        parts = token.split(".", -1)
        raise JwtError.new("token is not a compact JWS", "jwt_malformed") if parts.size != 3 || parts[0].empty? || parts[1].empty?

        header = json_part(parts[0], "header")
        alg = header["alg"]
        raise JwtError.new("alg is missing or none", "jwt_alg_not_allowed") if !alg.is_a?(String) || alg.casecmp?("none")
        raise JwtError.new("alg is not allowed", "jwt_alg_not_allowed") unless allowed.include?(alg)
        raise JwtError.new("crit headers are not supported", "jwt_crit") if header.key?("crit")

        claims = json_part(parts[1], "payload")
        sig = B64.dec(parts[2]) or raise JwtError.new("signature is not base64url", "jwt_malformed")

        kid = header["kid"]
        raise JwtError.new("kid must be a string", "jwt_malformed") unless kid.nil? || kid.is_a?(String)

        key = pick(keys_of(keys, opts.fetch(:min_secret_bytes, 16)), alg, kid)
        raise JwtError.new("signature does not verify", "jwt_bad_signature") unless verify_sig(alg, key, "#{parts[0]}.#{parts[1]}", sig)

        check_claims(claims, opts, leeway)
        { header: header, claims: claims }
      end

      # Signs +claims+. +key+ is an HMAC secret (HS*), a private PEM String or OpenSSL key (RS*, ES*), or an Ed25519 seed
      # (32 bytes) / JWK with "d" (EdDSA). Adds typ=JWT; +header+ may carry "kid" but never alg, crit, jku, x5u or jwk.
      def sign(claims, key, alg = "HS256", header = {}, min_secret_bytes: 16)
        spec = ALGS[alg] or raise Error, "unsupported alg"
        family, digest, size = spec
        header = header.transform_keys(&:to_s)
        %w[alg crit jku x5u jwk].each { |bad| raise Error, "header #{bad} cannot be set" if header.key?(bad) }
        input = "#{B64.enc(JSON.generate({ "alg" => alg, "typ" => "JWT" }.merge(header)))}.#{B64.enc(JSON.generate(claims))}"
        sig = case family
              when :hmac
                unless key.is_a?(String) && !key.lstrip.start_with?("-----BEGIN") && key.bytesize >= min_secret_bytes
                  raise Error, "HMAC secret is missing, too short or looks like a PEM key"
                end

                OpenSSL::HMAC.digest(digest, key, input)
              when :rsa, :ec
                pk = key.is_a?(String) ? OpenSSL::PKey.read(key) : key
                raise Error, "a private key is required" unless pk.respond_to?(:private?) && pk.private?
                raise Error, "key type does not fit the algorithm" unless family == :rsa ? pk.is_a?(OpenSSL::PKey::RSA) : (pk.is_a?(OpenSSL::PKey::EC) && pk.group.curve_name == CURVES[alg])

                der = pk.sign(OpenSSL::Digest.new(digest), input)
                family == :ec ? der_to_jose(der, size) : der
              else
                okp_private(key).sign(nil, input)
              end
        "#{input}.#{B64.enc(sig)}"
      rescue OpenSSL::OpenSSLError => e
        raise Error, "could not sign: #{e.message}"
      end

      # ---- options ---------------------------------------------------------------------------------------------

      def allowlist(opts)
        a = opts[:algorithms]
        raise Error, "algorithms is required: list the algorithms you accept" unless a.is_a?(Array) && !a.empty?
        raise Error, "algorithms must be known JWS algorithms and never none" unless a.all? { |x| x.is_a?(String) && ALGS.key?(x) }

        a
      end

      def leeway_of(opts)
        l = opts.fetch(:leeway, 0)
        raise Error, "leeway must be an integer from 0 to 60 seconds" unless l.is_a?(Integer) && l.between?(0, 60)

        l
      end

      def check_claims(claims, opts, leeway)
        now = (opts[:now] || Time.now.to_i).to_i
        num = lambda do |n|
          next nil unless claims.key?(n)
          raise JwtError.new("#{n} must be a number", "jwt_claim") unless claims[n].is_a?(Numeric)

          claims[n]
        end
        exp = num.call("exp")
        nbf = num.call("nbf")
        iat = num.call("iat")
        raise JwtError.new("token has no exp", "jwt_claim") if exp.nil? && opts.fetch(:require_exp, true)
        raise JwtError.new("token has expired", "jwt_expired") if exp && now - leeway >= exp
        raise JwtError.new("token is not valid yet", "jwt_not_yet_valid") if nbf && now + leeway < nbf
        raise JwtError.new("token was issued in the future", "jwt_claim") if iat && now + leeway < iat

        if opts[:max_age]
          raise JwtError.new("max_age needs an iat claim", "jwt_claim") if iat.nil?
          raise JwtError.new("token is older than max_age", "jwt_max_age") if now - iat > opts[:max_age].to_i + leeway
        end
        if opts[:issuer]
          raise JwtError.new("issuer does not match", "jwt_claim") unless claims["iss"].is_a?(String) && Array(opts[:issuer]).include?(claims["iss"])
        end
        if opts[:audience]
          have = claims["aud"]
          have = have.is_a?(String) ? [have] : (have.is_a?(Array) ? have.grep(String) : [])
          raise JwtError.new("audience does not match", "jwt_claim") if (Array(opts[:audience]) & have).empty?
        end
        Array(opts[:require]).each { |n| raise JwtError.new("claim #{n} is required", "jwt_claim") unless claims.key?(n.to_s) }
      end

      # ---- keys ------------------------------------------------------------------------------------------------

      def keys_of(input, min_secret)
        list = if input.is_a?(String) || (input.is_a?(Hash) && (input.key?("kty") || input.key?(:kty)))
                 [key_of(input, nil, min_secret)]
               elsif input.is_a?(Hash) && input["keys"].is_a?(Array)
                 input["keys"].map { |k| key_of(k, nil, min_secret) }
               elsif input.is_a?(Array)
                 input.map { |k| k.is_a?(Hash) && k.key?("key") && !k.key?("kty") ? key_of(k["key"], k["kid"]&.to_s, min_secret) : key_of(k, nil, min_secret) }
               elsif input.is_a?(Hash) && !input.empty?
                 input.map { |kid, k| key_of(k, kid.to_s, min_secret) }
               else
                 []
               end
        raise Error, "no verification keys given" if list.empty?

        list
      end

      def key_of(k, kid, min_secret)
        if k.is_a?(String)
          return pem_key(k, kid) if k.lstrip.start_with?("-----BEGIN")
          raise Error, "HMAC secret is too short" if k.bytesize < min_secret

          return { kid: kid, kty: "oct", alg: nil, secret: k.b }
        end
        return { kid: kid, kty: "OKP", alg: nil, raw: okp_raw(k) } if k.is_a?(OpenSSL::PKey::PKey) && k.respond_to?(:oid) && k.oid == "ED25519"
        return native_key(k, kid) if k.is_a?(OpenSSL::PKey::PKey)

        raise Error, "unsupported key" unless k.is_a?(Hash) && (k["kty"] || k[:kty]).is_a?(String)

        k = k.transform_keys(&:to_s)
        kid = k["kid"] if k["kid"].is_a?(String)
        alg = k["alg"].is_a?(String) ? k["alg"] : nil
        raise Error, "key is not for signatures" if k.key?("use") && k["use"] != "sig"

        b = lambda do |n|
          v = k[n].is_a?(String) ? B64.dec(k[n]) : nil
          raise Error, "JWK member #{n} is missing or not base64url" if v.nil?

          v
        end
        case k["kty"]
        when "oct"
          s = b.call("k")
          raise Error, "HMAC secret is too short" if s.bytesize < min_secret

          { kid: kid, kty: "oct", alg: alg, secret: s }
        when "RSA"
          der = Der.seq(Der.seq(Der.oid(["2a864886f70d010101"].pack("H*")) + Der.null) + Der.bits(Der.seq(Der.int(b.call("n")) + Der.int(b.call("e")))))
          { kid: kid, kty: "RSA", alg: alg, pkey: OpenSSL::PKey.read(der) }
        when "EC"
          crv = CRV[k["crv"]] or raise Error, "unsupported EC curve"
          x = b.call("x")
          y = b.call("y")
          raise Error, "EC coordinates have the wrong length" unless x.bytesize == EC_SIZES[crv] && y.bytesize == EC_SIZES[crv]

          der = Der.seq(Der.seq(Der.oid(["2a8648ce3d0201"].pack("H*")) + Der.oid(EC_OIDS[crv])) + Der.bits("\x04".b + x + y))
          { kid: kid, kty: "EC", alg: alg, pkey: OpenSSL::PKey.read(der), curve: crv }
        when "OKP"
          raise Error, "only Ed25519 OKP keys are supported" unless k["crv"] == "Ed25519"

          x = b.call("x")
          raise Error, "Ed25519 public key must be 32 bytes" unless x.bytesize == 32

          { kid: kid, kty: "OKP", alg: alg, raw: x }
        else raise Error, "unsupported key type"
        end
      rescue OpenSSL::OpenSSLError => e
        raise Error, "cannot read the key: #{e.message}"
      end

      def pem_key(pem, kid)
        if (m = pem.match(/-----BEGIN PUBLIC KEY-----(.+?)-----END PUBLIC KEY-----/m))
          der = m[1].gsub(/\s+/, "").unpack1("m0")
          return { kid: kid, kty: "OKP", alg: nil, raw: der.byteslice(12, 32) } if der.bytesize == 44 && der.start_with?(ED25519_PREFIX)
        end
        native_key(OpenSSL::PKey.read(pem), kid)
      rescue OpenSSL::OpenSSLError, ArgumentError
        raise Error, "cannot read the PEM key"
      end

      def native_key(pk, kid)
        case pk
        when OpenSSL::PKey::RSA
          raise Error, "RSA keys under 2048 bits are refused" if pk.n.num_bits < 2048

          { kid: kid, kty: "RSA", alg: nil, pkey: pk }
        when OpenSSL::PKey::EC
          { kid: kid, kty: "EC", alg: nil, pkey: pk, curve: pk.group.curve_name }
        else raise Error, "unsupported PEM key type"
        end
      end

      def pick(keys, alg, kid)
        family = ALGS[alg][0]
        if !kid.nil? && keys.any? { |k| k[:kid] }
          keys = keys.select { |k| k[:kid] == kid }
          raise JwtError.new("unknown kid", "jwt_unknown_kid") if keys.empty?
        elsif keys.size > 1
          raise JwtError.new("kid is required when several keys are configured", "jwt_unknown_kid")
        end
        k = keys.first
        raise JwtError.new("key does not fit the algorithm", "jwt_key_mismatch") if k[:kty] != NEED[family] || (k[:alg] && k[:alg] != alg)
        raise JwtError.new("key curve does not fit the algorithm", "jwt_key_mismatch") if family == :ec && k[:curve] != CURVES[alg]

        k
      end

      def verify_sig(alg, key, input, sig)
        family, digest, size = ALGS[alg]
        case family
        when :hmac then Secure.equal?(OpenSSL::HMAC.digest(digest, key[:secret], input), sig)
        when :rsa then key[:pkey].verify(OpenSSL::Digest.new(digest), sig, input)
        when :ec then sig.bytesize == 2 * size && key[:pkey].verify(OpenSSL::Digest.new(digest), jose_to_der(sig), input)
        else
          sig.bytesize == 64 && OpenSSL::PKey.read(ED25519_PREFIX + key[:raw]).verify(nil, sig, input)
        end
      rescue OpenSSL::OpenSSLError
        false
      end

      def okp_private(key)
        d = key.is_a?(Hash) ? B64.dec((key["d"] || key[:d]).to_s) : key
        return key if key.is_a?(OpenSSL::PKey::PKey)
        raise Error, "an Ed25519 key is a 32 byte seed" unless d.is_a?(String) && d.bytesize == 32

        OpenSSL::PKey.read(ED25519_PKCS8_PREFIX + d)
      end

      def okp_raw(pk) = pk.public_to_der.byteslice(-32, 32)

      # ---- encoding --------------------------------------------------------------------------------------------

      def json_part(b64, what)
        raw = B64.dec(b64) or raise JwtError.new("#{what} is not base64url", "jwt_malformed")
        v = JSON.parse(raw, max_nesting: 16)
        raise JwtError.new("#{what} is not a JSON object", "jwt_malformed") unless v.is_a?(Hash)

        v
      rescue JSON::ParserError, EncodingError
        raise JwtError.new("#{what} is not valid JSON", "jwt_malformed")
      end

      def der_to_jose(der, size)
        seq = OpenSSL::ASN1.decode(der)
        seq.value.map { |i| i.value.to_s(2).rjust(size, "\x00".b) }.join
      end

      def jose_to_der(sig)
        h = sig.bytesize / 2
        OpenSSL::ASN1::Sequence.new([OpenSSL::ASN1::Integer.new(OpenSSL::BN.new(sig.byteslice(0, h), 2)), OpenSSL::ASN1::Integer.new(OpenSSL::BN.new(sig.byteslice(h, h), 2))]).to_der
      end
    end
  end
end
