# frozen_string_literal: true

require "openssl"
require "securerandom"

module Linearjeph
  module Lof
    # Standard crypto only: scrypt for PINs, HMAC-SHA256 for webhooks, AES-256-GCM for sealing. Base64 is the standard
    # alphabet with padding.
    module Crypto
      PIN_N = 2**15
      PIN_R = 8
      PIN_P = 1

      module_function

      # Hashes a PIN or password with scrypt (N=2^15, r=8, p=1), a fresh 16 byte salt and a 32 byte hash. Format:
      # scrypt$N$r$p$salt_b64$hash_b64.
      def hash_pin(pin)
        salt = SecureRandom.random_bytes(16)
        hash = derive(pin.to_s, salt, PIN_N, PIN_R, PIN_P, 32)
        "scrypt$#{PIN_N}$#{PIN_R}$#{PIN_P}$#{b64(salt)}$#{b64(hash)}"
      end

      # Constant-time check of a PIN against hash_pin output. A malformed stored value is simply false.
      def verify_pin(pin, stored)
        parts = stored.to_s.split("$", -1)
        return false unless parts.length == 6 && parts[0] == "scrypt" && parts[1..3].all? { |x| x.match?(/\A\d{1,9}\z/) }

        n, r, p = parts[1..3].map(&:to_i)
        return false if n < 2 || (n & (n - 1)) != 0 || n > PIN_N * 4 || r < 1 || r > 16 || p < 1 || p > 4

        salt = unb64(parts[4])
        want = unb64(parts[5])
        return false if salt.nil? || want.nil? || want.empty?

        secure_equal?(derive(pin.to_s, salt, n, r, p, want.bytesize), want)
      rescue OpenSSL::OpenSSLError, ArgumentError
        false
      end

      # Verifies header +t=<unix>,v1=<hex hmac-sha256(secret, "<t>.<body>")>+. +now+ is the current unix time (default
      # Time.now); the signature must also be within +tolerance_s+ seconds of it.
      def verify_webhook(secret, body, header, now = Time.now.to_i, tolerance_s = 300)
        tolerance_s = 300 unless tolerance_s.to_i.positive?
        t = nil
        sigs = []
        header.to_s.split(",").each do |part|
          k, v = part.strip.split("=", 2)
          next if v.nil?

          if k == "t"
            return false unless v.match?(/\A-?\d{1,18}\z/)

            t = v.to_i
          elsif k == "v1"
            sigs << v.downcase
          end
        end
        return false if t.nil? || sigs.empty? || (now.to_i - t).abs > tolerance_s

        want = OpenSSL::HMAC.hexdigest("SHA256", secret.to_s, "#{t}.#{body}")
        sigs.map { |s| secure_equal?(s, want) }.any?
      end

      # AES-256-GCM with a fresh 12 byte nonce. Returns +lofe1.<nonce_b64>.<ciphertext+tag_b64>+. +aad+ is bound to the
      # ciphertext.
      def seal(key, plaintext, aad = "")
        check_key!(key)
        c = OpenSSL::Cipher.new("aes-256-gcm").encrypt
        c.key = key.b
        nonce = SecureRandom.random_bytes(12)
        c.iv = nonce
        c.auth_data = aad.to_s.b
        ct = c.update(plaintext.to_s.b) + c.final
        "lofe1.#{b64(nonce)}.#{b64(ct + c.auth_tag(16))}"
      end

      # Reverses seal. Raises Lof::Error when the key, the aad or the data is wrong. Returns a binary String.
      def open(key, sealed, aad = "")
        check_key!(key)
        parts = sealed.to_s.split(".", -1)
        raise Error, "not a lofe1 value" unless parts.length == 3 && parts[0] == "lofe1"

        nonce = unb64(parts[1])
        blob = unb64(parts[2])
        raise Error, "malformed sealed value" if nonce.nil? || blob.nil? || nonce.bytesize != 12 || blob.bytesize < 16

        c = OpenSSL::Cipher.new("aes-256-gcm").decrypt
        c.key = key.b
        c.iv = nonce
        c.auth_tag = blob.byteslice(-16, 16)
        c.auth_data = aad.to_s.b
        c.update(blob.byteslice(0, blob.bytesize - 16)) + c.final
      rescue OpenSSL::Cipher::CipherError
        raise Error, "cannot open sealed value"
      end

      def derive(secret, salt, n, r, p, length)
        OpenSSL::KDF.scrypt(secret, salt: salt, N: n, r: r, p: p, length: length)
      end

      def check_key!(key)
        raise Error, "key must be 32 bytes" unless key.is_a?(String) && key.bytesize == 32
      end

      def b64(bytes) = [bytes].pack("m0")

      def unb64(text)
        text.unpack1("m0")
      rescue ArgumentError
        nil
      end

      def secure_equal?(a, b)
        a = a.to_s.b
        b = b.to_s.b
        return false unless a.bytesize == b.bytesize

        diff = 0
        a.bytes.zip(b.bytes) { |x, y| diff |= x ^ y }
        diff.zero?
      end
    end
  end
end
