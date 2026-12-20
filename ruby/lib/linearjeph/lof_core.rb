# frozen_string_literal: true

require "json"
require "openssl"
require "securerandom"
require "ipaddr"

module Linearjeph
  module Lof
    # A token that failed verification. The message names the reason; never show it to the end user.
    class JwtError < Error
      # Stable machine code shared by every LOF SDK (jwt_expired, jwt_bad_signature, jwt_claim, ...).
      attr_reader :code

      def initialize(message = "token is not acceptable", code = "jwt_invalid")
        @code = code
        super(message)
      end
    end

    # Reuse of a rotated refresh token: the whole family was revoked. Treat the session as stolen.
    class RefreshReuseError < Error
      attr_reader :family

      def initialize(family)
        @family = family
        super("refresh token reuse detected, family revoked")
      end
    end

    # URL-safe base64 without padding (RFC 4648 section 5), strict on decode.
    module B64
      module_function

      def enc(raw) = [raw.to_s.b].pack("m0").tr("+/", "-_").delete("=")

      # Returns nil for padding, whitespace, the standard alphabet or any stray byte.
      def dec(str)
        s = str.to_s
        return nil if s.empty? || !s.match?(/\A[A-Za-z0-9_-]+\z/) || (s.length % 4) == 1

        "#{s.tr('-_', '+/')}#{'=' * ((4 - (s.length % 4)) % 4)}".unpack1("m0")
      rescue ArgumentError
        nil
      end
    end

    # Constant-time comparison helpers.
    module Secure
      module_function

      def equal?(a, b) = Crypto.secure_equal?(a, b)
    end

    # Canonical JSON (contract section R): keys sorted recursively by code point, separators "," and ":" with no spaces,
    # UTF-8 with no escaping of non-ASCII, integers only. Floats are refused anywhere in the document.
    module Canonical
      module_function

      def encode(value, depth = 0)
        raise Error, "document is nested too deeply" if depth > 64

        case value
        when nil then "null"
        when true then "true"
        when false then "false"
        when Integer then value.to_s
        when Float then raise Error, "canonical JSON allows integers only, found a float"
        when String, Symbol then string(value.to_s)
        when Array then "[#{value.map { |x| encode(x, depth + 1) }.join(',')}]"
        when Hash
          keys = value.keys.map(&:to_s).sort_by(&:b)
          raise Error, "duplicate keys" if keys.uniq.size != keys.size

          by = value.transform_keys(&:to_s)
          "{#{keys.map { |k| "#{string(k)}:#{encode(by[k], depth + 1)}" }.join(',')}}"
        else raise Error, "value cannot be encoded as canonical JSON"
        end
      end

      def hmac(key, value) = OpenSSL::HMAC.hexdigest("SHA256", key.to_s, encode(value))

      def string(str)
        u = str.dup.force_encoding("UTF-8")
        raise Error, "string is not valid UTF-8" unless u.valid_encoding?

        JSON.generate(u)
      end
    end

    # IPv4 and IPv6 CIDR matching. IPv4-mapped IPv6 (::ffff:a.b.c.d) is treated as the IPv4 address.
    module Cidr
      module_function

      # IPAddr for an IP literal, or nil.
      def parse(ip)
        s = ip.to_s.strip
        return nil if s.empty? || s.length > 45 || s.match?(%r{[%\s/]})

        a = IPAddr.new(s)
        a = a.native if a.ipv6? && a.ipv4_mapped?
        a
      rescue IPAddr::Error, ArgumentError
        nil
      end

      def contains?(cidr, ip)
        addr = parse(ip)
        return false unless addr

        c = cidr.to_s.strip
        net = c.include?("/") ? IPAddr.new(c) : parse(c)
        return false unless net

        net = net.native if net.ipv6? && net.ipv4_mapped?
        net.family == addr.family && net.include?(addr)
      rescue IPAddr::Error, ArgumentError
        false
      end

      def any?(cidrs, ip) = Array(cidrs).any? { |c| contains?(c, ip) }
    end

    # Minimal DER writer: turns JWK members into a SubjectPublicKeyInfo. :nodoc:
    module Der
      module_function

      def len(n)
        return [n].pack("C") if n < 128

        b = [n].pack("N").sub(/\A\x00+/n, "")
        [0x80 | b.bytesize].pack("C") + b
      end

      def tlv(tag, body) = [tag].pack("C") + len(body.bytesize) + body
      def seq(body) = tlv(0x30, body)
      def int(unsigned) = tlv(0x02, begin
        v = unsigned.b.sub(/\A\x00+/n, "")
        v = "\x00".b + v if v.empty? || v.getbyte(0) >= 0x80
        v
      end)
      def oid(bytes) = tlv(0x06, bytes.b)
      def null = "\x05\x00".b
      def bits(body) = tlv(0x03, "\x00".b + body.b)
    end
  end
end
