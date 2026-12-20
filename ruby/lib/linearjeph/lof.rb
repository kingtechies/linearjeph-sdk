# frozen_string_literal: true

require "digest"
require "ipaddr"

module Linearjeph
  # LOF (Layers of Fintech): identifier tokens and masking. Raw BVN, NIN, phone, email and account numbers never need
  # to leave your system: send +lofh1_+ tokens instead.
  #
  #   Linearjeph::Lof.tokenize("bvn", "222-1234-5678")   # lofh1_634bec07...
  #   Linearjeph::Lof.mask("phone", "08031234567")        # +234803****567
  #
  # Related: Lof::Money (Integer kobo), Lof::Nuban (check digits), Lof::Crypto (PIN hashing, webhooks, AES-256-GCM),
  # and the server-side client at Client#lof.
  module Lof
    # Invalid identifier, money amount, key or parameter.
    class Error < ArgumentError; end

    # A money operation left the int64 range.
    class OverflowError < RangeError; end

    module_function

    # Canonical form of +value+ for +kind+ (bvn, nin, phone, email, account, device, ip). Raises Lof::Error.
    def normalize(kind, value)
      s = value.to_s
      case kind.to_s
      when "bvn", "nin"
        d = s.gsub(/\D+/, "")
        raise Error, "invalid #{kind}: must be 11 digits" unless d.length == 11

        d
      when "phone"
        d = s.gsub(/\D+/, "")
        if d.length == 11 && d.start_with?("0")
          d = "234#{d[1..]}"
        elsif d.length == 10 && %w[7 8 9].include?(d[0])
          d = "234#{d}"
        end
        raise Error, "invalid phone: not a Nigerian phone number" unless d.length == 13 && d.start_with?("234")

        d
      when "email"
        e = s.strip.downcase
        raise Error, "invalid email: needs exactly one @" unless e.count("@") == 1

        local, domain = e.split("@", 2)
        local = local.to_s.split("+", 2).first.to_s
        domain = "gmail.com" if domain == "googlemail.com"
        local = local.delete(".") if domain == "gmail.com"
        if local.empty? || !domain.to_s.include?(".") || domain.start_with?(".") || domain.end_with?(".")
          raise Error, "invalid email: not an email address"
        end

        "#{local}@#{domain}"
      when "account"
        m = s.strip.match(%r{\A(\d{3}|\d{6})[:/-](\d{10})\z})
        raise Error, "invalid account: expected bank:nuban with a 3 or 6 digit bank code and 10 digit account" unless m

        "#{m[1].rjust(6, '0')}:#{m[2]}"
      when "device"
        d = s.strip
        raise Error, "invalid device: must be 1 to 256 characters" unless d.valid_encoding? && (1..256).cover?(d.length)

        d
      when "ip"
        ip = s.strip
        raise Error, "invalid ip: not an IP address" if ip.empty? || ip.match?(%r{[%/\s]})

        begin
          IPAddr.new(ip).to_s
        rescue IPAddr::Error
          raise Error, "invalid ip: not an IP address"
        end
      else
        raise Error, "invalid #{kind}: unknown kind"
      end
    end

    # "lofh1_" + hex(SHA-256("lof:v1:" + kind + ":" + normalized)).
    def tokenize(kind, value)
      "lofh1_#{Digest::SHA256.hexdigest("lof:v1:#{kind}:#{normalize(kind, value)}")}"
    end

    # bvn/nin +222*****678+, phone +++234803****567+, email +a***@example.ng+, account +012****789+.
    def mask(kind, value)
      case kind.to_s
      when "bvn", "nin"
        n = normalize(kind, value)
        "#{n[0, 3]}*****#{n[8..]}"
      when "phone"
        n = normalize(kind, value)
        "+#{n[0, 6]}****#{n[10..]}"
      when "email"
        normalize(kind, value)
        e = value.to_s.strip.downcase
        "#{e[0]}***#{e[e.index('@')..]}"
      when "account"
        a = normalize(kind, value)[7..]
        "#{a[0, 3]}****#{a[7..]}"
      else
        raise Error, "invalid #{kind}: cannot be masked"
      end
    end
  end
end

require "linearjeph/lof_money"
require "linearjeph/lof_nuban"
require "linearjeph/lof_crypto"
require "linearjeph/lof_api"
require "linearjeph/lof_core"
require "linearjeph/lof_jwt"
require "linearjeph/lof_session"
require "linearjeph/lof_waf"
require "linearjeph/lof_url"
require "linearjeph/lof_namespaces"
require "linearjeph/lof_bundle"
require "linearjeph/lof_policy"
require "linearjeph/lof_guard"
require "linearjeph/lof_rack"
require "linearjeph/lof_extras"
