# frozen_string_literal: true

require "uri"
require "socket"

module Linearjeph
  module Lof
    # Outbound-request (SSRF) and redirect (open redirect) guards.
    #
    #   t = Lof::Url.safe_outbound(user_supplied_url)       # raises Lof::Error for anything not public https
    #   # connect to t[:ip] and send Host: t[:host] (pin the address you checked: it stops DNS rebinding)
    #   redirect_to Lof::Url.safe_redirect(params[:next], ["app.example.ng", "*.example.ng"])
    module Url
      BLOCKED_V4 = %w[0.0.0.0/8 10.0.0.0/8 100.64.0.0/10 127.0.0.0/8 169.254.0.0/16 172.16.0.0/12 192.0.0.0/24 192.0.2.0/24
                      192.88.99.0/24 192.168.0.0/16 198.18.0.0/15 198.51.100.0/24 203.0.113.0/24 224.0.0.0/4 240.0.0.0/4].freeze
      BLOCKED_V6 = %w[::/128 ::1/128 64:ff9b:1::/48 100::/64 2001::/23 2001:db8::/32 2002::/16 fc00::/7 fe80::/10 fec0::/10 ff00::/8].freeze

      module_function

      # Whether +ip+ is a public, globally routable address (IPv4-mapped and NAT64 forms are judged by the IPv4 inside).
      def public_ip?(ip)
        a = Cidr.parse(ip)
        return false unless a

        if a.ipv6? && IPAddr.new("64:ff9b::/96").include?(a)
          return public_ip?(IPAddr.new(a.to_i & 0xffffffff, Socket::AF_INET).to_s)
        end

        !Cidr.any?(a.ipv4? ? BLOCKED_V4 : BLOCKED_V6, a.to_s)
      end

      # Validates a URL your server is about to fetch. Refuses: non-listed schemes (default https only), userinfo, ports
      # outside the list, localhost and internal names, IP literals in odd forms (decimal, octal, hex), and any host that
      # resolves to a private, loopback, link-local, metadata or otherwise reserved address (every resolved address must be
      # public). Options: schemes:, ports: (nil = any), resolver: (lambda host -> [ips], for tests), allow_hosts:.
      # Returns {url:, scheme:, host:, port:, ip:, ips:}.
      def safe_outbound(url, schemes: ["https"], ports: nil, resolver: nil, allow_hosts: [])
        u = url.to_s
        raise Error, "url is empty, too long or has forbidden characters" if u.empty? || u.bytesize > 2048 || u.match?(/[\x00-\x20\x7f\\]/n)

        uri = begin
          URI.parse(u)
        rescue URI::InvalidURIError
          raise Error, "url is not absolute"
        end
        raise Error, "url is not absolute" if uri.scheme.nil? || uri.host.nil?

        scheme = uri.scheme.downcase
        raise Error, "url scheme is not allowed" unless schemes.include?(scheme)
        raise Error, "url must not carry credentials" if uri.userinfo

        port = uri.port || (scheme == "https" ? 443 : 80)
        raise Error, "url port is not allowed" if ports && !ports.include?(port)

        host = uri.host.downcase.chomp(".")
        bare = host.delete_prefix("[").delete_suffix("]")
        raise Error, "url has no host" if bare.empty?

        literal = !Cidr.parse(bare).nil? && (bare.include?(":") || bare.match?(/\A\d{1,3}(\.\d{1,3}){3}\z/))
        if literal
          ips = [bare]
        else
          raise Error, "host looks like an IP address in a non-standard form" if bare.match?(/(\A|\.)(0x\h*|\d+)\z/i) || bare.include?(":")
          unless bare.match?(/\A[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?(\.[a-z0-9]([a-z0-9-]{0,61}[a-z0-9])?)*\z/)
            raise Error, "host name is not valid"
          end

          internal = !bare.include?(".") || bare == "localhost" || bare.match?(/\.(localhost|local|internal|localdomain|lan|home|corp|intranet)\z/)
          raise Error, "host is an internal name" if internal && !allow_hosts.include?(bare)

          ips = (resolver || method(:resolve)).call(bare).map(&:to_s).uniq
          raise Error, "host does not resolve" if ips.empty?
        end
        raise Error, "host resolves to a non-public address" unless ips.all? { |ip| public_ip?(ip) }

        path = uri.path.to_s.empty? ? "/" : uri.path
        shown = literal && bare.include?(":") ? "[#{bare}]" : bare
        port_s = port == (scheme == "https" ? 443 : 80) ? "" : ":#{port}"
        norm = "#{scheme}://#{shown}#{port_s}#{path}#{"?#{uri.query}" if uri.query}"
        { url: norm, scheme: scheme, host: bare, port: port, ip: ips.first, ips: ips }
      end

      # Returns +target+ when it is safe to redirect to, otherwise +default+. Safe means a same-site absolute path
      # ("/orders", never "//host" or "/\host"), or an http(s) URL whose host is in +allowed_hosts+ (exact, or
      # "*.example.ng" for subdomains). Control characters, backslashes and credentials in the URL are never safe.
      def safe_redirect(target, allowed_hosts, default = "/")
        t = target.to_s.strip
        return default if t.empty? || t.bytesize > 2048 || t.match?(/[\x00-\x20\x7f\\]/n) || URI::DEFAULT_PARSER.unescape(t).include?("\\")
        return (t[1] == "/" || t[1] == "\\" ? default : t) if t.start_with?("/")

        uri = begin
          URI.parse(t)
        rescue URI::InvalidURIError
          return default
        end
        return default if uri.scheme.nil? || uri.host.nil? || uri.userinfo || !%w[http https].include?(uri.scheme.downcase)

        host = uri.host.downcase.chomp(".")
        allowed = Array(allowed_hosts).any? do |a|
          a = a.to_s.downcase.strip
          a == host || (a.start_with?("*.") && host.length > a.length - 1 && host.end_with?(a[1..]))
        end
        allowed ? t : default
      end

      def resolve(host)
        Addrinfo.getaddrinfo(host, nil, nil, :STREAM).map(&:ip_address).uniq
      rescue SocketError
        []
      end
    end
  end
end
