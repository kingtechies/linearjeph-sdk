# frozen_string_literal: true

module Linearjeph
  module Lof
    # Rack middleware around Guard. No Rack or Rails dependency (it speaks the plain Rack protocol).
    #
    #   # config.ru, Sinatra, or config/application.rb: config.middleware.use Linearjeph::Lof::Rack, guard
    #   use Linearjeph::Lof::Rack, Linearjeph::Lof::Guard.new(lj.lof, bundle_key: ENV["LOF_BUNDLE_KEY"])
    #
    # Blocked requests get the guard's status, JSON body and headers (LOF-Request-Id, LOF-Challenge, Retry-After); a tarpit
    # decision sleeps first. Allowed requests carry env["lof.request_id"] and env["lof.csp_nonce"], and the response gets
    # the guard's security headers (never overriding the app's own). The client IP is REMOTE_ADDR unless ip_header: names
    # a header set by a trusted proxy. env["lof.account"] (set by your auth middleware) is the account reference.
    class Rack
      def initialize(app, guard, ip_header: nil, max_body: 1_048_576)
        @app = app
        @guard = guard
        @ip_header = ip_header
        @max_body = max_body
      end

      def call(env)
        req = Guard.from_env(env, ip_header: @ip_header, max_body: @max_body)
        req[:account] = env["lof.account"] if env["lof.account"]
        r = @guard.handle(req)
        unless r[:allow]
          sleep([r[:delay_ms], 10_000].min / 1000.0) if r[:delay_ms].to_i.positive?
          return [r[:status], r[:headers].merge("Content-Length" => r[:body].bytesize.to_s), [r[:body]]]
        end

        env["lof.request_id"] = r[:request_id]
        env["lof.csp_nonce"] = r[:csp_nonce]
        status, headers, body = @app.call(env)
        have = headers.keys.map { |k| k.to_s.downcase }
        r[:headers].each do |k, v|
          next if have.include?(k.downcase)

          headers[lower_case_headers? ? k.downcase : k] = v
        end
        [status, headers, body]
      end

      private

      def lower_case_headers? = defined?(::Rack::RELEASE) && ::Rack::RELEASE.to_s.start_with?("3")
    end

    # Controller concern for Rails (and anything with before_action). Needs no Rails at load time.
    #
    #   Linearjeph::Lof::Rails.guard = Linearjeph::Lof::Guard.new(lj.lof, bundle_key: ENV["LOF_BUNDLE_KEY"])
    #   class ApplicationController < ActionController::Base
    #     include Linearjeph::Lof::Rails::Guarded          # before_action :lof_guard!
    #   end
    #
    # Override +lof_account_ref+ to pass the signed-in account to the guard.
    module Rails
      class << self
        attr_accessor :guard
      end

      module Guarded
        def self.included(base)
          base.before_action(:lof_guard!) if base.respond_to?(:before_action)
        end

        # The guard in use; override in a controller to use a different one.
        def lof_guard = Linearjeph::Lof::Rails.guard

        # The account reference passed to the guard (nil by default).
        def lof_account_ref = nil

        def lof_guard!
          g = lof_guard
          return unless g

          r = g.handle(lof_request)
          if r[:allow]
            request.env["lof.request_id"] = r[:request_id]
            request.env["lof.csp_nonce"] = r[:csp_nonce]
            r[:headers].each { |k, v| response.set_header(k, v) unless response.get_header(k) }
          else
            sleep([r[:delay_ms], 10_000].min / 1000.0) if r[:delay_ms].to_i.positive?
            r[:headers].each { |k, v| response.set_header(k, v) }
            render(json: JSON.parse(r[:body]), status: r[:status])
          end
        end

        private

        def lof_request
          h = {}
          request.env.each { |k, v| h[k[5..].downcase.tr("_", "-")] = v.to_s if k.is_a?(String) && k.start_with?("HTTP_") }
          h["content-type"] = request.content_type.to_s if request.content_type
          { method: request.request_method, path: request.path, query: request.query_parameters, headers: h, ip: request.remote_ip.to_s,
            body: request.raw_post.to_s, account: lof_account_ref }
        end
      end
    end
  end
end
