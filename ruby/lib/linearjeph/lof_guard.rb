# frozen_string_literal: true

module Linearjeph
  module Lof
    # Framework-neutral request guard. It combines, per request and in this order: body limit, the signed policy bundle
    # (bans, route rules, geo, Tor/datacenter, bot and AI-agent policy, rate, hours, WAF, challenge), bot classification
    # and pass verification on configured routes, WAF, CSRF, a global rate limit, and a LOF assess on money routes. It adds
    # security headers and a LOF-Request-Id to every answer and reports request events in bounded batches.
    #
    # It fails open by default: any error inside the guard (network, bad bundle, a timeout of 800 ms) logs a warning and
    # lets the request through. Pass fail_open: false to answer 503 instead.
    #
    #   guard = Lof::Guard.new(lj.lof, bundle_key: ENV["LOF_BUNDLE_KEY"], assess_routes: { "/api/transfers" => "transfer" })
    #   use Linearjeph::Lof::Rack, guard           # or include Linearjeph::Lof::Rails::Guarded in a controller
    #
    # Options: bundle_key: | bundle: (BundleClient or verified Hash), fail_open: (true), timeout_ms: (800), logger: (a
    # callable (level, message, ctx) or a Logger), waf: (off|report|block, default report), waf_threshold:, max_body_bytes:
    # (1 MiB), headers: (Headers.secure options Hash, or false), csrf: {secret:, session: ->(req) { id }, header:, cookie:,
    # except: [globs]}, rate: {limit:, window:, store:}, bot_routes: (globs always classified), challenge_routes: (globs that
    # need a pass), assess_routes: (glob => event), assess_builder: ->(req, event) { Hash }, review_action: (allow|block),
    # tarpit: (bool), tarpit_ms: (2000), report_events: (true), country_header: ("cf-ipcountry"), pass_header: ("lof-challenge-token"; "lof-pass" is read as a deprecated alias),
    # pass_cookie: ("lof_pass"), now: (-> { unix time }).
    #
    # Result Hash: allow, decision (allow|challenge|block|rate_limited|tarpit), status, headers, body, request_id, rule,
    # reason, flags, delay_ms, csp_nonce.
    class Guard
      DENY = ->(decision, status, rule, reason, retry_after = 0) { { decision: decision, status: status, rule: rule, reason: reason, flags: [], retry_after: retry_after, delay_ms: 0 } }

      def initialize(lof, **opts)
        @lof = lof
        @opts = opts
        @bundles = nil
        @fixed = nil
        b = opts[:bundle]
        if b.is_a?(BundleClient) then @bundles = b
        elsif b.is_a?(Hash) then @fixed = b
        elsif opts[:bundle_key].to_s != "" then @bundles = BundleClient.new(lof, opts[:bundle_key])
        end
        store = opts.dig(:rate, :store)
        @counters = store || (opts[:rate] ? MemoryStore.new : nil)
        @events = []
        @lock = Mutex.new
      end

      # Builds the normalised request from a Rack env.
      def self.from_env(env, ip_header: nil, max_body: 1_048_576)
        headers = {}
        env.each do |k, v|
          headers[k[5..].downcase.tr("_", "-")] = v.to_s if k.is_a?(String) && k.start_with?("HTTP_")
        end
        headers["content-type"] = env["CONTENT_TYPE"].to_s if env["CONTENT_TYPE"]
        headers["content-length"] = env["CONTENT_LENGTH"].to_s if env["CONTENT_LENGTH"]
        ip = env["REMOTE_ADDR"].to_s
        ip = headers[ip_header.to_s.downcase].to_s.split(",").first.to_s.strip if ip_header && headers[ip_header.to_s.downcase]
        input = env["rack.input"]
        body = +""
        if input
          body = input.read(max_body + 1).to_s
          input.rewind if input.respond_to?(:rewind)
        end
        query = begin
          URI.decode_www_form(env["QUERY_STRING"].to_s).to_h
        rescue ArgumentError
          {}
        end
        { method: env["REQUEST_METHOD"].to_s, path: env["PATH_INFO"].to_s, query: query, headers: headers, ip: ip, body: body }
      end

      def handle(request)
        rid = "lofreq_#{SecureRandom.hex(10)}"
        secure = begin
          @opts[:headers] == false ? { headers: {}, nonce: "" } : Headers.secure(**(@opts[:headers] || {}))
        rescue StandardError => e
          log("warning", "lof guard headers option is invalid: #{e.message}")
          { headers: {}, nonce: "" }
        end
        req = normalize(request)
        begin
          d = decide(req, rid)
        rescue StandardError => e
          log("warning", "lof guard error: #{e.message}", request_id: rid)
          d = if @opts[:fail_open] == false
                DENY.call("block", 503, "guard_error", "protection is unavailable", 5)
              else
                DENY.call("allow", 200, nil, nil).merge(flags: ["guard_error"])
              end
        end
        headers = { "LOF-Request-Id" => rid }.merge(secure[:headers])
        headers["LOF-Challenge"] = "required" if d[:decision] == "challenge"
        headers["Retry-After"] = d[:retry_after].to_s if d[:retry_after].to_i.positive?
        d[:flags].each { |f| headers["LOF-Decision"] = f.delete_prefix("assess_") if f.start_with?("assess_") }
        allow = d[:decision] == "allow"
        body = ""
        unless allow
          headers["Content-Type"] = "application/json"
          headers.merge!(Headers.no_store)
          code = { "challenge" => "challenge_required", "rate_limited" => "rate_limited" }.fetch(d[:decision], "blocked")
          body = JSON.generate({ "error" => { "code" => code, "message" => d[:status] == 503 ? "Protection is temporarily unavailable." : "Request not allowed.", "request_id" => rid } })
        end
        out = { allow: allow, decision: d[:decision], status: d[:status], headers: headers, body: body, request_id: rid, rule: d[:rule],
                reason: d[:reason], flags: d[:flags], delay_ms: d[:delay_ms].to_i, csp_nonce: secure[:nonce] }
        record(req, out)
        out
      end

      # Sends the queued request events now (also call it on shutdown).
      def flush_events
        batch = @lock.synchronize { @events.shift(500) }
        return if batch.empty?

        @lof.client.with_options(timeout: timeout_s, retries: 0) { @lof.net.events(batch) }
      rescue StandardError => e
        log("warning", "lof event report failed: #{e.message}")
      end

      private

      def decide(req, rid)
        flags = []
        max = (@opts[:max_body_bytes] || 1_048_576).to_i
        len = [req[:body].bytesize, req[:headers]["content-length"].to_i].max
        return DENY.call("block", 413, "body_limit", "request body is too large") if max.positive? && len > max

        cache = {}
        bot_verdict = -> { cache.key?(:bot) ? cache[:bot] : (cache[:bot] = classify(req)) }
        waf_result = -> { cache[:waf] ||= Waf.inspect(path: req[:path], query: req[:query], json: req[:json]) }
        passed = -> { cache.key?(:pass) ? cache[:pass] : (cache[:pass] = pass_valid?(req)) }

        bundle = (@bundles&.get) || @fixed
        assess = nil
        if bundle
          store = (@counters ||= MemoryStore.new)
          p = Policy.evaluate(bundle, { method: req[:method], path: req[:path], ip: req[:ip], country: req[:country], asn: req[:asn],
                                        account: req[:account], device: req[:device], user_agent: req[:user_agent], body_bytes: len, now: now,
                                        bot: bot_verdict, waf: waf_result, challenge_passed: passed,
                                        rate: ->(k, _limit, window) { { count: store.incr(k, window), retry_after: [store.ttl(k), 1].max } } })
          flags = p[:flags].dup
          unless p[:action] == "allow"
            v = cache[:bot]
            tarpit = p[:action] == "block" && @opts[:tarpit] && v.is_a?(Hash) && (v["verdict"] || v[:verdict]) == "bot"
            return { decision: tarpit ? "tarpit" : p[:action], status: p[:status], rule: p[:rule], reason: p[:reason], flags: flags,
                     retry_after: p[:retry_after], delay_ms: tarpit ? (@opts[:tarpit_ms] || 2000).to_i : 0 }
          end
          assess = p[:assess_event]
        end

        if matches?(@opts[:bot_routes], req[:path])
          v = bot_verdict.call
          verdict = v.is_a?(Hash) ? (v["verdict"] || v[:verdict]).to_s : ""
          if verdict == "bot"
            tarpit = @opts[:tarpit]
            return { decision: tarpit ? "tarpit" : "block", status: 403, rule: "bot", reason: "client classified as bot", flags: flags, retry_after: 0, delay_ms: tarpit ? (@opts[:tarpit_ms] || 2000).to_i : 0 }
          end
          flags << "bot_#{verdict}" if %w[ai_agent suspicious].include?(verdict)
        end
        if matches?(@opts[:challenge_routes], req[:path]) && !passed.call
          return { decision: "challenge", status: 401, rule: "challenge", reason: "a challenge pass is required", flags: flags, retry_after: 0, delay_ms: 0 }
        end

        mode = (@opts[:waf] || "report").to_s
        if mode != "off"
          vd = Waf.verdict(waf_result.call, mode, @opts[:waf_threshold] || Waf::DEFAULT_THRESHOLD)
          return DENY.call("block", 403, "waf", "request looks like an attack") if vd == "block"

          flags << "waf_report" if vd == "report"
        end

        csrf = @opts[:csrf]
        if csrf.is_a?(Hash) && !Csrf.safe_method?(req[:method]) && !matches?(csrf[:except], req[:path])
          sid = csrf[:session].respond_to?(:call) ? csrf[:session].call(req) : nil
          submitted = req[:headers][(csrf[:header] || "x-csrf-token").to_s.downcase].to_s
          cookie = cookie_value(req, (csrf[:cookie] || "lof_csrf").to_s)
          unless sid.is_a?(String) && !sid.empty? && Csrf.verify_double_submit(sid, csrf[:secret].to_s, cookie, submitted)
            return DENY.call("block", 403, "csrf", "missing or invalid csrf token")
          end
        end

        rate = @opts[:rate]
        if rate.is_a?(Hash) && @counters
          limit = (rate[:limit] || 120).to_i
          window = [(rate[:window] || 60).to_i, 1].max
          key = "lofrl:g:#{req[:ip]}"
          return DENY.call("rate_limited", 429, "rate", "over #{limit} requests in #{window}s", [@counters.ttl(key), 1].max) if @counters.incr(key, window) > limit
        end

        if assess.nil?
          (@opts[:assess_routes] || {}).each do |glob, event|
            if Policy.glob_match?(glob.to_s, req[:path])
              assess = event.to_s
              break
            end
          end
        end
        if assess
          a = run_assess(req, assess, rid)
          dec = a.is_a?(Hash) ? a["decision"].to_s : ""
          return DENY.call("block", 403, "assess", "declined by risk policy") if dec == "deny"
          return DENY.call("challenge", 401, "assess", "step-up required") if dec == "step_up"

          if dec == "review"
            return DENY.call("block", 403, "assess", "held for review") if @opts[:review_action].to_s == "block"

            flags << "assess_review"
          end
        end
        { decision: "allow", status: 200, rule: nil, reason: nil, flags: flags, retry_after: 0, delay_ms: 0 }
      end

      def classify(req)
        hdr = req[:headers].reject { |k, _| %w[cookie authorization proxy-authorization x-api-key x-csrf-token lof-pass lof-challenge-token].include?(k) }
        body = { "ip" => req[:ip], "user_agent" => req[:user_agent], "headers" => hdr, "path" => req[:path], "account_ref" => req[:account] }
               .reject { |_, v| v.nil? || v == "" }
        quick("/bot/classify", body, nil)
      end

      def pass_valid?(req)
        token = req[:headers][(@opts[:pass_header] || "lof-challenge-token").to_s.downcase].to_s
        token = req[:headers]["lof-pass"].to_s if token.empty? # deprecated alias
        token = cookie_value(req, (@opts[:pass_cookie] || "lof_pass").to_s) if token.empty?
        return false unless token.match?(/\Alofc_[A-Za-z0-9_.\-]{10,2048}\z/)

        r = quick("/bot/verify", { "token" => token, "ip" => req[:ip], "user_agent" => req[:user_agent] }.reject { |_, v| v.to_s.empty? }, nil)
        r.is_a?(Hash) && r["valid"] == true && !%w[bot ai_agent].include?(r["verdict"].to_s)
      end

      def run_assess(req, event, rid)
        built = @opts[:assess_builder].respond_to?(:call) ? @opts[:assess_builder].call(req, event) : {}
        body = { "event" => event, "event_id" => rid, "ip" => req[:ip] }
        body["user_ref"] = req[:account] if req[:account]
        body.merge!(built.transform_keys(&:to_s))
        LofRest.new(@lof.client).reject_float_money(body)
        quick("/assess", body, body["event_id"].to_s)
      end

      # One short, unretried call; nil on any failure (the caller fails open).
      def quick(path, body, idem)
        c = @lof.client
        c.with_options(timeout: timeout_s, retries: 0) do
          c.request("POST", "#{LofRest::BASE}#{path}", body, nil, { "Idempotency-Key" => idem || "lof-#{SecureRandom.hex(8)}" })
        end
      rescue StandardError => e
        log("warning", "lof #{path} failed: #{e.message}")
        nil
      end

      def normalize(inp)
        h = {}
        (inp[:headers] || {}).each { |k, v| h[k.to_s.downcase] = (v.is_a?(Array) ? v.first : v).to_s }
        body = inp[:body].to_s
        json = inp[:json]
        if json.nil? && !body.empty? && h["content-type"].to_s.include?("json")
          json = begin
            JSON.parse(body, max_nesting: 32)
          rescue JSON::ParserError
            nil
          end
        end
        country = (inp[:country] || h[(@opts[:country_header] || "cf-ipcountry").to_s.downcase]).to_s.upcase
        { method: inp[:method].to_s.upcase.then { |m| m.empty? ? "GET" : m }, path: (inp[:path] || "/").to_s, query: inp[:query] || {}, headers: h,
          ip: inp[:ip].to_s, body: body, json: json, account: inp[:account].to_s.empty? ? nil : inp[:account].to_s,
          user_agent: (inp[:user_agent] || h["user-agent"]).to_s, country: country.match?(/\A[A-Z]{2}\z/) ? country : "",
          asn: inp[:asn]&.to_i, device: inp[:device]&.to_s }
      end

      def cookie_value(req, name)
        req[:headers]["cookie"].to_s.split(";").each do |part|
          k, v = part.strip.split("=", 2)
          return v.to_s if k == name && v
        end
        ""
      end

      def matches?(globs, path) = Array(globs).any? { |g| g.is_a?(String) && Policy.glob_match?(g, path) }

      def record(req, res)
        return unless @opts.fetch(:report_events, !@bundles.nil?)

        full = false
        @lock.synchronize do
          @events.shift if @events.size >= 1000
          @events << { "ip" => req[:ip], "path" => Policy.normalize_path(req[:path]), "status" => res[:status].to_i, "ua" => req[:user_agent][0, 200], "at" => now }
          full = @events.size >= 50
        end
        flush_events if full
      end

      def now = @opts[:now].respond_to?(:call) ? @opts[:now].call.to_i : Time.now.to_i

      def timeout_s = (@opts[:timeout_ms] || 800).to_i / 1000.0

      def log(level, msg, ctx = {})
        l = @opts[:logger]
        if l.respond_to?(:call) then l.call(level, msg, ctx)
        elsif l.respond_to?(:warn) then l.warn("[linearjeph-lof] #{msg}")
        else warn("[linearjeph-lof] #{level}: #{msg}")
        end
      end
    end
  end
end
