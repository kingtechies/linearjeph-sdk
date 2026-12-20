# frozen_string_literal: true

require "time"

module Linearjeph
  module Lof
    # Local evaluator for the signed policy bundle (contract sections O, P and R). No network, microseconds per request.
    # It mirrors the server reference evaluator (apps/api-core/lofwall/evaluate.py) and is tested against
    # docs/lof/vectors-v2-firewall.json.
    #
    # Order (first decisive step wins): 1. route match; 2. bans (unless allow-listed), then intel indicators; 3. maintenance
    # lockdown; 4. virtual patches; 5. money kill switch; 6. route rules: ip_deny, ip_allow, country_deny, country_allow,
    # asn_deny, block_tor, block_datacenter, ai_agents, bots, rate, hours, max_body_kb, waf, require_challenge, assess_event.
    # A route with mode "report" never enforces: the first violation comes back as allow with reason "report:<code>".
    #
    # +decide+ is the pure form: request fields method, path, ip, country, asn, ua, account_ref, device_token, ja3, ja4,
    # body_kb, at, bot_verdict, rate_ip_count, rate_account_count, waf_hit, challenge_passed (string or symbol keys; the
    # last five may be Procs, evaluated only when a rule needs them). It returns {decision:, rule:, reason:}.
    #
    # +evaluate+ is the guard-facing adapter: request Hash (symbol keys) method, path, ip, country, asn, account, device,
    # user_agent, body_bytes, now, and lazy hooks bot (classify verdict Hash), waf (Waf.inspect result), rate
    # (->(key, limit, window) { {count:, retry_after:} }), challenge_passed. Decision: {action: allow|challenge|block|
    # rate_limited, status:, rule:, reason:, route:, retry_after:, flags:, assess_event:}.
    module Policy
      STATUS = { "allow" => 200, "challenge" => 401, "block" => 403, "rate_limited" => 429 }.freeze
      BOT_BAD = %w[bot suspicious].freeze
      REQ_KEYS = %i[method path ip country asn ua account_ref device_token ja3 ja4 body_kb at bot_verdict rate_ip_count
                    rate_account_count waf_hit challenge_passed].freeze

      module_function

      # ---- adapter ---------------------------------------------------------------------------------------------

      def evaluate(bundle, req)
        now = (req[:now] || Time.now.to_i).to_i
        method = (req[:method] || "GET").to_s.upcase
        path = (req[:path] || "/").to_s
        route = match_route(Array(bundle["routes"]), method, path)
        retry_after = 0
        res = lambda do |r, k|
          h = req[k]
          h.respond_to?(:call) ? h.call : h
        end
        rate = req[:rate]
        window = route && route["rules"].is_a?(Hash) && route["rules"]["rate"].is_a?(Hash) ? (route["rules"]["rate"]["window_s"] || 60).to_i : 60
        window = [window, 1].max
        counter = lambda do |who, field|
          lambda do
            limit = ((route["rules"]["rate"] || {})[field]).to_i
            r = rate.call("lofrl:#{route['id']}:#{who}", limit, window)
            retry_after = [(r[:retry_after] || window).to_i, 1].max
            r[:count].to_i
          end
        end
        r = {
          method: method, path: path, ip: req[:ip], country: req[:country], asn: req[:asn], ua: req[:user_agent],
          account_ref: req[:account], device_token: req[:device], ja3: req[:ja3], ja4: req[:ja4], at: now,
          body_kb: req[:body_bytes].nil? ? nil : (req[:body_bytes].to_i + 1023) / 1024,
          bot_verdict: lambda do
            v = res.call(nil, :bot)
            v = v.is_a?(Hash) ? (v["verdict"] || v[:verdict]) : nil
            v.to_s.empty? ? nil : v.to_s
          end,
          waf_hit: lambda do
            w = res.call(nil, :waf)
            w.is_a?(Hash) && w[:score] && Waf.verdict(w, "block") == "block" ? "waf" : nil
          end,
          challenge_passed: -> { res.call(nil, :challenge_passed) }
        }
        if rate.respond_to?(:call) && route
          r[:rate_ip_count] = counter.call("ip:#{req[:ip]}", "per_ip")
          r[:rate_account_count] = counter.call("acct:#{req[:account]}", "per_account")
        end
        d = decide(bundle, r)
        out = decision(d[:decision])
        out[:route] = route && route["pattern"]
        out[:rule] = d[:rule]
        out[:reason] = d[:reason]
        out[:retry_after] = retry_after if d[:decision] == "rate_limited"
        out[:flags] << d[:reason] if d[:reason].to_s.start_with?("report:")
        out[:assess_event] = d[:reason].delete_prefix("assess:") if d[:reason].to_s.start_with?("assess:")
        out
      end

      # ---- pure evaluator --------------------------------------------------------------------------------------

      def decide(bundle, request)
        r = norm(request)
        at = r[:at]
        route = match_route(Array(bundle["routes"]), r[:method], r[:path])
        intel = bundle["intel"].is_a?(Hash) ? bundle["intel"] : {}
        lock = bundle["lockdown"].is_a?(Hash) ? bundle["lockdown"] : {}
        allowed = allow_listed?(Array(bundle["allow"]), r)
        notes = []

        unless allowed
          Array(bundle["bans"]).each do |b|
            next unless b.is_a?(Hash)
            next if expired?(b, at)

            scope = ban_scope(b["scope"])
            next if !scope.empty? && (route.nil? || !scope.include?(route["id"]))
            next unless entry_match?(b["kind"].to_s, b["value"], r)

            rule = "ban:#{b['id']}"
            case (b["action"] || "block")
            when "block" then return d("block", rule, "ban_block")
            when "challenge" then return d("challenge", rule, "ban_challenge")
            when "step_up" then return d("challenge", rule, "ban_step_up")
            when "review" then notes << [rule, "ban_review"]
            end
          end
          Array(intel["indicators"]).each do |ind|
            next unless ind.is_a?(Hash) && %w[ip cidr].include?(ind["type"]) && !expired?(ind, at)

            return d("block", "indicator", "indicator") if entry_match?(ind["type"], ind["value"], r)
          end
        end

        maint = lock["maintenance"].is_a?(Hash) ? lock["maintenance"] : {}
        if py(maint["active"]) && !allowed &&
           !ip_in?(r[:ip], maint["allow_ips"]) && !Array(maint["allow_paths"]).any? { |g| glob_match?(g.to_s, r[:path]) }
          return d("block", "lockdown.maintenance", "maintenance")
        end

        vp = bundle["vpatch"].is_a?(Hash) ? bundle["vpatch"] : {}
        if %w[report block].include?(vp["mode"])
          Array(vp["rules"]).each do |v|
            vm = Array(v["methods"]).map { |m| m.to_s.upcase }
            next if !vm.empty? && !vm.include?(r[:method])
            next unless glob_match?(v["path"].to_s, r[:path])

            return d("block", "vpatch:#{v['id']}", "vpatch") if vp["mode"] == "block"

            notes << ["vpatch:#{v['id']}", "report:vpatch"]
            break
          end
        end

        return finish(notes, nil, nil) if route.nil?

        rid = route["id"]
        money = lock["money"].is_a?(Hash) ? lock["money"] : {}
        return d("block", "lockdown.money", "money_locked") if py(route["money"]) && py(money["active"])

        rules = route["rules"].is_a?(Hash) ? route["rules"] : {}
        report_mode = route["mode"] == "report"
        fail = lambda do |key, code, decision = "block"|
          if report_mode
            notes << ["route:#{rid}.#{key}", "report:#{code}"]
            nil
          else
            d(decision, "route:#{rid}.#{key}", code)
          end
        end

        res = nil
        ip = r[:ip]
        res = fail.call("ip_deny", "ip_deny") if py(rules["ip_deny"]) && ip_in?(ip, rules["ip_deny"])
        res = fail.call("ip_allow", "ip_not_allowed") if res.nil? && py(rules["ip_allow"]) && !ip_in?(ip, rules["ip_allow"])
        res = fail.call("country_deny", "country_deny") if res.nil? && py(rules["country_deny"]) && !r[:country].empty? && Array(rules["country_deny"]).map { |c| c.to_s.upcase }.include?(r[:country])
        res = fail.call("country_allow", "country_not_allowed") if res.nil? && py(rules["country_allow"]) && !Array(rules["country_allow"]).map { |c| c.to_s.upcase }.include?(r[:country])
        res = fail.call("asn_deny", "asn_deny") if res.nil? && py(rules["asn_deny"]) && !r[:asn].nil? && Array(rules["asn_deny"]).map(&:to_i).include?(r[:asn])
        res = fail.call("block_tor", "tor") if res.nil? && py(rules["block_tor"]) && ip_in?(ip, intel["tor_cidrs"])
        res = fail.call("block_datacenter", "datacenter") if res.nil? && py(rules["block_datacenter"]) && ip_in?(ip, intel["datacenter_cidrs_compact"])

        verdict = nil
        if res.nil? && (py(rules["ai_agents"]) || py(rules["bots"]))
          verdict = r[:bot_verdict].call
          if verdict.nil? && !r[:ua].empty? && Array(bundle["ai_agent_uas"]).any? { |u| r[:ua].downcase.include?(u.to_s.downcase) }
            verdict = "ai_agent"
          end
          if verdict == "ai_agent"
            case rules["ai_agents"]
            when "block" then res = fail.call("ai_agents", "ai_agent_block")
            when "challenge" then res = fail.call("ai_agents", "ai_agent_challenge", "challenge")
            end
          end
          if res.nil? && (bd = bot_decision(rules["bots"], verdict))
            res = fail.call("bots", bd[1], bd[0])
          end
        end

        rate = rules["rate"].is_a?(Hash) ? rules["rate"] : {}
        res = fail.call("rate", "rate_ip", "rate_limited") if res.nil? && py(rate["per_ip"]) && r[:rate_ip_count].call > rate["per_ip"].to_i
        res = fail.call("rate", "rate_account", "rate_limited") if res.nil? && py(rate["per_account"]) && !r[:account_ref].empty? && r[:rate_account_count].call > rate["per_account"].to_i
        res = fail.call("hours", "outside_hours") if res.nil? && py(rules["hours"]) && !in_hours?(rules["hours"], at)
        res = fail.call("max_body_kb", "body_too_large") if res.nil? && !rules["max_body_kb"].nil? && !r[:body_kb].nil? && r[:body_kb] > rules["max_body_kb"].to_i
        if res.nil? && %w[report block].include?(rules["waf"]) && py(r[:waf_hit].call)
          if rules["waf"] == "block"
            res = fail.call("waf", "waf_block")
          else
            notes << ["route:#{rid}.waf", "report:waf"]
          end
        end
        res = fail.call("require_challenge", "challenge_required", "challenge") if res.nil? && py(rules["require_challenge"]) && !py(r[:challenge_passed].call)
        return res if res

        finish(notes, route, rules["assess_event"])
      end

      def finish(notes, route, assess_event)
        return d("allow", notes[0][0], notes[0][1]) unless notes.empty?
        return d("allow", nil, "no_route") if route.nil?
        return d("allow", "route:#{route['id']}", "assess:#{assess_event}") if py(assess_event)

        d("allow", "route:#{route['id']}", "ok")
      end

      def d(decision, rule, reason) = { decision: decision, rule: rule, reason: reason }

      # Python-style truthiness, so bundle fields behave the same as in the reference evaluator.
      def py(v) = !(v.nil? || v == false || v == 0 || v == "" || (v.respond_to?(:empty?) && v.empty?))

      def lazy_of(v) = v.respond_to?(:call) ? v : -> { v }

      def int_or_nil(v)
        return nil if v.nil? || v == true || v == false
        return v if v.is_a?(Integer)
        return v.to_i if v.is_a?(Float)

        Integer(v.to_s.strip, 10)
      rescue ArgumentError, TypeError
        nil
      end

      def norm(req)
        g = ->(k) { req.key?(k) ? req[k] : req[k.to_s] }
        {
          method: (g.call(:method).to_s.empty? ? "GET" : g.call(:method).to_s).upcase,
          path: g.call(:path).to_s.empty? ? "/" : g.call(:path).to_s,
          ip: Cidr.parse(g.call(:ip)),
          country: g.call(:country).to_s.upcase,
          asn: int_or_nil(g.call(:asn)),
          ua: g.call(:ua).to_s,
          account_ref: g.call(:account_ref).to_s,
          device_token: g.call(:device_token).to_s,
          ja3: g.call(:ja3).to_s.downcase,
          ja4: g.call(:ja4).to_s.downcase,
          body_kb: int_or_nil(g.call(:body_kb)),
          at: int_or_nil(g.call(:at)) || 0,
          bot_verdict: lazy_of(g.call(:bot_verdict)).then { |f| -> { v = f.call; py(v) ? v : nil } },
          rate_ip_count: lazy_of(g.call(:rate_ip_count)).then { |f| -> { int_or_nil(f.call) || 0 } },
          rate_account_count: lazy_of(g.call(:rate_account_count)).then { |f| -> { int_or_nil(f.call) || 0 } },
          waf_hit: lazy_of(g.call(:waf_hit)).then { |f| -> { v = f.call; py(v) ? v : nil } },
          challenge_passed: lazy_of(g.call(:challenge_passed)).then { |f| -> { py(f.call) } }
        }.then { |h| h.merge(rate_ip: h[:rate_ip_count], rate_account: h[:rate_account_count]) }
      end

      def ip_in?(ip, entries)
        return false if ip.nil?

        list = entries.is_a?(String) ? entries.split(/[\s,]+/).reject(&:empty?) : Array(entries)
        list.any? { |e| Cidr.contains?(e.to_s.strip, ip.to_s) }
      end

      def expired?(entry, at)
        exp = entry["expires_at"]
        !exp.nil? && at >= exp.to_i
      end

      def allow_listed?(allow, r)
        allow.any? { |a| a.is_a?(Hash) && !expired?(a, r[:at]) && entry_match?(a["kind"].to_s, a["value"], r) }
      end

      # Bundle scope is "app" (whole app) or {"routes" => [ids]}; a bare id list is accepted too.
      def ban_scope(scope)
        return Array(scope["routes"]) if scope.is_a?(Hash)

        scope.is_a?(Array) ? scope : []
      end

      def entry_match?(kind, value, r)
        value = value.nil? ? "" : value.to_s
        case kind
        when "ip"
          x = Cidr.parse(value)
          !x.nil? && !r[:ip].nil? && x == r[:ip]
        when "cidr" then ip_in?(r[:ip], [value])
        when "country" then !r[:country].empty? && value.upcase == r[:country]
        when "asn"
          v = value.upcase.delete_prefix("AS")
          !r[:asn].nil? && v.match?(/\A\d+\z/) && v.to_i == r[:asn]
        when "device" then !r[:device_token].empty? && value == r[:device_token]
        when "account" then !r[:account_ref].empty? && value == r[:account_ref]
        when "user_agent" then !r[:ua].empty? && ua_match?(value, r[:ua])
        when "ja3" then !r[:ja3].empty? && value.downcase == r[:ja3]
        when "ja4" then !r[:ja4].empty? && value.downcase == r[:ja4]
        else false
        end
      end

      def bot_decision(policy, verdict)
        return nil if !py(policy) || policy == "allow" || !%w[bot suspicious verified_bot].include?(verdict)

        case policy
        when "allow_verified"
          return %w[block bot_block] if verdict == "bot"
          return %w[challenge bot_challenge] if verdict == "suspicious"
        when "challenge" then return %w[challenge bot_challenge] if BOT_BAD.include?(verdict)
        when "block" then return %w[block bot_block]
        end
        nil
      end

      # What a request needs before evaluate can finish, so the guard only pays for the lookups a route uses: any of
      # "bot", "waf", "rate", "challenge".
      def needs(bundle, method, path)
        r = match_route(Array(bundle["routes"]), method.to_s.upcase, path)
        return [] unless r

        rules = r["rules"].is_a?(Hash) ? r["rules"] : {}
        n = []
        n << "bot" if rules["ai_agents"] || rules["bots"]
        n << "rate" if rules["rate"]
        n << "waf" if %w[report block].include?(rules["waf"].to_s)
        n << "challenge" if rules["require_challenge"]
        n
      end

      # First route in order whose pattern and methods match (an empty methods list matches every method). "*" is one path
      # segment, "**" as the last segment is the rest of the path including nothing, and "*" inside a segment matches any
      # run of characters within it. Matching is case-insensitive on the normalised path.
      def match_route(routes, method, path)
        routes.each do |r|
          next unless r.is_a?(Hash) && r["pattern"].is_a?(String)

          ms = strings(r["methods"]).map(&:upcase)
          next if !ms.empty? && !ms.include?("*") && !ms.include?(method.to_s.upcase)
          return r if glob_match?(r["pattern"], path)
        end
        nil
      end

      def glob_match?(pattern, path)
        ps = pattern.to_s.split("?", 2).first.to_s.split("#", 2).first.to_s.split("/").reject { |x| x.empty? || x == "." }.map(&:downcase)
        xs = normalize_path(path).split("/").reject(&:empty?).map(&:downcase)
        ps.each_with_index do |p, i|
          return i == ps.size - 1 if p == "**"
          return false if i >= xs.size

          x = xs[i]
          if p == "*" then next
          elsif p.include?("*")
            return false unless Regexp.new("\\A#{p.split('*', -1).map { |q| Regexp.escape(q) }.join('[^/]*')}\\z").match?(x)
          elsif p != x then return false
          end
        end
        xs.size == ps.size
      end

      # Percent-decodes once, folds backslashes, collapses slashes and resolves "." and "..", so encoded tricks cannot dodge a route.
      def normalize_path(path)
        p = path.to_s.split("#", 2).first.to_s.split("?", 2).first.to_s
        p = Waf.pct_decode(p.gsub("+", "%2B")).tr("\\", "/")
        out = []
        p.split("/").each do |seg|
          next if seg.empty? || seg == "."

          seg == ".." ? out.pop : out << seg
        end
        "/#{out.join('/')}"
      end

      def decision(action)
        { action: action, status: STATUS[action], rule: nil, reason: nil, route: nil, retry_after: 0, flags: [], assess_event: nil }
      end

      def ua_match?(pattern, ua)
        return false if pattern.empty? || ua.empty?
        return pattern.casecmp?(ua) unless pattern.include?("*")

        Regexp.new("\\A#{Regexp.escape(pattern).gsub('\*', '.*')}\\z", Regexp::IGNORECASE | Regexp::MULTILINE).match?(ua)
      end

      def in_hours?(hours, now)
        windows = hours["allow"]
        return true unless windows.is_a?(Array) && !windows.empty?

        tz = hours["tz"].to_s.empty? ? "UTC" : hours["tz"].to_s
        t = Time.at(now).utc + zone_offset(tz, now)
        cur = t.hour * 60 + t.min
        windows.any? do |w|
          next false unless w.is_a?(Array) && w.size >= 2

          a = w[0].to_s.match(/\A(\d{1,2}):(\d{2})\z/)
          b = w[1].to_s.match(/\A(\d{1,2}):(\d{2})\z/)
          next false unless a && b

          s = a[1].to_i * 60 + a[2].to_i
          e = b[1].to_i * 60 + b[2].to_i
          s == e || (s < e && cur >= s && cur < e) || (s > e && (cur >= s || cur < e))
        end
      end

      TZ_LOCK = Mutex.new

      # UTC offset in seconds for an IANA zone name (or +hh:mm) at +now+, through the system tz database; unknown zones
      # count as UTC.
      def zone_offset(tz, now)
        return 0 if tz == "UTC"

        if (m = tz.match(/\A([+-])(\d\d):?(\d\d)\z/))
          return (m[1] == "-" ? -1 : 1) * (m[2].to_i * 3600 + m[3].to_i * 60)
        end

        TZ_LOCK.synchronize do
          old = ENV["TZ"]
          begin
            ENV["TZ"] = tz
            Time.at(now).localtime.utc_offset
          ensure
            old.nil? ? ENV.delete("TZ") : ENV["TZ"] = old
          end
        end
      end

      def strings(v) = v.is_a?(Array) ? v.select { |x| x.is_a?(String) || x.is_a?(Numeric) }.map(&:to_s) : []

      def cidrs(v) = v.is_a?(String) ? v.split(/[\s,]+/).reject(&:empty?) : strings(v)

      def lazy(v) = v.respond_to?(:call) ? v.call : v
    end
  end
end
