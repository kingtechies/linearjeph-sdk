# frozen_string_literal: true

require "cgi"

module Linearjeph
  module Lof
    # In-app WAF heuristics: SQL injection, XSS, path traversal and command injection signals on the path, the query and
    # every string inside a JSON body. Score based and report-only by default; +block+ mode stops requests whose score
    # reaches the threshold. A cheap first filter, not a replacement for parameterised queries and output escaping.
    #
    #   r = Lof::Waf.inspect(path: "/search", query: { "q" => "' OR 1=1 --" }, json: body)
    #   r[:score]      # 0 for clean input
    #   r[:findings]   # [{type: "sqli", rule: "tautology", weight: 5, where: "query.q"}, ...]
    #   Lof::Waf.verdict(r, "block")   # "block" | "report" | "allow"
    module Waf
      DEFAULT_THRESHOLD = 5
      # type, rule, weight, pattern (applied to the lower-cased, url-decoded string)
      RULES = [
        ["sqli", "union_select", 5, %r{\bunion\b[\s/*()+]+(all[\s/*()+]+)?select\b}],
        ["sqli", "tautology", 5, %r{['"`)]\s*(or|and)\s+[\w'"`(]+\s*(=|<|>|like\s+['"%])}],
        ["sqli", "tautology_numeric", 5, %r{\b\d+\s+(or|and)\s+(\d+|'[^']*'|"[^"]*")\s*(=|<|>|like\b)\s*[\d'"]}],
        ["sqli", "comment_tail", 3, %r{['"`)]\s*(--|#|/\*)}],
        ["sqli", "stacked", 5, /;\s*(drop|delete|insert|update|alter|truncate|create|exec(ute)?|shutdown)\b/],
        ["sqli", "time_based", 5, /\b(sleep\s*\(\s*\d|pg_sleep\s*\(|benchmark\s*\(|waitfor\s+delay)/],
        ["sqli", "meta_tables", 4, /\b(information_schema|pg_catalog|sqlite_master|sys\.objects|mysql\.user)\b/],
        ["sqli", "extract", 3, /\b(extractvalue|updatexml|load_file|into\s+(out|dump)file)\s*\(?/],
        ["xss", "script_tag", 5, /<\s*script\b/],
        ["xss", "event_handler", 4, /<[^>]{0,200}\son[a-z]{3,20}\s*=/],
        ["xss", "js_uri", 4, /\b(javascript|vbscript)\s*:/],
        ["xss", "dangerous_tag", 4, /<\s*(iframe|object|embed|svg|math|meta|base|link)\b[^>]*(src|href|data|content|onload)/],
        ["xss", "dom_sink", 3, /\b(document\.(cookie|write|domain)|window\.location|eval\s*\(|innerhtml\s*=)/],
        ["traversal", "dotdot", 5, %r{(\A|[/\\])\.\.([/\\]|\z)}],
        ["traversal", "sensitive_file", 5, %r{(/etc/(passwd|shadow|hosts)|/proc/self|/windows/win\.ini|boot\.ini|\.git/|\.env\b|id_rsa|\.htpasswd)}],
        ["traversal", "null_byte", 5, /\x00/],
        ["cmdi", "chained_strong", 5, %r{[;|&`]\s*(wget|curl|nc|ncat|bash|sh|zsh|powershell|cmd(\.exe)?)\b(\s+[-/\w.:]|\s*\z|\s*[;|&])}],
        ["cmdi", "chained", 3, %r{[;|&`]\s*(cat|ls|whoami|uname|rm|chmod|chown|nslookup|python[0-9.]*|perl|php|ruby)\b\s+[-/\w.]}],
        ["cmdi", "subshell", 3, /\$\([^)]*\)|`[^`]+`|\$\{[^}]*\}/],
        ["cmdi", "redirect_dev", 3, %r{>\s*/dev/(tcp|udp|null)|/bin/(ba)?sh\b}],
        ["ssti", "template", 3, /(\{\{[^}]{0,80}\}\}|<%[^%]{0,80}%>|\$\{[^}]{0,80}\})/]
      ].freeze

      module_function

      # in: path:, query:, json:, max_values:. Returns {score:, findings:}.
      def inspect(path: nil, query: nil, json: nil, max_values: 2000)
        findings = []
        budget = [max_values]
        scan(path.to_s, "path", findings) if path
        walk(query || {}, "query", findings, budget, 0)
        walk(json, "json", findings, budget, 0)
        seen = {}
        score = 0
        findings.each do |f|
          k = "#{f[:type]}:#{f[:rule]}"
          next if seen[k]

          seen[k] = true
          score += f[:weight]
        end
        { score: score, findings: findings }
      end

      # "allow" below the threshold or when off; otherwise "block" in block mode and "report" in report mode.
      def verdict(result, mode = "report", threshold = DEFAULT_THRESHOLD)
        return "allow" if mode.to_s == "off" || result[:score] < threshold

        mode.to_s == "block" ? "block" : "report"
      end

      def walk(value, where, findings, budget, depth)
        return if budget[0] <= 0 || depth > 12

        case value
        when String
          budget[0] -= 1
          scan(value, where, findings)
        when Hash
          value.each do |k, x|
            if k.is_a?(String) || k.is_a?(Symbol)
              budget[0] -= 1
              scan(k.to_s, "#{where}.<key>", findings)
            end
            walk(x, "#{where}.#{k}", findings, budget, depth + 1)
          end
        when Array
          value.each_with_index { |x, i| walk(x, "#{where}.#{i}", findings, budget, depth + 1) }
        end
      end

      def scan(str, where, findings)
        s = str.to_s.dup.force_encoding("UTF-8").scrub("?")[0, 8192]
        return if s.empty?

        variants = [s]
        d = s
        2.times do
          n = pct_decode(d)
          break if n == d

          d = n
          variants << d
        end
        variants.each do |t|
          t = CGI.unescapeHTML(t).downcase.gsub(%r{/\*.*?\*/}m, " ")
          RULES.each do |type, rule, weight, re|
            next unless re.match?(t)
            next if findings.any? { |f| f[:where] == where && f[:rule] == rule }

            findings << { type: type, rule: rule, weight: weight, where: where }
          end
        end
      end

      def pct_decode(s)
        s.tr("+", " ").b.gsub(/%(\h\h)/n) { Regexp.last_match(1).hex.chr }.force_encoding("UTF-8").scrub("?")
      end
    end
  end
end
