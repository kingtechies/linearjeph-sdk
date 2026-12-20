# frozen_string_literal: true

require "cgi"
require "digest"

module Linearjeph
  # Shared transport for the LOF namespaces: reads, and writes that carry an Idempotency-Key and retry like GET does.
  # Money in any +*_kobo+ field must be an Integer. :nodoc:
  class LofRest
    BASE = "/api/v1/lof"

    attr_reader :client

    def initialize(client)
      @client = client
    end

    def read(path, query = nil) = @client.get("#{BASE}#{path}", query)

    def raw(path, query = nil) = @client.download("#{BASE}#{path}", query)

    def write(method, path, body, key = nil)
      reject_float_money(body)
      key = key.to_s.empty? ? "lof-#{SecureRandom.hex(16)}" : key.to_s
      retries, backoff = @client.retry_policy
      last = nil
      (retries + 1).times do |attempt|
        sleep wait_for(attempt, last, backoff) if attempt.positive?
        begin
          return @client.request(method, "#{BASE}#{path}", body, nil, { "Idempotency-Key" => key })
        rescue ApiError => e
          last = e
          raise e unless e.status.zero? || e.status == 429 || e.status >= 500
        end
      end
      raise last
    end

    def wait_for(attempt, last, backoff)
      return [last.retry_after, 30].min if last.is_a?(ApiError) && last.retry_after.positive?

      w = backoff * (2**(attempt - 1))
      w + (rand * w / 4)
    end

    def reject_float_money(node)
      case node
      when Hash
        node.each do |k, v|
          raise Lof::Error, "#{k} must be an integer number of kobo" if k.to_s.end_with?("_kobo") && !v.nil? && !v.is_a?(Integer)

          reject_float_money(v)
        end
      when Array then node.each { |v| reject_float_money(v) }
      end
    end

    # A path segment id: letters, digits, dot, dash, underscore.
    def self.id(value, what = "id")
      s = value.to_s
      raise Lof::Error, "#{what} is not valid" unless s.match?(/\A[A-Za-z0-9._-]{1,128}\z/) && s != "." && s != ".."

      CGI.escape(s)
    end
  end

  # Fraud cases opened automatically for review and deny decisions: +lj.lof.cases+.
  class LofCasesApi
    def initialize(rest) = @r = rest

    def list(status: nil, limit: nil, offset: nil)
      raise Lof::Error, "status must be open, assigned or resolved" if status && !%w[open assigned resolved].include?(status.to_s)

      @r.read("/cases", { status: status, limit: limit, offset: offset })
    end

    def get(id) = @r.read("/cases/#{LofRest.id(id, 'case id')}")

    def assign(id, assignee_email, idempotency_key: nil)
      @r.write("POST", "/cases/#{LofRest.id(id, 'case id')}/assign", { "assignee_email" => assignee_email }, idempotency_key)
    end

    def note(id, text, idempotency_key: nil)
      raise Lof::Error, "note text is empty" if text.to_s.strip.empty?

      @r.write("POST", "/cases/#{LofRest.id(id, 'case id')}/notes", { "text" => text }, idempotency_key)
    end

    # resolution: confirmed_fraud (records outcome fraud), false_positive (records legit) or escalated.
    def resolve(id, resolution, note: nil, report_to_consortium: false, category: nil, idempotency_key: nil)
      raise Lof::Error, "resolution must be confirmed_fraud, false_positive or escalated" unless %w[confirmed_fraud false_positive escalated].include?(resolution.to_s)

      body = { "resolution" => resolution.to_s }
      body["note"] = note unless note.nil?
      if report_to_consortium
        body["report_to_consortium"] = true
        body["category"] = category unless category.nil?
      end
      @r.write("POST", "/cases/#{LofRest.id(id, 'case id')}/resolve", body, idempotency_key)
    end
  end

  # Regulatory report drafts for your compliance officer: +lj.lof.reports+. Drafts are labelled DRAFT, identifiers are
  # masked, and nothing is filed for you: submit through your own NFIU goAML account.
  class LofReportsApi
    def initialize(rest) = @r = rest

    def str(case_ids, narrative, idempotency_key: nil)
      raise Lof::Error, "case_ids is empty" if Array(case_ids).empty?

      @r.write("POST", "/reports/str", { "case_ids" => Array(case_ids), "narrative" => narrative }, idempotency_key)
    end

    def ctr(from, to, idempotency_key: nil) = @r.write("POST", "/reports/ctr", { "from" => from, "to" => to }, idempotency_key)

    def list = @r.read("/reports")

    # Raw report body: json, csv or goAML-shaped xml.
    def download(id, format = "json")
      raise Lof::Error, "format must be json, csv or xml" unless %w[json csv xml].include?(format.to_s)

      @r.raw("/reports/#{LofRest.id(id, 'report id')}/download", { format: format })
    end
  end

  # Webhook endpoints: +lj.lof.webhooks+. Deliveries carry +LOF-Signature: t=<unix>,v1=<hmac>+; verify them with verify.
  class LofWebhooksApi
    EVENTS = %w[assessment.decided case.opened case.resolved consortium.hit recon.break posture.red].freeze

    def initialize(rest) = @r = rest

    def list = @r.read("/webhooks")

    # Registers an https endpoint. The whsec_ secret is in the answer once.
    def create(url, events, idempotency_key: nil)
      raise Lof::Error, "webhook url must be https" unless url.to_s.downcase.start_with?("https://")

      Array(events).each { |e| raise Lof::Error, "unknown webhook event #{e}" unless EVENTS.include?(e.to_s) }
      @r.write("POST", "/webhooks", { "url" => url, "events" => Array(events) }, idempotency_key)
    end

    def delete(id) = @r.write("DELETE", "/webhooks/#{LofRest.id(id, 'webhook id')}", nil)

    def test(id) = @r.write("POST", "/webhooks/#{LofRest.id(id, 'webhook id')}/test", nil)

    def deliveries(id) = @r.read("/webhooks/#{LofRest.id(id, 'webhook id')}/deliveries")

    # Verifies a delivery. +signature+ is the LOF-Signature header value, or the whole headers Hash (any case). The
    # timestamp must be within +tolerance_s+ of +now+; use the raw request body, not re-encoded JSON.
    def verify(secret, body, signature, now = Time.now.to_i, tolerance_s = 300) = self.class.verify(secret, body, signature, now, tolerance_s)

    def self.verify(secret, body, signature, now = Time.now.to_i, tolerance_s = 300)
      if signature.respond_to?(:each_pair)
        found = signature.each_pair.find { |k, _| k.to_s.downcase == "lof-signature" }&.last
        found = found.first if found.is_a?(Array)
        signature = found.to_s
      end
      Lof::Crypto.verify_webhook(secret, body, signature.to_s, now, tolerance_s)
    end
  end

  # Your own screening lists (blocklists, staff exclusions): +lj.lof.screen_lists+.
  class LofScreenListsApi
    def initialize(rest) = @r = rest

    def list = @r.read("/screen/lists")

    def create(name, entries, idempotency_key: nil) = @r.write("POST", "/screen/lists", { "name" => name, "entries" => Array(entries) }, idempotency_key)

    def delete(id) = @r.write("DELETE", "/screen/lists/#{LofRest.id(id, 'list id')}", nil)
  end

  # Tokenization vault: +lj.lof.vault+. Keeps raw BVN, NIN, phone, email, address, date of birth, account numbers, ID
  # documents and free text out of your database. Card numbers are refused (they put you in PCI scope): the SDK refuses
  # anything that looks like a card number before it leaves the process. detokenize needs a key with the lof_vault scope.
  class LofVaultApi
    KINDS = %w[bvn nin phone email address dob account id_document free_text].freeze

    def initialize(rest) = @r = rest

    # {token: "lofv_...", masked:, kind:}
    def tokenize(kind, value, idempotency_key: nil)
      raise Lof::Error, "unknown vault kind" unless KINDS.include?(kind.to_s)
      raise Lof::Error, "value is empty or too large" if value.to_s.empty? || value.to_s.bytesize > 65_536
      raise Lof::Error, "card numbers are not stored: use your card processor" if self.class.card_number?(value.to_s)

      @r.write("POST", "/vault/tokenize", { "kind" => kind.to_s, "value" => value.to_s }, idempotency_key)
    end

    # Returns the raw value. Every call is audited with +reason+.
    def detokenize(token, reason, idempotency_key: nil)
      check_token!(token)
      raise Lof::Error, "a reason is required" if reason.to_s.strip.empty?

      @r.write("POST", "/vault/detokenize", { "token" => token, "reason" => reason }, idempotency_key)
    end

    # Crypto-erases the value behind +token+.
    def delete(token)
      check_token!(token)
      @r.write("DELETE", "/vault/#{CGI.escape(token)}", nil)
    end

    def stats = @r.read("/vault/stats")

    # Re-wraps the data key under the current master key (owner, step-up).
    def rotate = @r.write("POST", "/vault/rotate", nil)

    # True when +value+ is 13 to 19 digits (spaces and dashes allowed) that pass the Luhn check.
    def self.card_number?(value)
      d = value.to_s.gsub(/[\s-]/, "")
      return false unless d.match?(/\A\d{13,19}\z/)

      sum = d.reverse.chars.each_with_index.sum do |c, i|
        n = c.to_i
        i.odd? ? (n * 2).then { |x| x > 9 ? x - 9 : x } : n
      end
      (sum % 10).zero?
    end

    private

    def check_token!(token)
      raise Lof::Error, "token is not a lofv_ token" unless token.to_s.match?(/\Alofv_[A-Za-z0-9]{10,64}\z/)
    end
  end

  # Tamper-evident audit log: +lj.lof.audit+. Each event is chained to the one before it:
  # hash = hex(SHA-256(prev_hash + "\n" + canonical_json({seq, at, actor, action, target, data}))); genesis prev_hash is 64
  # zeros. verify_chain recomputes that locally, so you do not have to trust the server's own verify.
  class LofAuditApi
    GENESIS = ("0" * 64).freeze

    def initialize(rest) = @r = rest

    # data must hold Integers, Strings, booleans, Arrays and Hashes (no Floats: canonical JSON). {seq, hash, prev_hash}
    def append(actor, action, target, data = {}, at: nil, idempotency_key: nil)
      Lof::Canonical.encode(data)
      body = { "actor" => actor, "action" => action, "target" => target, "data" => data }
      body["at"] = at if at
      @r.write("POST", "/audit/events", body, idempotency_key)
    end

    def list(from_seq: nil, limit: nil) = @r.read("/audit/events", { from_seq: from_seq, limit: limit })

    # The server's own chain check: {ok, head_seq, head_hash, first_bad_seq}.
    def verify = @r.read("/audit/verify")

    # JSON lines, one event per line, from +from_seq+. Feed it to verify_chain.
    def export(from_seq: nil) = @r.raw("/audit/export", { from_seq: from_seq })

    def verify_chain(events, expected_head: nil) = self.class.verify_chain(events, expected_head: expected_head)

    # Recomputes the chain locally. +events+ is an Array of event Hashes, or the JSON lines / JSON array text of export.
    # Checks, for every event: contiguous seq, prev_hash is the previous hash (64 zeros when seq is 1), and the hash
    # matches. +expected_head+ (for example the anchor hash from the daily email) must equal the last hash when given.
    # Returns {ok:, head_seq:, head_hash:, first_bad_seq:}.
    def self.verify_chain(events, expected_head: nil)
      events = parse(events) if events.is_a?(String)
      prev = nil
      prev_seq = nil
      head_seq = nil
      events.each do |raw|
        e = raw.transform_keys(&:to_s)
        seq = e["seq"]
        unless seq.is_a?(Integer) && e["hash"].is_a?(String) && e["prev_hash"].is_a?(String)
          return bad(prev_seq ? prev_seq + 1 : (seq.is_a?(Integer) ? seq : 0), head_seq, prev)
        end

        start_ok = prev.nil? ? (seq != 1 || e["prev_hash"] == GENESIS) : (seq == prev_seq + 1 && e["prev_hash"] == prev)
        begin
          want = hash_event(e["prev_hash"], e)
        rescue Lof::Error
          return bad(seq, head_seq, prev)
        end
        return bad(seq, head_seq, prev) if !start_ok || !Lof::Secure.equal?(want, e["hash"].downcase)

        prev = e["hash"]
        prev_seq = seq
        head_seq = seq
      end
      return { ok: false, head_seq: head_seq, head_hash: prev, first_bad_seq: head_seq } if expected_head && (prev.nil? || !Lof::Secure.equal?(expected_head.to_s.downcase, prev.downcase))

      { ok: true, head_seq: head_seq, head_hash: prev, first_bad_seq: nil }
    end

    # Hash of one event given the previous hash (what the server computes).
    def self.hash_event(prev_hash, event)
      e = event.transform_keys(&:to_s)
      Digest::SHA256.hexdigest("#{prev_hash}\n#{Lof::Canonical.encode({ 'seq' => e['seq'], 'at' => e['at'], 'actor' => e['actor'], 'action' => e['action'], 'target' => e['target'], 'data' => e['data'] || {} })}")
    end

    def self.parse(text)
      t = text.strip
      return [] if t.empty?

      rows = t.start_with?("[") ? JSON.parse(t, max_nesting: 64) : t.lines.map(&:strip).reject(&:empty?).map { |l| JSON.parse(l, max_nesting: 64) }
      rows.map { |r| r.is_a?(Hash) ? r : {} }
    rescue JSON::ParserError
      [{}]
    end

    def self.bad(seq, head_seq, head) = { ok: false, head_seq: head_seq, head_hash: head, first_bad_seq: seq }

    private_class_method :parse, :bad
  end

  # Custom rules (JSONLogic subset: var, ==, !=, >, >=, <, <=, and, or, !, in, between): +lj.lof.rules+. A rule can only
  # raise a decision, never lower it.
  class LofRulesApi
    def initialize(rest) = @r = rest

    def list = @r.read("/rules")

    def create(rule, idempotency_key: nil) = @r.write("POST", "/rules", rule, idempotency_key)

    def update(id, rule, idempotency_key: nil) = @r.write("PUT", "/rules/#{LofRest.id(id, 'rule id')}", rule, idempotency_key)

    def delete(id) = @r.write("DELETE", "/rules/#{LofRest.id(id, 'rule id')}", nil)

    # Previews a rule against a sample assess request without saving anything.
    def test(rule, request) = @r.write("POST", "/rules/test", { "rule" => rule, "request" => request })
  end

  # Bot, AI-agent and rotation defense: +lj.lof.bot+. Server side only.
  class LofBotApi
    def initialize(rest) = @r = rest

    # {bot_score 0-100, verdict: human|likely_human|suspicious|bot|ai_agent|verified_bot, reasons}
    def classify(request) = @r.write("POST", "/bot/classify", request, nil)

    # Verifies a lofc_ pass token sent by the browser: single use, bound to the client.
    def verify(token, ip: nil, user_agent: nil)
      raise Lof::Error, "token is not a lofc_ pass token" unless token.to_s.match?(/\Alofc_[A-Za-z0-9_.\-]{10,2048}\z/)

      @r.write("POST", "/bot/verify", { "token" => token, "ip" => ip, "user_agent" => user_agent }.compact)
    end
  end

  # Per-endpoint firewall plumbing: +lj.lof.net+.
  class LofNetApi
    def initialize(rest) = @r = rest

    # Request-level events from your guards: [{ip, path, status, ua, at}], at most 500 per call.
    def events(events)
      raise Lof::Error, "send 1 to 500 events per batch" if events.empty? || events.size > 500

      @r.write("POST", "/net/events", { "events" => events })
    end

    # Creates the bundle signing key. The lofbk_ key is in the answer once: store it as a secret.
    def bundle_key = @r.write("POST", "/net/bundle-key", nil)

    def blocks = @r.read("/net/blocks")

    def lookup(ips)
      raise Lof::Error, "look up 1 to 100 IPs per call" if ips.empty? || ips.size > 100

      @r.write("POST", "/net/lookup", { "ips" => ips })
    end
  end

  # LLM firewall for your own AI features: +lj.lof.ai+.
  class LofAiApi
    def initialize(rest) = @r = rest

    # direction input or output: {verdict: allow|flag|block, score, findings}
    def inspect_text(direction, text, context: nil)
      raise Lof::Error, "direction must be input or output" unless %w[input output].include?(direction.to_s)

      @r.write("POST", "/ai/inspect", { "direction" => direction.to_s, "text" => text, "context" => context }.compact)
    end

    # Decides whether an agent may call a tool with these arguments.
    def tool_guard(tool, args, user_ref, policy: nil)
      @r.write("POST", "/ai/tool-guard", { "tool" => tool, "args" => args, "user_ref" => user_ref, "policy" => policy }.compact)
    end
  end
end
