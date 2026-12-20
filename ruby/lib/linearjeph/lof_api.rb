# frozen_string_literal: true

require "securerandom"
require "cgi"

module Linearjeph
  # lof: the LOF (Layers of Fintech) API. The API key needs the +lof+ scope and the organization an active LOF
  # subscription. Server side only: never ship an +ljk_+ key in a browser or mobile app. Tokenise identifiers first
  # (Lof.tokenize) so raw BVN, NIN, phone, email and account numbers never leave your system.
  #
  #   res = lj.lof.assess("event" => "transfer", "event_id" => "evt-123", "amount_kobo" => 250_000,
  #                       "identifiers" => [{ "kind" => "bvn", "token" => Linearjeph::Lof.tokenize("bvn", bvn) }])
  #   res["decision"]   # allow | step_up | review | deny
  #
  # Reads retry 429, 5xx and network errors. Writes carry an Idempotency-Key and are retried the same way, because the
  # key makes a repeat safe. Every write takes an optional +idempotency_key:+.
  class LofApi
    BASE = "/api/v1/lof"
    OUTCOMES = %w[fraud legit chargeback mule].freeze

    attr_reader :cases, :reports, :webhooks, :screen_lists, :vault, :audit, :rules, :bot, :net, :ai

    def initialize(client)
      @c = client
      @rest = LofRest.new(client)
      @cases = LofCasesApi.new(@rest)
      @reports = LofReportsApi.new(@rest)
      @webhooks = LofWebhooksApi.new(@rest)
      @screen_lists = LofScreenListsApi.new(@rest)
      @vault = LofVaultApi.new(@rest)
      @audit = LofAuditApi.new(@rest)
      @rules = LofRulesApi.new(@rest)
      @bot = LofBotApi.new(@rest)
      @net = LofNetApi.new(@rest)
      @ai = LofAiApi.new(@rest)
    end

    # The underlying product client (the guards use it for short-timeout calls). :nodoc:
    def client = @c

    # Screens a name against sanctions lists (OFAC SDN, UN consolidated) and your own lists: {matches: [...], lists}.
    # threshold is 0-100 (server default 85).
    def screen(name, kind: "person", dob: nil, country: nil, threshold: nil, idempotency_key: nil)
      raise Lof::Error, "screen needs a name and a kind of person or entity" if name.to_s.strip.empty? || !%w[person entity].include?(kind.to_s)
      raise Lof::Error, "threshold must be 0 to 100" if threshold && !threshold.to_i.between?(0, 100)

      body = { "name" => name, "kind" => kind.to_s, "dob" => dob, "country" => country, "threshold" => threshold }.compact
      write("POST", "/screen", body, idempotency_key)
    end

    # Screening list versions and counts.
    def screen_status = @c.get("#{BASE}/screen/status")

    # {subscribed, tier, interval, current_period_end}
    def status = @c.get("#{BASE}/status")

    # Dashboard summary: decisions, top reasons, the ten layers, posture, reconciliation, network.
    def overview = @c.get("#{BASE}/overview")

    # Scores one event: {assessment_id, decision, score, layers, reasons, consortium, limits, algorithm}. The request
    # needs "event" and should carry a unique "event_id" (it is the Idempotency-Key unless +idempotency_key+ is given).
    # Amounts are integer kobo.
    def assess(request = nil, idempotency_key: nil, **fields)
      request = body_of(request, fields)
      eid = request["event_id"] || request[:event_id]
      write("POST", "/assess", request, idempotency_key || (eid.is_a?(String) ? eid : nil))
    end

    # Feeds the real result back for calibration: fraud, legit, chargeback or mule.
    def outcome(assessment_id, outcome, idempotency_key: nil)
      raise Lof::Error, "outcome must be fraud, legit, chargeback or mule" unless OUTCOMES.include?(outcome.to_s)

      write("POST", "/assessments/#{id(assessment_id)}/outcome", { "outcome" => outcome.to_s }, idempotency_key)
    end

    # Past assessments, filtered by decision and event; limit and offset are skipped when nil.
    def assessments(decision: nil, event: nil, limit: nil, offset: nil)
      @c.get("#{BASE}/assessments", { decision: decision, event: event, limit: limit, offset: offset })
    end

    # Looks identifiers (tokens, {"kind", "token"}) and raw IPs up in the consortium: {hits: [...]}.
    def check(identifiers = [], ips = [], idempotency_key: nil)
      write("POST", "/consortium/check", { "identifiers" => identifiers.to_a, "ips" => ips.to_a }, idempotency_key)
    end

    # Files a consortium report (kind, token or ip, category, description, evidence_refs, occurred_at). It stays
    # pending until LOF staff review it.
    def report(report = nil, idempotency_key: nil, **fields)
      write("POST", "/consortium/reports", body_of(report, fields), idempotency_key)
    end

    # Your organization's own consortium reports with status. (+reports+ is the report-drafts namespace.)
    def consortium_reports = @c.get("#{BASE}/consortium/reports")

    def policy_get = @c.get("#{BASE}/policy")

    # Replaces the policy (deny, review, step_up, step_up_events, consortium_identity_action, ...).
    def policy_put(policy = nil, idempotency_key: nil, **fields)
      write("PUT", "/policy", body_of(policy, fields), idempotency_key)
    end

    # Sends a lof.manifest/1 manifest (never source code) and returns the scored run.
    def posture(manifest = nil, idempotency_key: nil, **fields)
      write("POST", "/posture", body_of(manifest, fields), idempotency_key)
    end

    # The latest posture run.
    def posture_latest = @c.get("#{BASE}/posture")

    # Reconciles a day: {as_of, accounts: [{ref, kind, balance_kobo}], bank_balance_kobo, tolerance_kobo}, all integer
    # kobo. Answer: {id, status: balanced|break, difference_kobo, explain}.
    def ledger_snapshot(snapshot = nil, idempotency_key: nil, **fields)
      write("POST", "/ledger/snapshots", body_of(snapshot, fields), idempotency_key)
    end

    # Records a sweep: {from_ref, to_ref, amount_kobo, at, reference}.
    def sweep(sweep = nil, idempotency_key: nil, **fields)
      write("POST", "/ledger/sweeps", body_of(sweep, fields), idempotency_key)
    end

    # Last snapshots, sweeps and the current status.
    def ledger = @c.get("#{BASE}/ledger")

    private

    # Lets callers pass a Hash or bare keywords: lof.sweep("amount_kobo" => 5) works either way.
    def body_of(given, fields)
      given.nil? ? fields : given
    end

    def write(method, path, body, key) = @rest.write(method, path, body, key)

    # Money is integer kobo: a Float in any *_kobo field is a bug and is refused before it leaves the process.
    def reject_float_money(node)
      case node
      when Hash
        node.each do |k, v|
          if k.to_s.end_with?("_kobo") && !v.nil? && !v.is_a?(Integer)
            raise Lof::Error, "#{k} must be an integer number of kobo"
          end

          reject_float_money(v)
        end
      when Array
        node.each { |v| reject_float_money(v) }
      end
    end

    def id(value)
      s = value.to_s
      raise Lof::Error, "assessment id is not valid" unless s.match?(/\A[A-Za-z0-9._-]+\z/)

      CGI.escape(s)
    end
  end
end
