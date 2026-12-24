# frozen_string_literal: true

require "date"
require "json"
require "securerandom"

module Linearjeph
  module Prophecy
    # The key table of the oracle helpers: one entry per tool. A tool added on the server later works through
    # Client#oracle without any change here.
    ORACLE_TOOLS = {
      start: %w[ask topics explain_report glossary vision brief connect seer],
      quantum: %w[futures choose search cycles circuit links similar_days mind learn entangle],
      physics: %w[momentum waves cooling aftershocks tipping futures spread gravity flow equilibrium entropy magnet],
      patterns: %w[find relations sequences baskets anomaly sky_test my_report],
      learn: %w[segments predict drivers next_best payments_watch],
      craft: %w[geomancy ifa dream wheel elements spellbook colours_herbs_stones traditions practice compare love space],
      faith: %w[scripture discern calendar stewardship prayer_and_reflection ethics_check],
      sky: %w[business_chart forecast timing partners vedic chinese tonight events patterns lots returns progressions profections fixed_stars horary electional relationship vedic_deep bazi nine_star_ki relocation],
      almanac: %w[today planetary_hours moon_plan ritual],
      cards: %w[tarot iching runes numerology name_compare intuition],
      mind: %w[message customer pricing churn journey founder_bias negotiation interests],
      seo: %w[page keywords topical_map ai_answers brief decay opportunity schema],
      decide: %w[choice simulate premortem price_change runway experiment priorities council forecast commit review],
      machines: %w[fleet failure maintenance sensor oee yield robotics unit_cost supply warranty rollout],
      industry: %w[playbook life_stage risks metrics unit_economics],
    }.freeze

    # A result in everyday words.
    OraclePlain = Struct.new(:what, :means, :next, :trust, :words, keyword_init: true)

    # What every oracle tool returns. plain is nil when the server sends none; raw is the whole answer, including fields
    # added after this release. sections, actions and sources are hashes with string keys.
    OracleResult = Struct.new(:tool, :title, :basis, :note, :version, :plain, :summary, :sections, :actions, :sources,
                              :confidence, :limits, :data, :raw, keyword_init: true) do
      def self.from(raw)
        plain = raw["plain"]
        plain = if plain.is_a?(Hash)
                  OraclePlain.new(what: plain["what"].to_s, means: plain["means"].to_s, next: plain["next"].to_s,
                                  trust: plain["trust"].to_s, words: Array(plain["words"]))
                end
        text = %w[tool title basis note version summary confidence].to_h { |k| [k.to_sym, raw[k].to_s] }
        lists = %w[sections actions sources limits].to_h { |k| [k.to_sym, Array(raw[k])] }
        new(**text, **lists, plain: plain, data: raw["data"].is_a?(Hash) ? raw["data"] : {}, raw: raw)
      end

      def to_h = raw
    end

    # The tools of one family, for example client.decide.choice({ options: [...] }).
    class OracleGroup
      def initialize(client, prefix)
        @client = client
        @prefix = prefix
      end

      def self.build(prefix, names)
        Class.new(self) do
          names.each do |n|
            define_method(n) { |input = {}, save: false| @client.oracle("#{@prefix}.#{n}", input, save: save) }
          end
        end
      end
    end

    # Oracle calls of Client (secret key, server side only).
    module Oracle
      TOOLS_PATH = "/api/v1/prophecy/oracle/tools"

      ORACLE_TOOLS.each do |prefix, names|
        group = OracleGroup.build(prefix, names)
        define_method(prefix) { group.new(self, prefix) }
      end

      # Run any oracle tool. input is a Hash; Date, Time and DateTime values are converted for you.
      def oracle(tool, input = {}, save: false, idempotency_key: nil)
        raise Error, "secret_key is required for this call (server side only)" if @secret_key.empty?

        body = { "tool" => tool.to_s, "input" => wire(input || {}) }
        body["save"] = true if save
        key = save ? idempotency(idempotency_key) : nil # only a saved call is a write
        OracleResult.from(oracle_call("POST", "/api/v1/prophecy/sdk/oracle", body, true, key))
      end

      # A question in everyday words. The answer suggests the tools to use, or asks what you mean.
      # Give a question, or topic: (a key from start.topics).
      def ask(question = nil, traditions = nil, topic: nil, save: false, idempotency_key: nil)
        input = { "question" => question, "topic" => topic }.compact
        input["traditions"] = Array(traditions) unless Array(traditions).empty?
        oracle("start.ask", input, save: save, idempotency_key: idempotency_key)
      end

      # The decision log: {"decisions" => [...], "max" => 500}. status: open, due, reviewed or dropped.
      def decisions(status = nil)
        decision_call("GET", status ? "?status=#{URI.encode_www_form_component(status)}" : "", nil)
      end

      # Save a forecast to check later: {"decision", "result"}. Fields: title, metric, low, likely, high and optionally
      # baseline, review_on (a day), probability (0-1), kill_value, note. A random Idempotency-Key is reused on retries;
      # pass your own to make your repeats safe too.
      def create_decision(decision, idempotency_key: nil)
        decision_call("POST", "", decision, idempotency(idempotency_key))
      end

      # changes: actual, status (open, dropped, reviewed), review_on, note. Returns {"decision"}.
      def update_decision(id, changes)
        raise Error, "decision id must be a positive whole number" unless id.is_a?(Integer) && id.positive?

        decision_call("PATCH", "/#{id}", changes)
      end

      # The public tool catalogue: {"version", "groups", "tools"}.
      def oracle_tools = oracle_call("GET", TOOLS_PATH, nil, false)

      private

      def decision_call(method, suffix, fields, key = nil)
        raise Error, "secret_key is required for this call (server side only)" if @secret_key.empty?

        if fields
          fields = fields.to_h { |k, v| [k.to_s, v] }
          day = fields["review_on"]
          fields["review_on"] = day.strftime("%Y-%m-%d") if day.respond_to?(:strftime) # a day, not a date and time
          fields = wire(fields)
        end
        oracle_call(method, "/api/v1/prophecy/sdk/decisions#{suffix}", fields, true, key)
      end

      def idempotency(own)
        return SecureRandom.uuid if own.nil?
        raise Error, "idempotency_key must be 1 to 200 printable characters without spaces" unless own.to_s.match?(/\A[!-~]{1,200}\z/)

        own.to_s
      end

      def oracle_call(method, path, body, secret, key = nil)
        _, resp = request(method, path, body, secret, oracle: true, key: key)
        data = JSON.parse(resp.to_s)
        raise Error, "invalid response from the server" unless data.is_a?(Hash)

        data
      rescue JSON::ParserError
        raise Error, "invalid response from the server"
      rescue JSON::GeneratorError # its message can quote a value from the input
        raise Error, "input cannot be encoded as JSON"
      end

      def wire(value)
        case value
        when Hash then value.to_h { |k, v| [k.to_s, wire(v)] }
        when Array then value.map { |v| wire(v) }
        when DateTime, Time then value.strftime("%Y-%m-%dT%H:%M:%S%:z")
        when Date then value.strftime("%Y-%m-%d")
        else value
        end
      end

      # Only the server's own message is shown: a raw error body could repeat the input.
      def oracle_error(status, body, retry_after)
        data = begin
          JSON.parse(body.to_s)
        rescue JSON::ParserError
          nil
        end
        data = {} unless data.is_a?(Hash)
        err = data["error"]
        code, message = err.is_a?(Hash) ? [err["code"], err["message"]] : [nil, err]
        message ||= data["message"] || data["detail"]
        Error.new(["HTTP #{status}", message].compact.join(": "), status, retry_after, code.to_s)
      end
    end
  end
end
