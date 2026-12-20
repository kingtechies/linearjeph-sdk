# frozen_string_literal: true

module Linearjeph
  # An order that needs a team approval before the LJ Card is charged (HTTP 202 {"status": "approval_pending"}).
  ApprovalPending = Struct.new(:approval, :body) do
    def status = "approval_pending"
  end

  # cards: read your LJ Cards. The API key needs the `cards` scope. Read only: creating, funding, closing, revealing and
  # sharing cards happens in the dashboard and is deliberately not offered here.
  #
  #   lj.cards.list["results"].each { |card| puts "#{card['number_masked']} #{card['balance']}" }
  class CardsApi
    BASE = "/api/v1/cards"

    def initialize(client)
      @c = client
    end

    # Cards your organization can spend from, always as {"results" => [...]}.
    def list
      r = @c.get(BASE)
      r.key?("data") && !r.key?("results") ? { "results" => r["data"] } : r
    end

    # One card: masked number, last4, exp, status, balance, currency, limits, monthly_spent.
    def get(id) = @c.get("#{BASE}/#{card_id(id)}")

    # A card's transactions.
    def transactions(id, limit: nil, offset: nil) = @c.get("#{BASE}/#{card_id(id)}/transactions", { limit: limit, offset: offset })

    # POSTs an order to +path+ paying with an LJ Card (+pay_with_card+). Returns the decoded answer, or an ApprovalPending
    # when the order needs a team approval first (HTTP 202).
    def pay(path, body = {}, card_id: nil)
      merged = (body || {}).merge("pay_with" => "ljcard")
      merged["ljcard_id"] = card_id unless card_id.nil? || card_id.to_s.empty?
      res = @c.request("POST", path, merged)
      return ApprovalPending.new(res["approval"], res) if @c.last_status == 202 || res["status"] == "approval_pending"

      res
    end

    private

    def card_id(id)
      s = id.to_s
      raise ArgumentError, "card id is not valid" unless s.match?(/\A[A-Za-z0-9._-]+\z/)

      s
    end
  end
end
