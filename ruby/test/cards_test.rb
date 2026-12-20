# frozen_string_literal: true

require_relative "products_test"

class CardsTest < Minitest::Test
  FAKE_KEY = ProductsTest::FAKE_KEY
  BASE = "/api/v1/cards"
  CARD = { "id" => 7, "last4" => "6610", "balance" => "42.00", "currency" => "USD" }.freeze

  def setup
    @srv = ProductsServer.new
  end

  def teardown
    @srv.stop
  end

  def lj
    Linearjeph::Client.new(api_key: FAKE_KEY, base_url: @srv.base_url, backoff: 0.001, poll_interval: 0.01)
  end

  def test_list_wraps_bare_list_and_keeps_results
    @srv.script("GET #{BASE}" => [[200, [CARD]], [200, { "results" => [CARD] }]])
    c = lj
    assert_equal({ "results" => [CARD] }, c.cards.list)
    assert_equal 7, c.cards.list["results"][0]["id"]
    assert_equal "Bearer #{FAKE_KEY}", @srv.requests.first.headers["authorization"]
  end

  def test_get_transactions_and_bad_id
    @srv.script("GET #{BASE}/7" => [[200, CARD]], "GET #{BASE}/7/transactions" => [[200, { "results" => [{ "id" => 1 }] }]])
    c = lj
    assert_equal "6610", c.cards.get(7)["last4"]
    assert_equal 1, c.cards.transactions(7, limit: 5, offset: 10)["results"][0]["id"]
    assert_equal "GET #{BASE}/7/transactions?limit=5&offset=10", "#{@srv.requests.last.method} #{@srv.requests.last.uri}"
    assert_raises(ArgumentError) { c.cards.get("../x") }
  end

  def test_no_write_methods
    %i[create fund close reveal topup claim members].each { |m| refute_respond_to lj.cards, m }
  end

  def test_pay_fields_and_approval_pending
    @srv.script("POST /api/v1/x/order" => [[201, { "id" => 9, "status" => "paid" }]],
                "POST /api/v1/x/approve" => [[202, { "status" => "approval_pending", "approval" => 31 }]])
    c = lj
    assert_equal({ "id" => 9, "status" => "paid" }, c.cards.pay("/api/v1/x/order", { "sku" => "s" }, card_id: 7))
    assert_equal({ "sku" => "s", "pay_with" => "ljcard", "ljcard_id" => 7 }, @srv.requests.first.body)
    pending = c.cards.pay("/api/v1/x/approve", {}, card_id: 7)
    assert_kind_of Linearjeph::ApprovalPending, pending
    assert_equal 31, pending.approval
    assert_equal "approval_pending", pending.status
  end

  def test_error_shape
    @srv.script("GET #{BASE}" => [[403, { "error" => { "code" => "scope_denied", "message" => "Key lacks scope cards." } }]])
    e = assert_raises(Linearjeph::ApiError) { lj.cards.list }
    assert_equal [403, "scope_denied"], [e.status, e.code]
  end
end
