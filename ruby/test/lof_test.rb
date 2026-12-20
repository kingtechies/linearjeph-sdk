# frozen_string_literal: true

require_relative "products_test"

class LofTest < Minitest::Test
  FAKE_KEY = ProductsTest::FAKE_KEY
  BASE = "/api/v1/lof"
  VEC = JSON.parse(File.read(File.join(__dir__, "lof_vectors.json")))
  Lof = Linearjeph::Lof

  def setup
    @srv = ProductsServer.new
  end

  def teardown
    @srv.stop
  end

  def lj(**o)
    Linearjeph::Client.new(**{ api_key: FAKE_KEY, base_url: @srv.base_url, backoff: 0.001, poll_interval: 0.01 }.merge(o))
  end

  def test_vectors_version
    assert_equal "lof-vectors/1", VEC["version"]
  end

  def test_tokenize_vectors
    VEC["tokenize"].each do |c|
      assert_equal c["normalized"], Lof.normalize(c["kind"], c["value"]), c.inspect
      assert_equal c["token"], Lof.tokenize(c["kind"], c["value"]), c.inspect
    end
  end

  def test_tokenize_invalid_vectors
    VEC["tokenize_invalid"].each do |c|
      assert_raises(Lof::Error, c.inspect) { Lof.tokenize(c["kind"], c["value"]) }
    end
    assert_raises(Lof::Error) { Lof.tokenize("passport", "x") }
    assert_raises(Lof::Error) { Lof.tokenize("device", "a" * 257) }
    assert_raises(Lof::Error) { Lof.tokenize("email", "a@b@c.ng") }
    assert_raises(Lof::Error) { Lof.tokenize("email", "+x@example.ng") }
  end

  def test_mask_vectors
    VEC["mask"].each { |c| assert_equal c["masked"], Lof.mask(c["kind"], c["value"]), c.inspect }
    assert_raises(Lof::Error) { Lof.mask("ip", "1.2.3.4") }
    assert_raises(Lof::Error) { Lof.mask("bvn", "12") }
  end

  def test_money_vectors
    VEC["money_parse"].each { |c| assert_equal c["kobo"], Lof::Money.parse(c["input"]), c.inspect }
    VEC["money_parse_invalid"].each { |s| assert_raises(Lof::Error, s.inspect) { Lof::Money.parse(s) } }
    VEC["money_format"].each { |c| assert_equal c["text"], Lof::Money.format(c["kobo"]), c.inspect }
    VEC["allocate"].each { |c| assert_equal c["parts"], Lof::Money.allocate(c["total"], c["ratios"]), c.inspect }
    VEC["fee_bps"].each { |c| assert_equal c["fee_kobo"], Lof::Money.fee_bps(c["amount_kobo"], c["bps"]), c.inspect }
  end

  def test_money_checked_and_no_floats
    max = (2**63) - 1
    assert_raises(Lof::OverflowError) { Lof::Money.add(max, 1) }
    assert_raises(Lof::OverflowError) { Lof::Money.sub(-(2**63), 1) }
    assert_equal(-2, Lof::Money.add(5, -7))
    assert_equal(-2, Lof::Money.sub(5, 7))
    assert_raises(Lof::OverflowError) { Lof::Money.fee_bps(max, 20_000) }
    assert_raises(Lof::Error) { Lof::Money.fee_bps(-1, 10) }
    assert_raises(Lof::Error) { Lof::Money.add(1.5, 1) }
    assert_raises(Lof::Error) { Lof::Money.format(12.5) }
    assert_raises(Lof::Error) { Lof::Money.fee_bps(100.0, 10) }
    assert_raises(Lof::Error) { Lof::Money.parse(12.5) }
    assert_raises(Lof::Error) { Lof::Money.allocate(10, [1.5, 2]) }
    assert_equal "-92233720368547758.08", Lof::Money.format(-(2**63))
    assert_equal [-34, -33, -33], Lof::Money.allocate(-100, [1, 1, 1])
    [[], [0, 0], [-1, 2]].each { |bad| assert_raises(Lof::Error) { Lof::Money.allocate(10, bad) } }
    assert_equal 999_999_999_999_999_999, Lof::Money.parse("9999999999999999.99")
    assert_equal max, Lof::Money.allocate(max, [max, max]).sum
  end

  def test_nuban_vectors
    VEC["nuban"].each { |c| assert_equal c["valid"], Lof::Nuban.valid?(c["bank_code"], c["account"]), c.inspect }
    assert_equal 5, Lof::Nuban.check_digit("058", "012345678")
    assert_raises(Lof::Error) { Lof::Nuban.check_digit("58", "012345678") }
    assert_raises(Lof::Error) { Lof::Nuban.check_digit("058", "1234") }
  end

  def test_webhook_vectors
    w = VEC["webhook"]
    v = ->(body, now, secret = w["secret"]) { Lof::Crypto.verify_webhook(secret, body, w["header"], now, w["tolerance_s"]) }
    assert_equal w["valid"], v.call(w["body"], w["now"])
    refute v.call(w["tampered_body"], w["now"])
    refute v.call(w["body"], w["expired_now"])
    refute v.call(w["body"], w["now"], "other")
    assert Lof::Crypto.verify_webhook(w["secret"], w["body"], w["header"], w["now"])
    ["", "t=1", "v1=abcd", "t=x,v1=00", "garbage"].each do |h|
      refute Lof::Crypto.verify_webhook(w["secret"], w["body"], h, w["now"]), h
    end
  end

  def test_pin
    h = Lof::Crypto.hash_pin("482913")
    parts = h.split("$")
    assert_equal %w[scrypt 32768 8 1], parts[0, 4]
    assert Lof::Crypto.verify_pin("482913", h)
    refute Lof::Crypto.verify_pin("482914", h)
    refute_equal h, Lof::Crypto.hash_pin("482913")
    ["", "scrypt$1$2", "bcrypt$32768$8$1$AA==$AA==", "scrypt$x$8$1$AA==$AA==", "scrypt$32768$8$1$!!$AA=="].each do |bad|
      refute Lof::Crypto.verify_pin("482913", bad), bad
    end
    # a hash from the Go SDK (own RFC 7914 scrypt) for salt 00..0f verifies here
    assert Lof::Crypto.verify_pin("482913", "scrypt$32768$8$1$AAECAwQFBgcICQoLDA0ODw==$nVLvyZ/xcAN+KOEMCAg5u24AE/jSn9gzcXDiYRs0mi8=")
  end

  def test_seal_open
    key = "\x07".b * 32
    s = Lof::Crypto.seal(key, "bvn:22212345678", "user-1")
    assert_match(/\Alofe1\.[A-Za-z0-9+\/]+=*\.[A-Za-z0-9+\/]+=*\z/, s)
    assert_equal "bvn:22212345678", Lof::Crypto.open(key, s, "user-1")
    assert_raises(Lof::Error) { Lof::Crypto.open(key, s, "user-2") }
    assert_raises(Lof::Error) { Lof::Crypto.open("\x08".b * 32, s, "user-1") }
    assert_raises(Lof::Error) { Lof::Crypto.open(key, s[0..-5]) }
    assert_raises(Lof::Error) { Lof::Crypto.open(key, "nope") }
    assert_raises(Lof::Error) { Lof::Crypto.seal("short", "x") }
    refute_equal Lof::Crypto.seal(key, "x"), Lof::Crypto.seal(key, "x")
    # sealed by PHP openssl_encrypt: key 32 x 0x07, nonce 00..0b, aad "ctx"
    assert_equal "hello lof", Lof::Crypto.open(key, "lofe1.AAECAwQFBgcICQoL.cOSFHHIptSYRaui4tw45KlSpQMuQU7aSHw==", "ctx")
  end

  def test_routes_keys_and_bodies
    @srv.script({})
    c = lj
    c.lof.status
    c.lof.overview
    c.lof.assess("event" => "transfer", "event_id" => "evt-1", "amount_kobo" => 250_000)
    c.lof.outcome("asm_1", "fraud")
    c.lof.assessments(decision: "deny", event: "login", limit: 10, offset: 20)
    c.lof.check([{ "kind" => "bvn", "token" => "lofh1_x" }], ["102.89.33.7"])
    c.lof.report("kind" => "bvn", "token" => "lofh1_x", "category" => "mule")
    c.lof.consortium_reports
    c.lof.policy_get
    c.lof.policy_put("deny" => 900)
    c.lof.posture("schema" => "lof.manifest/1")
    c.lof.posture_latest
    c.lof.ledger_snapshot("as_of" => "2026-12-20", "bank_balance_kobo" => 100)
    c.lof.sweep("from_ref" => "a", "to_ref" => "b", "amount_kobo" => 5)
    c.lof.ledger
    rq = @srv.requests
    assert_equal [
      "GET #{BASE}/status", "GET #{BASE}/overview", "POST #{BASE}/assess", "POST #{BASE}/assessments/asm_1/outcome",
      "GET #{BASE}/assessments?decision=deny&event=login&limit=10&offset=20", "POST #{BASE}/consortium/check",
      "POST #{BASE}/consortium/reports", "GET #{BASE}/consortium/reports", "GET #{BASE}/policy", "PUT #{BASE}/policy",
      "POST #{BASE}/posture", "GET #{BASE}/posture", "POST #{BASE}/ledger/snapshots", "POST #{BASE}/ledger/sweeps", "GET #{BASE}/ledger"
    ], rq.map { |r| "#{r.method} #{r.uri}" }
    assert_equal "Bearer #{FAKE_KEY}", rq[0].headers["authorization"]
    assert_equal "evt-1", rq[2].headers["idempotency-key"]
    assert_equal 250_000, rq[2].body["amount_kobo"]
    assert_equal({ "identifiers" => [{ "kind" => "bvn", "token" => "lofh1_x" }], "ips" => ["102.89.33.7"] }, rq[5].body)
    write_keys = [3, 5, 6, 9, 10, 12, 13].map { |i| rq[i].headers["idempotency-key"] }
    refute_includes write_keys, nil
    assert_equal write_keys.size, write_keys.uniq.size
    assert_nil rq[0].headers["idempotency-key"]
    assert_nil rq[14].headers["idempotency-key"]
  end

  def test_write_retries_with_same_key
    busy = [503, { "error" => { "code" => "busy", "message" => "x" } }]
    @srv.script("POST #{BASE}/assess" => [busy, busy, [200, { "assessment_id" => "asm_1", "decision" => "allow" }]])
    res = lj.lof.assess("event" => "login", "event_id" => "e-9")
    assert_equal "allow", res["decision"]
    rq = @srv.requests
    assert_equal 3, rq.size
    assert_equal ["e-9"], rq.map { |r| r.headers["idempotency-key"] }.uniq
  end

  def test_client_errors_are_not_retried_and_server_errors_give_up
    @srv.script("POST #{BASE}/assess" => [[402, { "error" => { "code" => "plan_required", "message" => "Subscribe to LOF." } }]])
    e = assert_raises(Linearjeph::ApiError) { lj.lof.assess("event" => "login") }
    assert_equal "plan_required", e.code
    assert_equal 1, @srv.requests.size
    @srv.script("POST #{BASE}/ledger/sweeps" => [[500, { "error" => { "code" => "boom", "message" => "x" } }]])
    assert_raises(Linearjeph::ApiError) { lj.lof.sweep("amount_kobo" => 1) }
    assert_equal 3, @srv.requests.size
  end

  def test_refusals_send_nothing
    @srv.script({})
    c = lj
    assert_raises(Lof::Error) { c.lof.sweep("amount_kobo" => 12.5) }
    assert_raises(Lof::Error) { c.lof.ledger_snapshot("accounts" => [{ "ref" => "a", "balance_kobo" => 1.0 }]) }
    assert_raises(Lof::Error) { c.lof.outcome("../x", "fraud") }
    assert_raises(Lof::Error) { c.lof.outcome("asm_1", "maybe") }
    assert_empty @srv.requests
  end
end
