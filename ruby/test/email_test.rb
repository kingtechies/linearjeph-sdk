# frozen_string_literal: true

require "tmpdir"
require_relative "products_test"

class EmailTest < Minitest::Test
  FAKE_KEY = ProductsTest::FAKE_KEY
  BASE = "/api/v1/email"

  def setup
    @srv = ProductsServer.new
  end

  def teardown
    @srv.stop
  end

  def lj
    Linearjeph::Client.new(api_key: FAKE_KEY, base_url: @srv.base_url, backoff: 0.001, poll_interval: 0.01)
  end

  def test_send_body_attachments_and_idempotency_header
    @srv.script("POST #{BASE}/send" => [[200, { "id" => "m1", "status" => "queued" }]])
    Dir.mktmpdir do |dir|
      file = File.join(dir, "report.txt")
      File.write(file, "hello")
      res = lj.email.send(from: "Acme <hi@acme.com>", to: ["a@x.com", "b@x.com"], cc: "c@x.com", reply_to: "r@acme.com",
                          subject: "Hi", html: "<p>x</p>", text: "x", headers: { "X-A" => "1" },
                          tags: [{ name: "k", value: "v" }], idempotency_key: "order-42",
                          attachments: [file, { filename: "raw.bin", data: "\x00\x01".b }, { filename: "done.txt", content: "ZG9uZQ==" }])
      assert_equal({ "id" => "m1", "status" => "queued" }, res)
    end
    r = @srv.requests.first
    assert_equal "order-42", r.headers["idempotency-key"]
    assert_equal "Bearer #{FAKE_KEY}", r.headers["authorization"]
    b = r.body
    assert_equal "Acme <hi@acme.com>", b["from"]
    assert_equal ["a@x.com", "b@x.com"], b["to"]
    assert_equal "c@x.com", b["cc"]
    assert_equal "r@acme.com", b["reply_to"]
    assert_equal "report.txt", b["attachments"][0]["filename"]
    assert_equal "hello", Base64.strict_decode64(b["attachments"][0]["content"])
    assert_equal "\x00\x01".b, Base64.strict_decode64(b["attachments"][1]["content"])
    assert_equal "ZG9uZQ==", b["attachments"][2]["content"]
    refute b.key?("bcc")
  end

  def test_send_without_key_has_no_header_and_deliver_alias
    @srv.script("POST #{BASE}/send" => [[200, { "id" => "m", "status" => "queued" }]])
    lj.email.deliver(from: "a@acme.com", to: "b@x.com", subject: "s", text: "t")
    refute @srv.requests.first.headers.key?("idempotency-key")
  end

  def test_send_error_shape_and_no_retry
    @srv.script("POST #{BASE}/send" => [[422, { "error" => { "code" => "domain_not_verified", "message" => "Verify acme.com first." } }]])
    e = assert_raises(Linearjeph::ApiError) { lj.email.send(from: "a@acme.com", to: "b@x.com", subject: "s", text: "t") }
    assert_equal 422, e.status
    assert_equal "domain_not_verified", e.code
    assert_includes Linearjeph::EmailApi::REJECTED_CODES, e.code
    assert_equal 1, @srv.requests.size
  end

  def test_missing_attachment_raises
    assert_raises(ArgumentError) { Linearjeph::EmailApi.attachment("/nonexistent/file") }
  end

  def test_domains_messages_usage_routes
    @srv.script("GET #{BASE}/domains" => [[200, { "results" => [{ "id" => 1, "name" => "acme.com" }] }]],
                "POST #{BASE}/domains" => [[200, { "id" => 2, "records" => [] }]],
                "POST #{BASE}/domains/2/verify" => [[200, { "id" => 2, "status" => "verified" }]],
                "GET #{BASE}/usage" => [[200, { "plan" => "starter" }]])
    c = lj
    assert_equal "acme.com", c.email.domains.list["results"][0]["name"]
    assert_equal 2, c.email.domains.create("x.com")["id"]
    c.email.domains.get(2)
    assert_equal "verified", c.email.domains.verify(2)["status"]
    c.email.domains.auto_dns(2)
    c.email.domains.delete(2)
    c.email.messages.list(status: "bounced", limit: 5, offset: 10)
    c.email.messages.get("m1")
    assert_equal "starter", c.email.usage["plan"]
    assert_equal ["GET #{BASE}/domains", "POST #{BASE}/domains", "GET #{BASE}/domains/2", "POST #{BASE}/domains/2/verify",
                  "POST #{BASE}/domains/2/auto-dns", "DELETE #{BASE}/domains/2",
                  "GET #{BASE}/messages?status=bounced&limit=5&offset=10", "GET #{BASE}/messages/m1", "GET #{BASE}/usage"],
                 @srv.requests.map { |r| "#{r.method} #{r.uri}" }
    assert_equal({ "name" => "x.com" }, @srv.requests[1].body)
  end
end
