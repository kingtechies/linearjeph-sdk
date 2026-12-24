# frozen_string_literal: true

require_relative "test_helper"

class OracleTest < Minitest::Test
  REPLY = { "tool" => "future.tool", "title" => "T", "version" => "1.9.0", "summary" => "s", "brand_new_field" => { "x" => 1 },
            "plain" => { "what" => "W", "means" => "M", "next" => "N", "trust" => "Tr", "later" => 1,
                         "words" => [{ "term" => "a", "meaning" => "b", "later" => 2 }] },
            "sections" => [{ "title" => "S", "kind" => "new_kind", "data" => {}, "later" => 1 }] }.freeze

  class Server < CaptureServer
    attr_accessor :reply

    private

    def respond(path, body, method, uri, headers, gz)
      @lock.synchronize { @requests << Rec.new(method, uri, path, headers, body, gz) }
      reply
    end
  end

  def setup
    @srv = Server.new
    @srv.reply = [200, JSON.generate(REPLY)]
    @c = Linearjeph::Prophecy::Client.new(secret_key: "ljp_sk_secret", endpoint: @srv.endpoint, backoff: 0.001,
                                          retries: 2, start_thread: false)
  end

  def teardown = @srv.stop

  def sent = @srv.list.last.body

  def test_unknown_tool_fields_and_dates
    t = Time.new(2027, 1, 31, 14, 30, 5, "+01:00")
    res = @c.oracle("future.tool", { at: t, on: Date.new(2027, 1, 31), list: [{ at: t.to_datetime }] }, save: true)
    assert_equal "Tr", res.plain.trust
    assert_equal "N", res.plain.next
    assert_equal "new_kind", res.sections[0]["kind"]
    assert_equal({ "x" => 1 }, res.raw["brand_new_field"])
    iso = "2027-01-31T14:30:05+01:00"
    assert_equal({ "tool" => "future.tool", "save" => true,
                   "input" => { "at" => iso, "on" => "2027-01-31", "list" => [{ "at" => iso }] } }, sent)
    assert_equal "/api/v1/prophecy/sdk/oracle", @srv.list.last.path
    assert_equal "Bearer ljp_sk_secret", @srv.list.last.headers["authorization"]
  end

  def test_helpers_and_ask
    @srv.reply = [200, '{"summary":"s"}']
    assert_nil @c.ask("Should I raise my price?").plain
    assert_equal({ "tool" => "start.ask", "input" => { "question" => "Should I raise my price?" } }, sent)
    Linearjeph::Prophecy::ORACLE_TOOLS.each do |group, names|
      names.each do |n|
        @c.public_send(group).public_send(n)
        assert_equal "#{group}.#{n}", sent["tool"]
      end
    end
    assert_equal 134, Linearjeph::Prophecy::ORACLE_TOOLS.values.sum(&:size)
    @c.quantum.similar_days
    assert_equal "quantum.similar_days", sent["tool"]
    @c.physics.flow
    assert_equal "physics.flow", sent["tool"]
    @c.ask(topic: "runway")
    assert_equal({ "tool" => "start.ask", "input" => { "topic" => "runway" } }, sent)
  end

  def test_errors
    { 400 => 1, 402 => 1, 429 => 3 }.each do |status, calls|
      @srv.requests.clear
      @srv.reply = [status, '{"error":{"code":"some_code","message":"Question: is required."}}']
      e = assert_raises(Linearjeph::Prophecy::Error) { @c.ask("private-words") }
      assert_equal [status, "some_code", "HTTP #{status}: Question: is required."], [e.status, e.code, e.message]
      assert_equal calls, @srv.list.size
    end
    [[400, "echo private-words"], [200, "<html>private-words"]].each do |reply|
      @srv.reply = reply
      e = assert_raises(Linearjeph::Prophecy::Error) { @c.ask("private-words") }
      refute_match(/private|ljp_sk/, e.message)
    end
    e = assert_raises(Linearjeph::Prophecy::Error) { @c.ask(Float::NAN) }
    refute_match(/NaN/, e.message)
  end

  def test_tools_sends_no_key
    @srv.reply = [200, '{"tools":[{"key":"future.tool","later":1}]}']
    assert_equal "future.tool", @c.oracle_tools["tools"][0]["key"]
    assert_nil @srv.list.last.headers["authorization"]
    assert_nil @srv.list.last.headers["x-lj-key"]
  end

  class Flaky < Server
    attr_accessor :fails

    private

    def respond(path, body, method, uri, headers, gz)
      @lock.synchronize do
        @requests << Rec.new(method, uri, path, headers, body, gz)
        if @fails.to_i.positive?
          @fails -= 1
          return [503, "{}"]
        end
      end
      [200, '{"decision":{"id":7,"new":1},"decisions":[]}']
    end
  end

  def test_decisions_idempotency_and_traditions
    srv = Flaky.new
    c = Linearjeph::Prophecy::Client.new(secret_key: "ljp_sk_secret", endpoint: srv.endpoint, backoff: 0.001, start_thread: false)
    once = lambda do |&call|
      srv.requests.clear
      srv.fails = 1
      call.call
      srv.list.map { |r| r.headers["idempotency-key"] }
    end
    day = Time.new(2027, 1, 31, 23, 0, 0, "+01:00")
    a = once.call { c.create_decision({ title: "t", review_on: day }) }
    assert_equal({ "title" => "t", "review_on" => "2027-01-31" }, srv.list[0].body)
    b = once.call { c.create_decision({ title: "t" }) }
    assert_equal [2, a[0]], [a.size, a[1]]
    refute_equal a[0], b[0]
    s = once.call { c.oracle("x.y", {}, save: true) }
    assert_equal s[0], s[1]
    refute_nil s[0]
    assert_equal %w[mine-1 mine-1], once.call { c.create_decision({}, idempotency_key: "mine-1") }
    assert_equal %w[mine-2 mine-2], once.call { c.oracle("x.y", {}, save: true, idempotency_key: "mine-2") }
    assert_equal [nil, nil], once.call { c.ask("q", ["tarot"]) }
    assert_equal({ "question" => "q", "traditions" => ["tarot"] }, srv.list[0].body["input"])
    once.call { c.decisions("due") }
    assert_equal "/api/v1/prophecy/sdk/decisions?status=due", srv.list[0].uri
    once.call { c.update_decision(7, { actual: 3 }) }
    assert_equal ["PATCH", "/api/v1/prophecy/sdk/decisions/7", { "actual" => 3 }], [srv.list[0].method, srv.list[0].uri, srv.list[0].body]
    assert_raises(Linearjeph::Prophecy::Error) { c.create_decision({}, idempotency_key: "a b") }
    assert_raises(Linearjeph::Prophecy::Error) { c.create_decision({}, idempotency_key: "a" * 201) }
    assert_equal [nil, nil], once.call { c.oracle("x.y", {}, idempotency_key: "mine-3") }
    assert_raises(Linearjeph::Prophecy::Error) { c.update_decision(0, {}) }
  ensure
    srv&.stop
  end

  def cli(args, input = "")
    old = ENV.to_h
    ENV["LINEARJEPH_SECRET_KEY"] = "ljp_sk_secret"
    ENV["LINEARJEPH_ENDPOINT"] = @srv.endpoint
    out = StringIO.new
    err = StringIO.new
    code = Linearjeph::Prophecy::Cli.run(args, out, err, StringIO.new(input))
    [code, out.string, err.string]
  ensure
    ENV.replace(old)
  end

  def test_cli_stdin_file_json_and_bad_input
    Dir.mktmpdir do |dir|
      file = File.join(dir, "in.json")
      File.write(file, '{"question":"q"}')
      [["-", '{"question":"q"}'], [file, ""]].each do |src, stdin|
        code, out, = cli(["oracle", "start.ask", "--input", src], stdin)
        assert_equal 0, code
        assert_includes out, "What it means: M"
        assert_includes out, "  a: b"
        refute_includes out, "brand_new_field"
        assert_equal({ "question" => "q" }, sent["input"])
      end
    end
    assert_includes cli(%w[oracle future.tool --json])[1], "brand_new_field"
    ["private-words", '["private-words"]'].each do |bad|
      code, _, err = cli(%w[oracle start.ask --input -], bad)
      assert_equal 1, code
      refute_includes err, "private"
    end
    assert_equal 2, cli(%w[oracle])[0]
    @srv.reply = [200, '{"tools":[{"key":"future.tool","basis":"framework","title":"F"}]}']
    assert_includes cli(%w[oracle tools])[1], "future.tool"
  end
end
