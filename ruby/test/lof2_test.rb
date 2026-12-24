# frozen_string_literal: true

require_relative "test_helper"

# LOF v2 tests (sections F, J, O, R and extras). Cross-language vectors are read from docs/lof/vectors-v2*.json when
# present and skipped otherwise.
module LofV2Helpers
  Lof = Linearjeph::Lof
  FAKE_KEY = "ljk_" + "test1234_" + ("x" * 32)
  SECRET = "k" * 32
  BKEY = "lofbk_#{'A' * 43}"
  BASE = "/api/v1/lof"
  NOW = 1_800_000_000

  def b64(s) = [s].pack("m0").tr("+/", "-_").delete("=")

  # A client whose transport answers from @script ("METHOD /path" => [status, body, headers] or a lambda) and records calls.
  def fake_client(retries: 0)
    @log ||= []
    @script ||= {}
    log = @log
    script = @script
    transport = lambda do |method, url, headers, body, timeout|
      path = URI.parse(url).path
      query = URI.parse(url).query.to_s
      log << { method: method, path: path, query: query, headers: headers.transform_keys(&:downcase), body: body && JSON.parse(body), raw: body, timeout: timeout }
      r = script["#{method} #{path}"] || [200, "{}", {}]
      r = r.call(method, url, body, log) if r.respond_to?(:call)
      [r[0], r[1].is_a?(String) ? r[1] : JSON.generate(r[1]), r[2] || {}]
    end
    Linearjeph::Client.new(api_key: FAKE_KEY, base_url: "https://lof.test", retries: retries, backoff: 0.001, transport: transport)
  end

  def refute_raises_error_class(klass)
    yield
    flunk "expected #{klass}"
  rescue klass
    pass
  end
end

class LofV2Test < Minitest::Test
  include LofV2Helpers

  def setup
    @log = []
    @script = {}
  end

  # ---- shared vectors ---------------------------------------------------------------------------------------------

  def test_shared_vectors_present_or_skipped
    f = File.expand_path("../../../docs/lof/vectors-v2.json", __dir__)
    skip "vectors-v2.json not present" unless File.exist?(f)
    assert_kind_of Hash, JSON.parse(File.read(f))
  end

  # ---- canonical JSON and bundle signature --------------------------------------------------------------------------

  def test_canonical_sorts_and_keeps_unicode
    assert_equal '{"a":[1,{"c":"é","d":null}],"b":1}', Lof::Canonical.encode({ "b" => 1, "a" => [1, { "d" => nil, "c" => "é" }] })
    assert_equal '{"u":"a/b€"}', Lof::Canonical.encode({ "u" => "a/b€" })
    assert_equal '{"f":false,"n":-5,"t":true}', Lof::Canonical.encode({ t: true, f: false, n: -5 })
  end

  def test_canonical_escapes_and_refuses_floats
    assert_equal '{"k\\"":"x\\ny"}', Lof::Canonical.encode({ "k\"" => "x\ny" })
    assert_raises(Lof::Error) { Lof::Canonical.encode({ "a" => 1.5 }) }
    assert_raises(Lof::Error) { Lof::Canonical.encode({ "a" => 1.0 }) }
    assert_raises(Lof::Error) { Lof::Canonical.encode({ "a" => 1, :a => 2 }) }
  end

  def test_bundle_signature_matches_hand_written_canonical_form
    unsigned = { "version" => 7, "issued_at" => "2026-12-20T10:00:00Z", "routes" => [{ "pattern" => "/api/**", "methods" => ["POST"], "rules" => { "waf" => "block" } }], "intel" => { "tor_cidrs" => ["203.0.113.0/24"] } }
    hand = '{"intel":{"tor_cidrs":["203.0.113.0/24"]},"issued_at":"2026-12-20T10:00:00Z","routes":[{"methods":["POST"],"pattern":"/api/**","rules":{"waf":"block"}}],"version":7}'
    signed = Lof::Bundle.sign(unsigned, BKEY)
    assert_equal OpenSSL::HMAC.hexdigest("SHA256", BKEY, hand), signed["signature"]
    assert_equal 7, Lof::Bundle.verify(signed, BKEY)["version"]
    assert_equal 7, Lof::Bundle.verify(JSON.generate(signed), BKEY)["version"]
  end

  def test_bundle_tamper_wrong_key_and_format
    signed = Lof::Bundle.sign({ "version" => 1, "routes" => [{ "pattern" => "/x", "rules" => { "waf" => "block" } }] }, BKEY)
    bad = Marshal.load(Marshal.dump(signed))
    bad["routes"][0]["rules"]["waf"] = "off"
    assert_raises(Lof::Error) { Lof::Bundle.verify(bad, BKEY) }
    assert_raises(Lof::Error) { Lof::Bundle.verify(signed, "lofbk_#{'B' * 43}") }
    assert_raises(Lof::Error) { Lof::Bundle.verify(signed, "lofbk_short") }
    assert_raises(Lof::Error) { Lof::Bundle.verify({ "version" => 1 }, BKEY) }
    assert_raises(Lof::Error) { Lof::Bundle.verify({ "a" => 1.5, "signature" => "a" * 64 }, BKEY) }
  end

  def test_bundle_raw_json_keeps_empty_objects
    sig = OpenSSL::HMAC.hexdigest("SHA256", BKEY, '{"issued_at":"t","routes":[{"pattern":"/x","rules":{}}],"version":1}')
    raw = %({"version":1,"routes":[{"pattern":"/x","rules":{}}],"issued_at":"t","signature":"#{sig}"})
    assert_equal 1, Lof::Bundle.verify(raw, BKEY)["version"]
  end

  # ---- JWT --------------------------------------------------------------------------------------------------------

  def test_jwt_rfc7515_hs256_vector
    key = Lof::B64.dec("AyM1SysPpbyDfgZld3umj1qzKObwVMkoqQ-EstJQLr_T-1qS0gZH75aKtMN3Yj0iPS4hcgUuTwjAzZr1Z9CAow")
    tok = "eyJ0eXAiOiJKV1QiLA0KICJhbGciOiJIUzI1NiJ9.eyJpc3MiOiJqb2UiLA0KICJleHAiOjEzMDA4MTkzODAsDQogImh0dHA6Ly9leGFtcGxlLmNvbS9pc19yb290Ijp0cnVlfQ.dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk"
    assert_equal "joe", Lof::Jwt.verify(tok, key, algorithms: ["HS256"], now: 1_300_819_000)["iss"]
    assert_raises(Lof::JwtError) { Lof::Jwt.verify(tok, key, algorithms: ["HS256"], now: 1_300_820_000) }
  end

  def hs_token(extra = {}, header = {})
    Lof::Jwt.sign({ "sub" => "u1", "iss" => "https://id.example.ng", "aud" => %w[api web], "iat" => NOW - 10, "exp" => NOW + 300 }.merge(extra), SECRET, "HS256", header)
  end

  def base_opts = { algorithms: ["HS256"], now: NOW }

  def test_jwt_hs256_roundtrip_and_claims
    t = hs_token({}, { "kid" => "k1" })
    assert_equal "u1", Lof::Jwt.verify(t, SECRET, **base_opts)["sub"]
    assert_equal "k1", Lof::Jwt.verify_full(t, { "k1" => SECRET }, **base_opts)[:header]["kid"]
    assert_equal "u1", Lof::Jwt.verify(t, SECRET, **base_opts, issuer: "https://id.example.ng", audience: "web")["sub"]
    assert_raises(Lof::JwtError) { Lof::Jwt.verify(t, SECRET, **base_opts, issuer: "https://evil.example") }
    assert_raises(Lof::JwtError) { Lof::Jwt.verify(t, SECRET, **base_opts, audience: "admin") }
    assert_raises(Lof::JwtError) { Lof::Jwt.verify(t, "z" * 32, **base_opts) }
  end

  def test_jwt_time_claims
    t = hs_token
    assert_raises(Lof::JwtError) { Lof::Jwt.verify(t, SECRET, algorithms: ["HS256"], now: NOW + 301) }
    assert_equal "u1", Lof::Jwt.verify(t, SECRET, algorithms: ["HS256"], now: NOW + 310, leeway: 30)["sub"]
    assert_raises(Lof::Error) { Lof::Jwt.verify(t, SECRET, **base_opts, leeway: 61) }
    assert_raises(Lof::JwtError) { Lof::Jwt.verify(t, SECRET, **base_opts, max_age: 5) }
    assert_raises(Lof::JwtError) { Lof::Jwt.verify(Lof::Jwt.sign({ "exp" => NOW + 99, "nbf" => NOW + 50 }, SECRET), SECRET, **base_opts) }
    assert_raises(Lof::JwtError) { Lof::Jwt.verify(Lof::Jwt.sign({ "sub" => "x" }, SECRET), SECRET, **base_opts) }
    assert_equal "x", Lof::Jwt.verify(Lof::Jwt.sign({ "sub" => "x" }, SECRET), SECRET, **base_opts, require_exp: false)["sub"]
  end

  def test_jwt_allowlist_is_required_and_never_none
    t = hs_token
    assert_raises(Lof::Error) { Lof::Jwt.verify(t, SECRET, now: NOW) }
    assert_raises(Lof::Error) { Lof::Jwt.verify(t, SECRET, algorithms: %w[none HS256]) }
    assert_raises(Lof::Error) { Lof::Jwt.verify(t, SECRET, algorithms: ["None"]) }
    assert_raises(Lof::JwtError) { Lof::Jwt.verify(t, SECRET, algorithms: ["HS512"], now: NOW) }
  end

  def test_jwt_none_tokens_refused
    payload = hs_token.split(".")[1]
    %w[none None NONE].each do |a|
      forged = "#{b64(%({"alg":"#{a}","typ":"JWT"}))}.#{payload}."
      assert_raises(Lof::JwtError, a) { Lof::Jwt.verify(forged, SECRET, **base_opts) }
    end
  end

  def test_jwt_structural_attacks
    t = hs_token
    h, p, s = t.split(".")
    crit = "#{b64('{"alg":"HS256","crit":["exp"],"exp":1}')}.#{p}"
    assert_raises(Lof::JwtError) { Lof::Jwt.verify("#{crit}.#{b64(OpenSSL::HMAC.digest('SHA256', SECRET, crit))}", SECRET, **base_opts) }
    assert_raises(Lof::JwtError) { Lof::Jwt.verify("#{h}=.#{p}.#{s}", SECRET, **base_opts) }
    assert_raises(Lof::JwtError) { Lof::Jwt.verify("#{t}.x", SECRET, **base_opts) }
    big = "#{h}.#{b64(JSON.generate({ 'pad' => 'a' * 9000, 'exp' => NOW + 1 }))}.#{s}"
    assert_raises(Lof::JwtError) { Lof::Jwt.verify(big, SECRET, **base_opts) }
    assert_raises(Lof::Error) { Lof::Jwt.verify(t, "short", **base_opts) }
    assert_raises(Lof::JwtError) { Lof::Jwt.verify("#{h}.#{b64(%({"sub":"admin","exp":#{NOW + 99}}))}.#{s}", SECRET, **base_opts) }
  end

  def test_jwt_kid_rotation
    k2 = "n" * 32
    ring = { "old" => SECRET, "new" => k2 }
    assert_equal ["exp"], Lof::Jwt.verify(Lof::Jwt.sign({ "exp" => NOW + 60 }, k2, "HS256", { "kid" => "new" }), ring, **base_opts).keys
    assert_equal "old", Lof::Jwt.verify(Lof::Jwt.sign({ "exp" => NOW + 60, "sub" => "old" }, SECRET, "HS256", { "kid" => "old" }), ring, **base_opts)["sub"]
    assert_raises(Lof::JwtError) { Lof::Jwt.verify(Lof::Jwt.sign({ "exp" => NOW + 60 }, k2, "HS256", { "kid" => "zzz" }), ring, **base_opts) }
    assert_raises(Lof::JwtError) { Lof::Jwt.verify(Lof::Jwt.sign({ "exp" => NOW + 60 }, k2), ring, **base_opts) }
    assert_raises(Lof::JwtError) { Lof::Jwt.verify(Lof::Jwt.sign({ "exp" => NOW + 60 }, k2, "HS256", { "kid" => "old" }), ring, **base_opts) }
  end

  def test_jwt_es256_pem_and_jwk
    ec = OpenSSL::PKey::EC.generate("prime256v1")
    tok = Lof::Jwt.sign({ "exp" => NOW + 60, "sub" => "ec" }, ec, "ES256")
    assert_equal "ec", Lof::Jwt.verify(tok, ec.public_to_pem, algorithms: ["ES256"], now: NOW)["sub"]
    assert_equal 64, Lof::B64.dec(tok.split(".")[2]).bytesize
    pt = ec.public_key.to_octet_string(:uncompressed)
    jwk = { "kty" => "EC", "crv" => "P-256", "x" => b64(pt.byteslice(1, 32)), "y" => b64(pt.byteslice(33, 32)) }
    assert_equal "ec", Lof::Jwt.verify(tok, jwk, algorithms: ["ES256"], now: NOW)["sub"]
    assert_raises(Lof::JwtError) { Lof::Jwt.verify(tok, ec.public_to_pem, algorithms: ["HS256"], now: NOW) }
  end

  def test_jwt_rs256_pem_and_jwks
    rsa = OpenSSL::PKey::RSA.new(2048)
    tok = Lof::Jwt.sign({ "exp" => NOW + 60, "sub" => "rsa" }, rsa.to_pem, "RS256", { "kid" => "r1" })
    assert_equal "rsa", Lof::Jwt.verify(tok, rsa.public_to_pem, algorithms: ["RS256"], now: NOW)["sub"]
    jwks = { "keys" => [{ "kty" => "RSA", "kid" => "r1", "use" => "sig", "alg" => "RS256", "n" => b64(rsa.n.to_s(2)), "e" => b64(rsa.e.to_s(2)) }] }
    assert_equal "rsa", Lof::Jwt.verify(tok, jwks, algorithms: ["RS256"], now: NOW)["sub"]
    wrong = { "keys" => [{ "kty" => "RSA", "alg" => "RS512", "n" => b64(rsa.n.to_s(2)), "e" => b64(rsa.e.to_s(2)) }] }
    assert_raises(Lof::JwtError) { Lof::Jwt.verify(tok, wrong, algorithms: ["RS256"], now: NOW) }
  end

  def test_jwt_alg_key_confusion_refused
    rsa = OpenSSL::PKey::RSA.new(2048)
    pub = rsa.public_to_pem
    head = "#{b64('{"alg":"HS256","typ":"JWT"}')}.#{b64(JSON.generate({ 'exp' => NOW + 60, 'sub' => 'admin' }))}"
    confused = "#{head}.#{b64(OpenSSL::HMAC.digest('SHA256', pub, head))}"
    assert_raises(Lof::JwtError) { Lof::Jwt.verify(confused, pub, algorithms: %w[HS256 RS256], now: NOW) }
    ec = OpenSSL::PKey::EC.generate("prime256v1")
    es = Lof::Jwt.sign({ "exp" => NOW + 60 }, ec, "ES256")
    assert_raises(Lof::JwtError) { Lof::Jwt.verify(es, pub, algorithms: ["ES256"], now: NOW) }
    assert_raises(Lof::Error) { Lof::Jwt.sign({ "exp" => 1 }, pub, "HS256") }
  end

  def test_jwt_eddsa
    seed = "\x01".b * 32
    tok = Lof::Jwt.sign({ "exp" => NOW + 60, "sub" => "ed" }, seed, "EdDSA")
    pub = OpenSSL::PKey.read(["302e020100300506032b657004220420"].pack("H*") + seed).public_to_der.byteslice(-32, 32)
    jwk = { "kty" => "OKP", "crv" => "Ed25519", "x" => b64(pub) }
    assert_equal "ed", Lof::Jwt.verify(tok, jwk, algorithms: ["EdDSA"], now: NOW)["sub"]
    pem = "-----BEGIN PUBLIC KEY-----\n#{[['302a300506032b6570032100'].pack('H*') + pub].pack('m0')}\n-----END PUBLIC KEY-----\n"
    assert_equal "ed", Lof::Jwt.verify(tok, pem, algorithms: ["EdDSA"], now: NOW)["sub"]
    other = { "kty" => "OKP", "crv" => "Ed25519", "x" => b64("\x02".b * 32) }
    assert_raises(Lof::JwtError) { Lof::Jwt.verify(tok, other, algorithms: ["EdDSA"], now: NOW) }
  end

  # ---- sessions, cookies, refresh, CSRF, nonces, signing ---------------------------------------------------------

  def test_session_sign_verify
    s = Lof::Session.sign("user:42", SECRET, 3600, 1000)
    assert_equal "user:42", Lof::Session.verify(s, SECRET, 2000)
    assert_nil Lof::Session.verify(s, SECRET, 5000)
    assert_nil Lof::Session.verify(s, "q" * 32, 2000)
    assert_nil Lof::Session.verify("nope", SECRET, 2000)
    parts = s.split(".")
    parts[1] = b64("user:1")
    assert_nil Lof::Session.verify(parts.join("."), SECRET, 2000)
    assert_equal "user:42", Lof::Session.verify(s, ["n" * 32, SECRET], 2000)
    assert_raises(Lof::Error) { Lof::Session.sign("x", "short", 10) }
  end

  def test_cookie_options
    assert_equal "sid=abc; Path=/; Secure; HttpOnly; SameSite=Lax", Lof::Session.cookie("sid", "abc")
    assert_equal "__Host-sid=abc; Path=/; Max-Age=60; Secure; HttpOnly; SameSite=Lax", Lof::Session.cookie("__Host-sid", "abc", secure: false, path: "/x", max_age: 60)
    assert_raises(Lof::Error) { Lof::Session.cookie("__Host-sid", "a", domain: "example.ng") }
    assert_includes Lof::Session.cookie("s", "a", same_site: "none", secure: false), "; Secure"
    assert_raises(Lof::Error) { Lof::Session.cookie("s", "a;b") }
    assert_raises(Lof::Error) { Lof::Session.cookie("s", "a", same_site: "sometimes") }
  end

  def test_refresh_rotation_and_reuse_detection
    store = Lof::MemoryRefreshStore.new
    r1 = Lof::Refresh.issue(store, ttl: 1000, now: 100)
    r2 = Lof::Refresh.rotate(r1[:token], store, ttl: 1000, now: 200)
    assert_equal r1[:family], r2[:family]
    refute_equal r1[:token], r2[:token]
    r3 = Lof::Refresh.rotate(r2[:token], store, ttl: 1000, now: 300)
    e = assert_raises(Lof::RefreshReuseError) { Lof::Refresh.rotate(r1[:token], store, ttl: 1000, now: 400) }
    assert_equal r1[:family], e.family
    assert_raises(Lof::Error) { Lof::Refresh.rotate(r3[:token], store, ttl: 1000, now: 500) }
    assert store.revoked?(r1[:family])
  end

  def test_refresh_unknown_expired_and_logout
    store = Lof::MemoryRefreshStore.new
    assert_raises(Lof::Error) { Lof::Refresh.rotate("lofr1.abcdabcd.zzz", store) }
    e1 = Lof::Refresh.issue(store, ttl: 10, now: 100)
    assert_raises(Lof::Error) { Lof::Refresh.rotate(e1[:token], store, now: 200) }
    o1 = Lof::Refresh.issue(store, ttl: 1000, now: 100)
    Lof::Refresh.revoke(o1[:token], store)
    assert_raises(Lof::Error) { Lof::Refresh.rotate(o1[:token], store, now: 120) }
    assert_nil store.find(o1[:token])
  end

  def test_csrf
    t = Lof::Csrf.issue("sess-1", SECRET)
    assert Lof::Csrf.verify("sess-1", SECRET, t)
    refute Lof::Csrf.verify("sess-2", SECRET, t)
    refute Lof::Csrf.verify("sess-1", "x" * 32, t)
    refute Lof::Csrf.verify("sess-1", SECRET, "#{t[0..-3]}#{t.end_with?("AA") ? "BA" : "AA"}") # always a changed token
    refute Lof::Csrf.verify_double_submit("sess-1", SECRET, t, Lof::Csrf.issue("sess-1", SECRET))
    assert Lof::Csrf.verify_double_submit("sess-1", SECRET, t, t)
    assert Lof::Csrf.safe_method?("get")
    refute Lof::Csrf.safe_method?("POST")
  end

  def test_nonce_replay_protection
    store = Lof::MemoryStore.new(clock: -> { 1000 })
    assert Lof::Nonce.check(store, "abc", 60)
    refute Lof::Nonce.check(store, "abc", 60)
    now = 1000
    s2 = Lof::MemoryStore.new(clock: -> { now })
    Lof::Nonce.check(s2, "n1", 10)
    now = 1011
    assert Lof::Nonce.check(s2, "n1", 10)
    assert_raises(Lof::Error) { Lof::Nonce.check(store, "") }
  end

  def test_request_signing
    path = "/internal/payout?x=1"
    sig = Lof::RequestSigning.sign("post", path, '{"a":1}', SECRET, now: 5000)
    assert Lof::RequestSigning.verify(SECRET, "POST", path, '{"a":1}', sig, now: 5100)
    refute Lof::RequestSigning.verify(SECRET, "POST", path, '{"a":2}', sig, now: 5100)
    refute Lof::RequestSigning.verify(SECRET, "POST", "/internal/payout?x=2", '{"a":1}', sig, now: 5100)
    refute Lof::RequestSigning.verify(SECRET, "PUT", path, '{"a":1}', sig, now: 5100)
    refute Lof::RequestSigning.verify(SECRET, "POST", path, '{"a":1}', sig, now: 9000)
    refute Lof::RequestSigning.verify("z" * 32, "POST", path, '{"a":1}', sig, now: 5100)
    assert Lof::RequestSigning.verify(SECRET, "POST", path, '{"a":1}', sig.transform_keys(&:upcase), now: 5100)
    nonces = Lof::MemoryStore.new(clock: -> { 5100 })
    assert Lof::RequestSigning.verify_request(SECRET, "POST", path, '{"a":1}', sig, now: 5100, nonces: nonces)
    refute Lof::RequestSigning.verify_request(SECRET, "POST", path, '{"a":1}', sig, now: 5100, nonces: nonces)
  end

  # ---- headers, WAF, SSRF, redirects ------------------------------------------------------------------------------

  def test_security_headers
    r = Lof::Headers.secure(nonce: "abcdefghijklmnop12345678")
    csp = r[:headers]["Content-Security-Policy"]
    assert_includes csp, "'nonce-abcdefghijklmnop12345678'"
    assert_includes csp, "object-src 'none'"
    assert_includes csp, "base-uri 'none'"
    assert_includes csp, "frame-ancestors 'none'"
    assert_includes r[:headers]["Strict-Transport-Security"], "max-age=63072000; includeSubDomains"
    assert_equal "nosniff", r[:headers]["X-Content-Type-Options"]
    refute_equal Lof::Headers.secure[:nonce], Lof::Headers.secure[:nonce]
    refute Lof::Headers.secure(csp: false)[:headers].key?("Content-Security-Policy")
    assert Lof::Headers.secure(report_only: true)[:headers].key?("Content-Security-Policy-Report-Only")
    assert_raises(Lof::Error) { Lof::Headers.secure(extra: { "X-A" => "a\r\nSet-Cookie: x=1" }) }
    assert_raises(Lof::Error) { Lof::Headers.secure(nonce: "short") }
  end

  def waf(**in_) = Lof::Waf.inspect(**in_)[:score]

  def test_waf_clean_requests_score_zero
    assert_equal 0, waf(path: "/api/transfers", query: { "page" => "2", "q" => "school fees for Ada" }, json: { "note" => "Thanks; I will call you", "amount_kobo" => 5000 })
    assert_equal 0, waf(query: { "q" => "salt and pepper like this" })
  end

  def test_waf_sql_injection
    assert_operator waf(query: { "id" => "1 UNION SELECT username,password FROM users" }), :>=, 5
    assert_operator waf(query: { "u" => "admin' OR '1'='1" }), :>=, 5
    assert_operator waf(query: { "id" => "1 or 1=1" }), :>=, 5
    assert_operator waf(query: { "q" => "1; DROP TABLE users" }), :>=, 5
    assert_operator waf(query: { "q" => "1 and sleep(5)" }), :>=, 5
  end

  def test_waf_xss_traversal_and_command_injection
    assert_operator waf(json: { "bio" => { "x" => "<script>alert(1)</script>" } }), :>=, 5
    assert_operator waf(query: { "q" => "<img src=x onerror=alert(1)>" }), :>=, 4
    assert_operator waf(query: { "u" => "javascript:alert(1)" }), :>=, 4
    assert_operator waf(query: { "f" => "../../etc/passwd" }), :>=, 5
    assert_operator waf(query: { "f" => "%2e%2e%2f%2e%2e%2fetc%2fpasswd" }), :>=, 5
    assert_operator waf(query: { "f" => "%252e%252e%252f" }), :>=, 5
    assert_operator waf(query: { "host" => "8.8.8.8; cat /etc/passwd" }), :>=, 5
    assert_operator waf(query: { "u" => "x | bash -i" }), :>=, 5
    assert_operator waf(path: "/files/../../etc/passwd"), :>=, 5
    assert_equal "query.q", Lof::Waf.inspect(query: { "q" => "<script>" })[:findings][0][:where]
  end

  def test_waf_verdicts
    assert_equal "allow", Lof::Waf.verdict({ score: 3 }, "block")
    assert_equal "block", Lof::Waf.verdict({ score: 9 }, "block")
    assert_equal "report", Lof::Waf.verdict({ score: 9 }, "report")
    assert_equal "allow", Lof::Waf.verdict({ score: 99 }, "off")
  end

  PUB = ->(_h) { ["93.184.216.34"] }

  def test_ssrf_allows_public_https_and_pins_ip
    t = Lof::Url.safe_outbound("https://api.partner.ng/hook?x=1", resolver: PUB)
    assert_equal "93.184.216.34", t[:ip]
    assert_equal ["93.184.216.34"], t[:ips]
    assert_equal "https://api.partner.ng/hook?x=1", t[:url]
    assert_equal "http", Lof::Url.safe_outbound("http://api.partner.ng/", resolver: PUB, schemes: %w[http https])[:scheme]
  end

  def test_ssrf_refusals
    {
      "http://api.partner.ng/" => "http", "ftp://api.partner.ng/" => "ftp", "https://localhost/" => "localhost",
      "https://127.0.0.1/" => "loopback", "https://169.254.169.254/latest/meta-data/" => "metadata", "https://10.0.0.5/" => "10/8",
      "https://172.16.0.1/" => "172.16", "https://192.168.1.1/" => "192.168", "https://100.64.0.1/" => "cgnat", "https://[::1]/" => "v6 loopback",
      "https://[::ffff:127.0.0.1]/" => "mapped", "https://[fe80::1]/" => "link-local", "https://[fd00:ec2::254]/" => "ula",
      "https://2130706433/" => "decimal", "https://0x7f.0.0.1/" => "hex", "https://017700000001/" => "octal", "https://127.1/" => "short",
      "https://user:pw@api.partner.ng/" => "creds", "https://metadata.google.internal/" => "internal", "https://redis/" => "single label",
      "https://api.partner.ng:99999@evil.ng/" => "userinfo", "https://api.partner.ng/\r\nHost: evil" => "crlf", "https://0.0.0.0/" => "unspecified"
    }.each do |u, why|
      assert_raises(Lof::Error, why) { Lof::Url.safe_outbound(u, resolver: PUB) }
    end
  end

  def test_ssrf_dns_results_are_checked
    assert_raises(Lof::Error) { Lof::Url.safe_outbound("https://rebind.example.ng/", resolver: ->(_) { ["10.1.2.3"] }) }
    assert_raises(Lof::Error) { Lof::Url.safe_outbound("https://rebind.example.ng/", resolver: ->(_) { ["93.184.216.34", "127.0.0.1"] }) }
    assert_raises(Lof::Error) { Lof::Url.safe_outbound("https://none.example.ng/", resolver: ->(_) { [] }) }
    assert_raises(Lof::Error) { Lof::Url.safe_outbound("https://api.partner.ng:8443/", resolver: PUB, ports: [443]) }
    assert Lof::Url.public_ip?("8.8.8.8")
    assert Lof::Url.public_ip?("2606:4700:4700::1111")
    refute Lof::Url.public_ip?("192.0.2.1")
    refute Lof::Url.public_ip?("::ffff:10.0.0.1")
    refute Lof::Url.public_ip?("not an ip")
  end

  def test_safe_redirect
    allowed = ["app.example.ng", "*.example.ng"]
    r = ->(t, d = "/") { Lof::Url.safe_redirect(t, allowed, d) }
    assert_equal "/orders?id=1", r.call("/orders?id=1")
    assert_equal "/", r.call("//evil.com/x")
    assert_equal "/", r.call("/\\evil.com")
    assert_equal "https://app.example.ng/home", r.call("https://app.example.ng/home")
    assert_equal "https://pay.example.ng/x", r.call("https://pay.example.ng/x")
    assert_equal "/home", r.call("https://evil.com/", "/home")
    assert_equal "/", r.call("https://app.example.ng.evil.com/")
    assert_equal "/", Lof::Url.safe_redirect("https://example.ng/", ["*.example.ng"])
    assert_equal "/", r.call("javascript:alert(1)")
    assert_equal "/", r.call("https://app.example.ng@evil.com/")
    assert_equal "/", r.call("/%5cevil.com")
    assert_equal "/", r.call("/ok\r\nSet-Cookie: x")
    assert_equal "/dash", r.call("", "/dash")
  end

  def test_cidr
    assert Lof::Cidr.contains?("10.0.0.0/8", "10.2.3.4")
    refute Lof::Cidr.contains?("10.0.0.0/8", "11.0.0.1")
    assert Lof::Cidr.contains?("2001:db8::/32", "2001:db8:1::1")
    assert Lof::Cidr.contains?("1.2.3.4", "1.2.3.4")
    assert Lof::Cidr.contains?("10.0.0.0/8", "::ffff:10.1.1.1")
    refute Lof::Cidr.contains?("10.0.0.0/33", "10.0.0.1")
    assert Lof::Cidr.contains?("192.168.1.128/25", "192.168.1.200")
    refute Lof::Cidr.contains?("192.168.1.128/25", "192.168.1.5")
  end

  # ---- policy bundle evaluation -----------------------------------------------------------------------------------

  ROUTES = [
    { "id" => 1, "pattern" => "/api/transfers/*", "methods" => %w[POST PUT], "rules" => { "ip_deny" => ["198.51.100.0/24"], "country_deny" => ["KP"], "asn_deny" => [64_500], "block_tor" => true, "assess_event" => "transfer", "max_body_kb" => 4 } },
    { "id" => 2, "pattern" => "/admin/**", "rules" => { "ip_allow" => ["10.0.0.0/8", "203.0.113.7"], "hours" => { "tz" => "Africa/Lagos", "allow" => [["08:00", "18:00"]] } } },
    { "id" => 3, "pattern" => "/login", "rules" => { "bots" => "block", "ai_agents" => "challenge", "rate" => { "per_ip" => 3, "window_s" => 60 }, "require_challenge" => true, "waf" => "block", "country_allow" => %w[NG GH] } },
    { "id" => 4, "pattern" => "/api/**", "rules" => { "block_datacenter" => true } }
  ].freeze
  POLICY_BUNDLE = {
    "version" => 3, "routes" => ROUTES,
    "intel" => { "tor_cidrs" => ["185.220.101.0/24"], "datacenter_cidrs_compact" => "3.0.0.0/8,34.64.0.0/10",
                 "indicators" => [{ "type" => "ip", "value" => "45.9.9.9", "expires_at" => 5000 }, { "type" => "cidr", "value" => "45.10.0.0/16" }] },
    "bans" => [{ "id" => 101, "kind" => "country", "value" => "RU", "action" => "block", "scope" => "app" }, { "id" => 102, "kind" => "device", "value" => "dev-bad", "action" => "challenge" },
               { "id" => 103, "kind" => "user_agent", "value" => "evil-scraper*", "action" => "block" }, { "id" => 104, "kind" => "account", "value" => "acct-9", "action" => "step_up" },
               { "id" => 105, "kind" => "ip", "value" => "9.9.9.9", "action" => "block", "expires_at" => 100 }, { "id" => 106, "kind" => "asn", "value" => "64511", "action" => "block", "scope" => { "routes" => [3] } }],
    "allow" => [{ "kind" => "ip", "value" => "203.0.113.99", "expires_at" => nil }]
  }.freeze

  def ev(**r) = Lof::Policy.evaluate(POLICY_BUNDLE, { method: "GET", path: "/", ip: "102.89.33.7", now: 1000 }.merge(r))

  def test_route_matching
    m = ->(meth, path) { Lof::Policy.match_route(ROUTES, meth, path)&.fetch("pattern") }
    assert_equal "/api/transfers/*", m.call("POST", "/api/transfers/abc")
    assert_equal "/api/**", m.call("POST", "/api/transfers/a/b")
    assert_equal "/admin/**", m.call("GET", "/admin/users/1/edit")
    assert_equal "/admin/**", m.call("GET", "/admin")
    assert_equal "/api/**", m.call("GET", "/api/transfers/abc")
    assert_equal "/a/*", Lof::Policy.match_route([{ "pattern" => "/a/*" }, { "pattern" => "/a/b" }], "GET", "/a/b")["pattern"]
    assert_nil m.call("GET", "/public")
    assert_equal "/admin/**", m.call("GET", "/public/../admin/x")
    assert_equal "/admin/**", m.call("GET", "/ADMIN/x")
    assert_equal "/api/x/y/z/w", Lof::Policy.normalize_path("/api%2Fx\\y//z/./w?q=1")
  end

  def test_policy_ip_geo_asn_tor_datacenter
    assert_equal "allow", ev(path: "/public")[:action]
    d = ev(method: "POST", path: "/api/transfers/1", ip: "198.51.100.20")
    assert_equal ["block", 403, "route:1.ip_deny"], [d[:action], d[:status], d[:rule]]
    assert_equal "route:1.country_deny", ev(method: "POST", path: "/api/transfers/1", country: "KP")[:rule]
    assert_equal "route:1.asn_deny", ev(method: "POST", path: "/api/transfers/1", asn: 64_500)[:rule]
    assert_equal "route:1.block_tor", ev(method: "POST", path: "/api/transfers/1", ip: "185.220.101.4")[:rule]
    assert_equal "route:4.block_datacenter", ev(path: "/api/other", ip: "34.100.1.1")[:rule]
    assert_equal "transfer", ev(method: "POST", path: "/api/transfers/1")[:assess_event]
    assert_equal "route:1.max_body_kb", ev(method: "POST", path: "/api/transfers/1", body_bytes: 5000)[:rule]
  end

  def test_policy_ip_allow_and_hours
    assert_equal "route:2.ip_allow", ev(path: "/admin/x", ip: "1.2.3.4")[:rule]
    t = ->(h, m = 0) { Time.utc(2026, 6, 1, h, m).to_i }
    assert_equal "allow", ev(path: "/admin/x", ip: "203.0.113.7", now: t.call(10))[:action]
    assert_equal "route:2.hours", ev(path: "/admin/x", ip: "203.0.113.7", now: t.call(20))[:rule]
    assert_equal "allow", ev(path: "/admin/x", ip: "203.0.113.7", now: t.call(7, 30))[:action]
  end

  def test_policy_bots_agents_challenge_waf
    login = { path: "/login", country: "NG" }
    assert_equal "route:3.bots", ev(**login, bot: { "verdict" => "bot" })[:rule]
    assert_equal "challenge", ev(**login, bot: -> { { "verdict" => "ai_agent" } })[:action]
    assert_equal "allow", ev(**login, bot: { "verdict" => "human" }, challenge_passed: true, waf: { score: 0 })[:action]
    assert_equal "route:3.country_allow", ev(path: "/login", bot: { "verdict" => "human" })[:rule]
    assert_equal "route:3.country_allow", ev(path: "/login", country: "US")[:rule]
    assert_equal "challenge", ev(**login, bot: { "verdict" => "human" }, waf: { score: 0 })[:action]
    assert_equal "route:3.waf", ev(**login, bot: { "verdict" => "human" }, waf: { score: 9 }, challenge_passed: true)[:rule]
  end

  def test_policy_rate_and_lazy_hooks
    counts = Hash.new(0)
    rate = ->(k, _l, _w) { { count: (counts[k] += 1), retry_after: 17 } }
    res = Array.new(4) { ev(path: "/login", country: "NG", bot: { "verdict" => "human" }, rate: rate, waf: { score: 0 }, challenge_passed: true) }
    assert_equal [200, 200, 200, 429], res.map { |r| r[:status] }
    assert_equal 17, res[3][:retry_after]
    called = false
    ev(method: "POST", path: "/api/transfers/1", ip: "198.51.100.20", bot: -> { called = true; {} })
    refute called, "lazy hooks must not run once an earlier rule blocked"
  end

  def test_policy_bans_indicators_allowlist
    assert_equal "ban:101", ev(country: "RU")[:rule]
    assert_equal "challenge", ev(device: "dev-bad")[:action]
    assert_equal "block", ev(user_agent: "Evil-Scraper/2.1")[:action]
    d = ev(account: "acct-9")
    assert_equal ["challenge", "ban:104"], [d[:action], d[:rule]]
    assert_equal "allow", ev(ip: "9.9.9.9")[:action]
    assert_equal ["ban:106", "allow"], [ev(path: "/login", asn: 64_511, country: "NG", bot: { "verdict" => "human" })[:rule], ev(path: "/other", asn: 64_511)[:action]]
    assert_equal "indicator", ev(ip: "45.9.9.9")[:rule]
    assert_equal "allow", ev(ip: "45.9.9.9", now: 6000)[:action]
    assert_equal "block", ev(ip: "45.10.200.1")[:action]
    assert_equal "allow", ev(ip: "203.0.113.99", country: "RU")[:action]
    assert_equal %w[bot rate waf challenge], Lof::Policy.needs(POLICY_BUNDLE, "GET", "/login")
    assert_equal [], Lof::Policy.needs(POLICY_BUNDLE, "GET", "/admin/x")
  end

  # ---- client routes, audit chain, webhook verify -----------------------------------------------------------------

  def test_v2_routes_and_bodies
    lj = fake_client
    lof = lj.lof
    lof.cases.list(status: "open", limit: 10, offset: 5)
    lof.cases.get(7)
    lof.cases.assign(7, "officer@bank.ng")
    lof.cases.note(7, "called the customer")
    lof.cases.resolve(7, "confirmed_fraud", note: "verified", report_to_consortium: true, category: "mule")
    lof.reports.str([7, 8], "narrative text")
    lof.reports.ctr("2026-12-01", "2026-12-20")
    lof.reports.list
    lof.reports.download(12, "csv")
    lof.webhooks.list
    lof.webhooks.create("https://hooks.bank.ng/lof", %w[case.opened recon.break])
    lof.webhooks.test(3)
    lof.webhooks.deliveries(3)
    lof.webhooks.delete(3)
    lof.screen("Ada Obi", kind: "person", dob: "1980-01-02", country: "NG", threshold: 90)
    lof.screen_status
    lof.screen_lists.list
    lof.screen_lists.create("staff", [{ "name" => "A B" }])
    lof.screen_lists.delete(4)
    lof.vault.tokenize("bvn", "22212345678")
    lof.vault.detokenize("lofv_ABCDEFGHIJKLMNOPQRSTUVWXYZ", "dispute 123")
    lof.vault.delete("lofv_ABCDEFGHIJKLMNOPQRSTUVWXYZ")
    lof.vault.stats
    lof.vault.rotate
    lof.audit.append("staff:1", "limit.change", "acct:9", { "to" => 5000 }, at: "2026-12-20T10:00:00Z")
    lof.audit.list(from_seq: 5, limit: 50)
    lof.audit.verify
    lof.audit.export(from_seq: 3)
    lof.rules.list
    lof.rules.create({ "name" => "r", "when" => { "==" => [{ "var" => "event" }, "login"] }, "then" => { "decision" => "review" } })
    lof.rules.update(2, { "enabled" => false })
    lof.rules.delete(2)
    lof.rules.test({ "when" => true }, { "event" => "login" })
    lof.bot.classify({ "ip" => "1.2.3.4", "user_agent" => "x" })
    lof.bot.verify("lofc_#{'a' * 30}", ip: "1.2.3.4", user_agent: "ua")
    lof.net.events([{ "ip" => "1.2.3.4", "path" => "/x", "status" => 404, "ua" => "u", "at" => 1 }])
    lof.net.bundle_key
    lof.ai.inspect_text("input", "hello")
    lof.ai.tool_guard("transfer", { "amount_kobo" => 5 }, "u1")
    lof.consortium_reports
    sig = @log.map { |q| "#{q[:method]} #{q[:path].delete_prefix(BASE)}#{"?#{q[:query]}" unless q[:query].empty?}" }
    assert_equal [
      "GET /cases?status=open&limit=10&offset=5", "GET /cases/7", "POST /cases/7/assign", "POST /cases/7/notes", "POST /cases/7/resolve",
      "POST /reports/str", "POST /reports/ctr", "GET /reports", "GET /reports/12/download?format=csv",
      "GET /webhooks", "POST /webhooks", "POST /webhooks/3/test", "GET /webhooks/3/deliveries", "DELETE /webhooks/3",
      "POST /screen", "GET /screen/status", "GET /screen/lists", "POST /screen/lists", "DELETE /screen/lists/4",
      "POST /vault/tokenize", "POST /vault/detokenize", "DELETE /vault/lofv_ABCDEFGHIJKLMNOPQRSTUVWXYZ", "GET /vault/stats", "POST /vault/rotate",
      "POST /audit/events", "GET /audit/events?from_seq=5&limit=50", "GET /audit/verify", "GET /audit/export?from_seq=3",
      "GET /rules", "POST /rules", "PUT /rules/2", "DELETE /rules/2", "POST /rules/test",
      "POST /bot/classify", "POST /bot/verify", "POST /net/events", "POST /net/bundle-key", "POST /ai/inspect", "POST /ai/tool-guard",
      "GET /consortium/reports"
    ], sig
    assert_equal({ "assignee_email" => "officer@bank.ng" }, @log[2][:body])
    assert_equal({ "resolution" => "confirmed_fraud", "note" => "verified", "report_to_consortium" => true, "category" => "mule" }, @log[4][:body])
    assert_equal({ "case_ids" => [7, 8], "narrative" => "narrative text" }, @log[5][:body])
    assert_equal({ "name" => "Ada Obi", "kind" => "person", "dob" => "1980-01-02", "country" => "NG", "threshold" => 90 }, @log[14][:body])
    assert_equal({ "to" => 5000 }, @log[24][:body]["data"])
    write_idx = [2, 3, 4, 5, 6, 10, 11, 13, 14, 17, 19, 20, 21, 23, 24, 29, 30, 31]
    refute(write_idx.any? { |i| @log[i][:headers]["idempotency-key"].to_s.empty? }, "every write carries an Idempotency-Key")
    assert_nil @log[0][:headers]["idempotency-key"]
    assert_nil @log[23][:raw]
    assert_nil @log[36][:raw]
  end

  def test_v2_refusals_send_nothing
    lof = fake_client.lof
    assert_raises(Lof::Error) { lof.cases.resolve(1, "maybe") }
    assert_raises(Lof::Error) { lof.cases.list(status: "weird") }
    assert_raises(Lof::Error) { lof.cases.note(1, "  ") }
    assert_raises(Lof::Error) { lof.cases.get("../admin") }
    assert_raises(Lof::Error) { lof.webhooks.delete("..") }
    assert_raises(Lof::Error) { lof.webhooks.create("http://x.ng/h", ["case.opened"]) }
    assert_raises(Lof::Error) { lof.webhooks.create("https://x.ng/h", ["nope"]) }
    assert_raises(Lof::Error) { lof.reports.download(1, "exe") }
    assert_raises(Lof::Error) { lof.reports.str([], "x") }
    assert_raises(Lof::Error) { lof.vault.tokenize("passport", "x") }
    assert_raises(Lof::Error) { lof.vault.detokenize("lofv_ABCDEFGHIJKLMNOPQRSTUVWXYZ", " ") }
    assert_raises(Lof::Error) { lof.vault.detokenize("x", "why") }
    assert_raises(Lof::Error) { lof.screen("x", kind: "robot") }
    assert_raises(Lof::Error) { lof.screen("x", threshold: 101) }
    assert_raises(Lof::Error) { lof.audit.append("a", "b", "c", { "x" => 1.5 }) }
    assert_raises(Lof::Error) { lof.bot.verify("abc") }
    assert_raises(Lof::Error) { lof.net.events([]) }
    assert_raises(Lof::Error) { lof.ai.tool_guard("transfer", { "amount_kobo" => 1.5 }, "u") }
    assert_empty @log
  end

  def test_vault_refuses_card_numbers
    lof = fake_client.lof
    assert_raises(Lof::Error) { lof.vault.tokenize("free_text", "4111 1111 1111 1111") }
    refute Linearjeph::LofVaultApi.card_number?("4111 1111 1111 1112")
    assert Linearjeph::LofVaultApi.card_number?("4111-1111-1111-1111")
    assert_empty @log
  end

  def test_v2_writes_retry_with_same_key
    @script["POST #{BASE}/cases/9/assign"] = [503, { "error" => { "code" => "busy", "message" => "x" } }]
    @script["POST #{BASE}/cases/9/notes"] = [404, { "error" => { "code" => "not_found", "message" => "no" } }]
    lof = fake_client(retries: 2).lof
    assert_raises(Linearjeph::ApiError) { lof.cases.assign(9, "a@b.ng") }
    assert_equal 3, @log.size
    assert_equal 1, @log.map { |q| q[:headers]["idempotency-key"] }.uniq.size
    @log.clear
    assert_raises(Linearjeph::ApiError) { lof.cases.note(9, "x") }
    assert_equal 1, @log.size
  end

  def test_reports_namespace_and_consortium_reports
    lof = fake_client.lof
    assert_instance_of Linearjeph::LofReportsApi, lof.reports
    lof.consortium_reports
    assert_equal "GET #{BASE}/consortium/reports", "#{@log[0][:method]} #{@log[0][:path]}"
  end

  WH_BODY = '{"id":"evt_1","type":"case.opened","created_at":"2026-12-20T10:00:00Z","data":{}}'

  def wh_header(t = NOW, secret = "whsec_test_secret", body = WH_BODY) = "t=#{t},v1=#{OpenSSL::HMAC.hexdigest('SHA256', secret, "#{t}.#{body}")}"

  def test_webhook_verify
    w = Linearjeph::LofWebhooksApi
    assert w.verify("whsec_test_secret", WH_BODY, wh_header, NOW + 10)
    assert fake_client.lof.webhooks.verify("whsec_test_secret", WH_BODY, { "content-type" => "x", "Lof-Signature" => wh_header }, NOW + 10)
    refute w.verify("whsec_test_secret", "#{WH_BODY} ", wh_header, NOW + 10)
    refute w.verify("whsec_other", WH_BODY, wh_header, NOW + 10)
    refute w.verify("whsec_test_secret", WH_BODY, wh_header, NOW + 400)
    refute w.verify("whsec_test_secret", WH_BODY, {}, NOW)
  end

  def chain
    z = "0" * 64
    e1 = { "seq" => 1, "at" => "2026-12-20T10:00:00Z", "actor" => "staff:1", "action" => "login", "target" => "acct:1", "data" => {}, "prev_hash" => z }
    e1["hash"] = Digest::SHA256.hexdigest(%(#{z}\n{"action":"login","actor":"staff:1","at":"2026-12-20T10:00:00Z","data":{},"seq":1,"target":"acct:1"}))
    e2 = { "seq" => 2, "at" => "2026-12-20T10:05:00Z", "actor" => "staff:2", "action" => "limit.change", "target" => "acct:1", "data" => { "from" => 1000, "to" => 5000, "note" => "é/ok" }, "prev_hash" => e1["hash"] }
    e2["hash"] = Digest::SHA256.hexdigest(%(#{e1['hash']}\n{"action":"limit.change","actor":"staff:2","at":"2026-12-20T10:05:00Z","data":{"from":1000,"note":"é/ok","to":5000},"seq":2,"target":"acct:1"}))
    e3 = { "seq" => 3, "at" => "2026-12-20T10:06:00Z", "actor" => "staff:2", "action" => "pnd.remove", "target" => "acct:2", "data" => { "ok" => true, "tags" => %w[a b] }, "prev_hash" => e2["hash"] }
    e3["hash"] = Digest::SHA256.hexdigest(%(#{e2['hash']}\n{"action":"pnd.remove","actor":"staff:2","at":"2026-12-20T10:06:00Z","data":{"ok":true,"tags":["a","b"]},"seq":3,"target":"acct:2"}))
    [e1, e2, e3]
  end

  def test_audit_chain_verifies_and_locates_tampering
    c = chain
    a = Linearjeph::LofAuditApi
    assert_equal({ ok: true, head_seq: 3, head_hash: c[2]["hash"], first_bad_seq: nil }, a.verify_chain(c))
    assert_equal c[1]["hash"], a.hash_event(c[0]["hash"], c[1])
    bad = Marshal.load(Marshal.dump(c))
    bad[1]["data"]["to"] = 9_999_999
    assert_equal 2, a.verify_chain(bad)[:first_bad_seq]
    bad = Marshal.load(Marshal.dump(c))
    bad[0]["actor"] = "attacker"
    assert_equal 1, a.verify_chain(bad)[:first_bad_seq]
    assert_equal 3, a.verify_chain([c[0], c[2]])[:first_bad_seq]
    refute a.verify_chain([c[1], c[0], c[2]])[:ok]
    refute a.verify_chain([c[0].merge("prev_hash" => "1" * 64)])[:ok]
    assert a.verify_chain([c[1], c[2]])[:ok]
  end

  def test_audit_chain_anchor_and_text_inputs
    c = chain
    a = Linearjeph::LofAuditApi
    assert a.verify_chain(c, expected_head: c[2]["hash"])[:ok]
    refute a.verify_chain(c, expected_head: c[1]["hash"])[:ok]
    assert_equal({ ok: true, head_seq: nil, head_hash: nil, first_bad_seq: nil }, a.verify_chain([]))
    lines = c.map { |e| JSON.generate(e) }.join("\n")
    assert a.verify_chain(lines)[:ok]
    assert a.verify_chain("[#{lines.tr("\n", ',')}]")[:ok]
    refute a.verify_chain("not json")[:ok]
  end

  # ---- bundle client ----------------------------------------------------------------------------------------------

  def bundle_json(version, key = BKEY) = JSON.generate(Lof::Bundle.sign({ "version" => version, "issued_at" => "now", "routes" => [{ "pattern" => "/x", "rules" => { "waf" => "block" } }] }, key))

  def test_bundle_client_caches_revalidates_and_resists_replay
    clk = 1000
    @script["GET #{BASE}/net/policy-bundle"] = lambda { |*|
      inm = @log.last[:headers]["if-none-match"]
      inm == '"v1"' ? [304, "", { "etag" => '"v1"' }] : [200, bundle_json(1), { "ETag" => '"v1"' }]
    }
    bc = Lof::BundleClient.new(fake_client.lof, BKEY, ttl: 60, clock: -> { clk })
    assert_equal 1, bc.get["version"]
    assert_equal 1, bc.get["version"]
    assert_equal 1, @log.size
    clk = 1100
    bc.get
    assert_equal ['"v1"', 2], [@log[1][:headers]["if-none-match"], @log.size]
    assert_equal 1, bc.get["version"]
    @script["GET #{BASE}/net/policy-bundle"] = [200, bundle_json(2, "lofbk_#{'Z' * 43}"), { "etag" => '"v2"' }]
    clk = 1200
    assert_equal 1, bc.get["version"]
    assert_includes bc.last_error, "signature"
    @script["GET #{BASE}/net/policy-bundle"] = [200, bundle_json(0), {}]
    clk = 1300
    assert_equal 1, bc.get["version"]
    @script["GET #{BASE}/net/policy-bundle"] = [200, bundle_json(5), {}]
    clk = 1400
    assert_equal 5, bc.get["version"]
    @script["GET #{BASE}/net/policy-bundle"] = [500, { "error" => { "code" => "boom", "message" => "x" } }]
    clk = 1500
    assert_equal 5, bc.get["version"]
    assert_equal 5.0, @log.last[:timeout]
  end

  def test_bundle_client_without_a_bundle
    @script["GET #{BASE}/net/policy-bundle"] = [500, { "error" => { "code" => "boom", "message" => "x" } }]
    assert_nil Lof::BundleClient.new(fake_client.lof, BKEY, clock: -> { 1 }).get
    assert_raises(Lof::Error) { Lof::BundleClient.new(fake_client.lof, "nope") }
  end

  # ---- guard ------------------------------------------------------------------------------------------------------

  GBUNDLE = Lof::Bundle.sign({ "version" => 1, "routes" => [
                                { "id" => 21, "pattern" => "/blocked/**", "rules" => { "ip_deny" => ["198.51.100.0/24"] } },
                                { "id" => 22, "pattern" => "/pay/**", "rules" => { "bots" => "block", "assess_event" => "transfer", "waf" => "block" } },
                                { "id" => 23, "pattern" => "/secure", "rules" => { "require_challenge" => true } },
                                { "id" => 24, "pattern" => "/limited", "rules" => { "rate" => { "per_ip" => 2, "window_s" => 60 } } }
                              ] }, BKEY)

  def guard(**o)
    @logs ||= []
    logs = @logs
    Lof::Guard.new(fake_client.lof, **{ bundle: GBUNDLE, report_events: false, logger: ->(l, m, _c = {}) { logs << "#{l}: #{m}" } }.merge(o))
  end

  def rq(**o) = { method: "GET", path: "/ok", ip: "102.89.33.7", headers: { "User-Agent" => "Mozilla/5.0" }, query: {}, body: "" }.merge(o)

  def test_guard_allows_and_adds_headers
    r = guard.handle(rq)
    assert r[:allow]
    assert_equal ["allow", 200], [r[:decision], r[:status]]
    assert_match(/\Alofreq_\h{20}\z/, r[:headers]["LOF-Request-Id"])
    assert r[:headers].key?("Content-Security-Policy")
    assert_includes r[:headers]["Content-Security-Policy"], r[:csp_nonce]
    refute_equal r[:request_id], guard.handle(rq)[:request_id]
  end

  def test_guard_blocks_from_the_bundle
    r = guard.handle(rq(path: "/blocked/x", ip: "198.51.100.9"))
    refute r[:allow]
    assert_equal [403, "route:21.ip_deny"], [r[:status], r[:rule]]
    assert_includes r[:body], r[:request_id]
    assert_equal "application/json", r[:headers]["Content-Type"]
    assert_includes r[:headers]["Cache-Control"], "no-store"
  end

  def test_guard_challenge_and_pass_verification
    g = guard
    r = g.handle(rq(path: "/secure"))
    assert_equal ["challenge", 401, "required"], [r[:decision], r[:status], r[:headers]["LOF-Challenge"]]
    @script["POST #{BASE}/bot/verify"] = [200, { "valid" => true, "bot_score" => 5, "verdict" => "human" }]
    tok = "lofc_#{'a' * 40}"
    assert g.handle(rq(path: "/secure", headers: { "User-Agent" => "UA", "LOF-Pass" => tok }))[:allow]
    assert_equal({ "token" => tok, "ip" => "102.89.33.7", "user_agent" => "UA" }, @log.last[:body])
    new_tok = "lofc_#{'d' * 40}"
    assert g.handle(rq(path: "/secure", headers: { "LOF-Challenge-Token" => new_tok, "LOF-Pass" => tok }))[:allow]
    assert_equal new_tok, @log.last[:body]["token"], "LOF-Challenge-Token wins over the LOF-Pass alias"
    assert g.handle(rq(path: "/secure", headers: { "Cookie" => "a=1; lof_pass=lofc_#{'c' * 40}" }))[:allow]
    n = @log.size
    assert_equal "challenge", g.handle(rq(path: "/secure", headers: { "LOF-Pass" => "junk" }))[:decision]
    assert_equal n, @log.size, "a malformed pass never reaches the network"
    @script["POST #{BASE}/bot/verify"] = [200, { "valid" => false, "verdict" => "bot" }]
    assert_equal "challenge", g.handle(rq(path: "/secure", headers: { "LOF-Pass" => "lofc_#{'b' * 40}" }))[:decision]
  end

  def test_guard_bot_verdict_and_classify_privacy
    @script["POST #{BASE}/bot/classify"] = [200, { "verdict" => "bot", "bot_score" => 95 }]
    r = guard.handle(rq(method: "POST", path: "/pay/1", headers: { "User-Agent" => "python-requests", "Cookie" => "sid=secret", "Authorization" => "Bearer t", "X-Api-Key" => "k", "Accept" => "*/*" }))
    refute r[:allow]
    assert_equal "route:22.bots", r[:rule]
    sent = @log.first[:body]
    assert_equal ["102.89.33.7", "/pay/1", "*/*"], [sent["ip"], sent["path"], sent["headers"]["accept"]]
    %w[cookie authorization x-api-key].each { |h| refute sent["headers"].key?(h), h }
  end

  def test_guard_tarpit
    @script["POST #{BASE}/bot/classify"] = [200, { "verdict" => "bot" }]
    r = guard(tarpit: true, tarpit_ms: 1500).handle(rq(path: "/pay/1"))
    assert_equal ["tarpit", 403, 1500], [r[:decision], r[:status], r[:delay_ms]]
  end

  def assess_calls = @log.select { |q| q[:path].end_with?("/assess") }

  def test_guard_assess_decisions
    @script["POST #{BASE}/bot/classify"] = [200, { "verdict" => "human" }]
    @script["POST #{BASE}/assess"] = [200, { "decision" => "allow", "assessment_id" => "asm_1" }]
    g = guard
    r = g.handle(rq(method: "POST", path: "/pay/1", account: "user-77"))
    assert r[:allow]
    a = assess_calls.first
    assert_equal ["transfer", "102.89.33.7", "user-77", r[:request_id]], [a[:body]["event"], a[:body]["ip"], a[:body]["user_ref"], a[:body]["event_id"]]
    assert_equal r[:request_id], a[:headers]["idempotency-key"]
    assert_in_delta 0.8, a[:timeout], 0.001
    { "deny" => [false, 403], "step_up" => [false, 401] }.each do |dec, (allow, status)|
      @script["POST #{BASE}/assess"] = [200, { "decision" => dec }]
      x = g.handle(rq(method: "POST", path: "/pay/1"))
      assert_equal [allow, status], [x[:allow], x[:status]], dec
    end
    @script["POST #{BASE}/assess"] = [200, { "decision" => "review" }]
    x = g.handle(rq(method: "POST", path: "/pay/1"))
    assert_equal ["review", true], [x[:headers]["LOF-Decision"], x[:allow]]
    refute guard(review_action: "block").handle(rq(method: "POST", path: "/pay/1"))[:allow]
  end

  def test_guard_assess_builder_and_float_refusal
    @script["POST #{BASE}/bot/classify"] = [200, { "verdict" => "human" }]
    @script["POST #{BASE}/assess"] = [200, { "decision" => "allow" }]
    guard(assess_builder: ->(_r, _e) { { "amount_kobo" => 250_000, "identifiers" => [{ "kind" => "bvn", "token" => "lofh1_x" }] } }).handle(rq(method: "POST", path: "/pay/1"))
    assert_equal [250_000, "bvn"], [assess_calls.first[:body]["amount_kobo"], assess_calls.first[:body]["identifiers"][0]["kind"]]
    @log.clear
    r = guard(assess_builder: ->(_r, _e) { { "amount_kobo" => 12.5 } }).handle(rq(method: "POST", path: "/pay/1"))
    assert r[:allow]
    assert_empty assess_calls
  end

  def test_guard_assess_routes_without_a_bundle
    @script["POST #{BASE}/assess"] = [200, { "decision" => "deny" }]
    g = Lof::Guard.new(fake_client.lof, assess_routes: { "/api/transfers" => "transfer" }, report_events: false)
    refute g.handle(rq(method: "POST", path: "/api/transfers"))[:allow]
    assert g.handle(rq(path: "/api/other"))[:allow]
  end

  def test_guard_waf_modes
    q = { "q" => "1' UNION SELECT password FROM users --" }
    r = Lof::Guard.new(fake_client.lof, waf: "block", report_events: false).handle(rq(query: q))
    assert_equal [false, "waf", 403], [r[:allow], r[:rule], r[:status]]
    r = Lof::Guard.new(fake_client.lof, report_events: false).handle(rq(query: { "q" => "<script>alert(1)</script>" }))
    assert r[:allow]
    assert_includes r[:flags], "waf_report"
    json = Lof::Guard.new(fake_client.lof, waf: "block", report_events: false)
    refute json.handle(rq(method: "POST", headers: { "Content-Type" => "application/json" }, body: '{"note":{"a":"<script>alert(1)</script>"}}'))[:allow]
    assert Lof::Guard.new(fake_client.lof, waf: "off", report_events: false).handle(rq(query: { "q" => "<script>" }))[:allow]
  end

  def test_guard_body_limit
    g = Lof::Guard.new(fake_client.lof, max_body_bytes: 100, report_events: false)
    r = g.handle(rq(method: "POST", body: "a" * 101))
    assert_equal [false, 413, "body_limit"], [r[:allow], r[:status], r[:rule]]
    assert_equal 413, g.handle(rq(method: "POST", headers: { "Content-Length" => "5000" }, body: "x"))[:status]
  end

  def test_guard_csrf
    opts = { csrf: { secret: SECRET, session: ->(_r) { "sess-1" }, except: ["/webhooks/**"] }, report_events: false }
    g = Lof::Guard.new(fake_client.lof, **opts)
    tok = Lof::Csrf.issue("sess-1", SECRET)
    assert_equal "csrf", g.handle(rq(method: "POST"))[:rule]
    assert g.handle(rq)[:allow]
    assert g.handle(rq(method: "POST", headers: { "X-CSRF-Token" => tok, "Cookie" => "lof_csrf=#{tok}" }))[:allow]
    refute g.handle(rq(method: "POST", headers: { "X-CSRF-Token" => tok }))[:allow]
    other = Lof::Csrf.issue("sess-2", SECRET)
    refute g.handle(rq(method: "POST", headers: { "X-CSRF-Token" => other, "Cookie" => "lof_csrf=#{other}" }))[:allow]
    assert g.handle(rq(method: "POST", path: "/webhooks/lof"))[:allow]
  end

  def test_guard_rate_limits
    g = Lof::Guard.new(fake_client.lof, rate: { limit: 2, window: 60, store: Lof::MemoryStore.new(clock: -> { 1000 }) }, report_events: false)
    assert_equal [200, 200, 429], Array.new(3) { g.handle(rq)[:status] }
    r = g.handle(rq)
    assert_equal ["60", "rate_limited"], [r[:headers]["Retry-After"], r[:decision]]
    assert g.handle(rq(ip: "102.89.33.8"))[:allow]
    bg = guard
    assert_equal [200, 200, 429], Array.new(3) { bg.handle(rq(path: "/limited"))[:status] }
  end

  def test_guard_fails_open_by_default
    @script["POST #{BASE}/bot/classify"] = [200, { "verdict" => "human" }]
    @script["POST #{BASE}/assess"] = [503, { "error" => { "code" => "down", "message" => "x" } }]
    r = guard.handle(rq(method: "POST", path: "/pay/1"))
    assert r[:allow]
    assert(@logs.any? { |l| l.start_with?("warning") })
    @script["GET #{BASE}/net/policy-bundle"] = [500, { "error" => { "code" => "boom", "message" => "x" } }]
    assert guard(bundle: Lof::BundleClient.new(fake_client.lof, BKEY)).handle(rq)[:allow]
    soft = guard(now: -> { raise "clock" })
    assert soft.handle(rq(path: "/limited"))[:allow]
    hard = guard(now: -> { raise "clock" }, fail_open: false).handle(rq(path: "/limited"))
    assert_equal [false, 503, "5"], [hard[:allow], hard[:status], hard[:headers]["Retry-After"]]
    assert guard(headers: { nonce: "x" }).handle(rq)[:allow]
  end

  def test_guard_reports_events_in_batches
    g = guard(report_events: true)
    g.handle(rq(path: "/blocked/x", ip: "198.51.100.9", headers: { "User-Agent" => "scanner/1" }))
    g.handle(rq(path: "/ok"))
    assert_empty @log
    g.flush_events
    batch = @log.first[:body]["events"]
    assert_equal [1, 2], [@log.size, batch.size]
    assert_equal [403, "scanner/1", "/blocked/x"], [batch[0]["status"], batch[0]["ua"], batch[0]["path"]]
    @log.clear
    g.flush_events
    assert_empty @log
  end

  # ---- Rack middleware and Rails concern -------------------------------------------------------------------------

  def env(method, path, headers = {}, body = "")
    e = { "REQUEST_METHOD" => method, "PATH_INFO" => path, "QUERY_STRING" => "", "REMOTE_ADDR" => "102.89.33.7", "rack.input" => StringIO.new(body) }
    headers.each { |k, v| e["HTTP_#{k.upcase.tr('-', '_')}"] = v }
    e
  end

  def test_rack_middleware_allow_and_block
    seen = nil
    app = lambda { |e|
      seen = e
      [200, { "X-App" => "yes" }, ["ok"]]
    }
    mw = Linearjeph::Lof::Rack.new(app, guard)
    status, headers, body = mw.call(env("GET", "/ok", { "User-Agent" => "UA" }))
    assert_equal [200, ["ok"], "yes"], [status, body, headers["X-App"]]
    assert headers.key?("LOF-Request-Id") && headers.key?("Content-Security-Policy")
    assert_match(/\Alofreq_/, seen["lof.request_id"])
    status, headers, body = mw.call(env("GET", "/secure", { "User-Agent" => "UA" }))
    assert_equal [401, "required"], [status, headers["LOF-Challenge"]]
    assert_equal body.first.bytesize.to_s, headers["Content-Length"]
    assert_equal "challenge_required", JSON.parse(body.first).dig("error", "code")
  end

  def test_rack_middleware_does_not_override_app_headers_and_rewinds_body
    app = ->(e) { [200, { "Content-Security-Policy" => "default-src 'none'" }, [e["rack.input"].read]] }
    _, headers, body = Linearjeph::Lof::Rack.new(app, guard).call(env("POST", "/ok", { "Content-Type" => "text/plain" }, "payload"))
    assert_equal "default-src 'none'", headers["Content-Security-Policy"]
    assert_equal ["payload"], body
  end

  def test_rack_middleware_account_and_proxy_ip
    g = guard
    mw = Linearjeph::Lof::Rack.new(->(_e) { [200, {}, ["ok"]] }, g, ip_header: "X-Forwarded-For")
    e = env("GET", "/blocked/x", { "X-Forwarded-For" => "198.51.100.77, 1.1.1.1" })
    assert_equal 403, mw.call(e)[0]
  end

  class FakeController
    attr_reader :rendered, :response, :request

    class FakeResponse
      attr_reader :h

      def initialize = @h = {}
      def set_header(k, v) = @h[k] = v
      def get_header(k) = @h[k]
    end

    FakeRequest = Struct.new(:env, :request_method, :path, :query_parameters, :remote_ip, :raw_post, :content_type)

    def self.before_actions = (@before ||= [])

    def self.before_action(name) = before_actions << name

    include Linearjeph::Lof::Rails::Guarded

    def initialize(method, path, headers = {})
      env = headers.to_h { |k, v| ["HTTP_#{k.upcase.tr('-', '_')}", v] }
      @request = FakeRequest.new(env, method, path, {}, "102.89.33.7", "", nil)
      @response = FakeResponse.new
    end

    def render(json:, status:) = @rendered = [status, json]
  end

  def test_rails_concern_registers_before_action_and_guards
    assert_equal [:lof_guard!], FakeController.before_actions
    Linearjeph::Lof::Rails.guard = guard
    c = FakeController.new("GET", "/ok", { "User-Agent" => "UA" })
    c.lof_guard!
    assert_nil c.rendered
    assert c.response.h.key?("LOF-Request-Id")
    assert_match(/\Alofreq_/, c.request.env["lof.request_id"])
    b = FakeController.new("GET", "/blocked/x", { "User-Agent" => "UA" })
    b.request.instance_variable_set(:@remote_ip, nil)
    blocked = Class.new(FakeController) { def lof_request = super.merge(ip: "198.51.100.5") }.new("GET", "/blocked/x")
    blocked.lof_guard!
    assert_equal 403, blocked.rendered[0]
    assert_equal "blocked", blocked.rendered[1].dig("error", "code")
    assert blocked.response.h.key?("LOF-Request-Id")
  ensure
    Linearjeph::Lof::Rails.guard = nil
  end

  def test_rails_concern_without_a_guard_is_a_noop
    Linearjeph::Lof::Rails.guard = nil
    c = FakeController.new("GET", "/ok")
    c.lof_guard!
    assert_nil c.rendered
  end

  # ---- extras -----------------------------------------------------------------------------------------------------

  def test_kobo_check
    assert_equal 250_000, Lof::Kobo.check(250_000)
    assert_equal 250_000, Lof::Kobo.check("250000")
    assert_equal 0, Lof::Kobo.check(0)
    [12.5, 12.0, "12.50", "1e3", " 5", "+5", "5 ", true, nil, [], "", "abc", "007", "9223372036854775808", -5, "-5", Float::NAN, Float::INFINITY].each do |bad|
      refute Lof::Kobo.valid?(bad), bad.inspect
    end
    assert_equal(-5, Lof::Kobo.check(-5, allow_negative: true))
    assert_equal((2**63) - 1, Lof::Kobo.check("9223372036854775807"))
  end

  def test_kobo_type_refuses_floats
    t = Lof::KoboType.new
    assert_equal :kobo, t.type
    assert_equal 2500, t.cast("2500")
    assert_equal 2500, t.serialize(2500)
    assert_equal 2500, t.deserialize("2500")
    assert_nil t.cast(nil)
    assert_raises(Lof::Error) { t.cast(12.5) }
    assert_raises(Lof::Error) { t.serialize("12.50") }
    refute Lof::KoboType.register!, "no ActiveRecord loaded"
  end

  class FakeErrors
    attr_reader :list

    def initialize = @list = []
    def add(attr, msg) = @list << [attr, msg]
  end

  def test_kobo_validator
    rec = Struct.new(:errors).new(FakeErrors.new)
    v = Lof::KoboValidator.new(min: 100, max: 1000)
    { 50 => false, 100 => true, 1000 => true, 1001 => false, 12.5 => false, "12.50" => false }.each do |val, ok|
      rec.errors.list.clear
      v.validate_each(rec, :amount_kobo, val)
      assert_equal ok, rec.errors.list.empty?, val.inspect
    end
    rec.errors.list.clear
    v.validate_each(rec, :amount_kobo, 12.5)
    assert_includes rec.errors.list.first[1], "whole number of kobo"
  end

  def test_redact_text
    r = Lof::Redact
    assert_equal "bvn [ID REDACTED] ok", r.text("bvn 22212345678 ok")
    assert_equal "call [PHONE REDACTED] now", r.text("call 08031234567 now")
    assert_equal "call [PHONE REDACTED] now", r.text("call +234 803 123 4567 now")
    assert_equal "mail a***@example.ng please", r.text("mail ada@example.ng please")
    assert_equal "card [CARD REDACTED] end", r.text("card 4111 1111 1111 1111 end")
    refute_includes r.text("ref 4111 1111 1111 1112"), "CARD"
    assert_equal "account no: [ACCOUNT REDACTED]", r.text("account no: 0123456789")
    assert_equal "key ljk_[REDACTED]", r.text("key ljk_abcdefgh12345678")
    assert_equal "Authorization: Bearer [REDACTED]", r.text("Authorization: Bearer abcdefghijklmnop")
    assert_equal "t=[JWT REDACTED]", r.text("t=#{Lof::Jwt.sign({ 'exp' => NOW }, SECRET)}")
    assert_equal "transfer of 5000 kobo done in 12 ms", r.text("transfer of 5000 kobo done in 12 ms")
  end

  def test_redact_value_and_logger_formatter
    v = Lof::Redact.value({ "password" => "hunter2", "note" => "bvn 22212345678", "nested" => { "pin" => "1234", "ok" => "fine" }, api_key: "abc" })
    assert_equal({ "password" => "[REDACTED]", "note" => "bvn [ID REDACTED]", "nested" => { "pin" => "[REDACTED]", "ok" => "fine" }, api_key: "[REDACTED]" }, v)
    io = StringIO.new
    logger = Logger.new(io)
    logger.formatter = Lof::RedactingFormatter.new
    logger.info("user ada@example.ng called from 08031234567")
    assert_includes io.string, "a***@example.ng"
    assert_includes io.string, "[PHONE REDACTED]"
    refute_includes io.string, "ada@example.ng"
  end

  def test_idempotency_replay_mismatch_and_errors
    store = Lof::Idempotency::MemoryStore.new(clock: -> { 1000 })
    runs = 0
    work = lambda {
      runs += 1
      [201, { "X" => "1" }, '{"id":"tx1"}']
    }
    a1 = Lof::Idempotency.run(store, "key-12345678", 'POST /transfers {"a":1}', &work)
    a2 = Lof::Idempotency.run(store, "key-12345678", 'POST /transfers {"a":1}', &work)
    assert_equal [false, true, 1, '{"id":"tx1"}', 201], [a1[:replayed], a2[:replayed], runs, a2[:body], a2[:status]]
    assert_equal "true", a2[:headers]["Idempotent-Replayed"]
    assert_equal 422, Lof::Idempotency.run(store, "key-12345678", 'POST /transfers {"a":2}', &work)[:status]
    assert_equal 400, Lof::Idempotency.run(store, "x", "p", &work)[:status]
    inflight = Lof::Idempotency::MemoryStore.new(clock: -> { 1000 })
    inflight.begin("key-aaaaaaaa", OpenSSL::Digest::SHA256.hexdigest("p"), 60)
    assert_equal 409, Lof::Idempotency.run(inflight, "key-aaaaaaaa", "p", &work)[:status]
  end

  def test_idempotency_5xx_exceptions_and_expiry
    s = Lof::Idempotency::MemoryStore.new(clock: -> { 1000 })
    n = 0
    Lof::Idempotency.run(s, "key-bbbbbbbb", "p") { n += 1; [500, {}, "x"] }
    Lof::Idempotency.run(s, "key-bbbbbbbb", "p") { n += 1; [200, {}, "y"] }
    assert_equal 2, n
    ex = Lof::Idempotency::MemoryStore.new(clock: -> { 1000 })
    assert_raises(RuntimeError) { Lof::Idempotency.run(ex, "key-cccccccc", "p") { raise "x" } }
    assert_nil ex.get("key-cccccccc")
    now = 1000
    exp = Lof::Idempotency::MemoryStore.new(clock: -> { now })
    runs = 0
    Lof::Idempotency.run(exp, "key-dddddddd", "p", ttl: 100) { runs += 1; [200, {}, "a"] }
    now = 1200
    Lof::Idempotency.run(exp, "key-dddddddd", "p", ttl: 100) { runs += 1; [200, {}, "a"] }
    assert_equal 2, runs
  end

  def test_idempotency_rack_middleware
    calls = 0
    app = ->(_e) { [201, { "Content-Type" => "application/json" }, [%({"id":"tx#{calls += 1}"})]] }
    mw = Linearjeph::Lof::IdempotencyRack.new(app, Lof::Idempotency::MemoryStore.new)
    e = ->(body = "{}") { env("POST", "/transfers", { "Idempotency-Key" => "key-12345678" }, body) }
    s1, _, b1 = mw.call(e.call)
    s2, h2, b2 = mw.call(e.call)
    assert_equal [201, 201, b1, "true", 1], [s1, s2, b2, h2["Idempotent-Replayed"], calls]
    assert_equal 422, mw.call(e.call('{"other":1}'))[0]
    assert_equal 201, mw.call(env("POST", "/transfers"))[0]
    assert_equal 400, Linearjeph::Lof::IdempotencyRack.new(app, Lof::Idempotency::MemoryStore.new, required: true).call(env("POST", "/transfers"))[0]
    assert_equal 201, Linearjeph::Lof::IdempotencyRack.new(app, Lof::Idempotency::MemoryStore.new).call(env("GET", "/transfers"))[0]
  end

  def test_client_helpers_used_by_guards
    c = fake_client
    c.with_options(timeout: 0.8, retries: 0) { c.get("/x") }
    assert_in_delta 0.8, @log.last[:timeout], 0.001
    c.get("/y")
    assert_in_delta 30, @log.last[:timeout], 0.001
    @script["GET /z"] = [200, "{}", { "ETag" => '"abc"' }]
    c.download("/z", nil, { "If-None-Match" => '"q"' })
    assert_equal '"abc"', c.last_headers["etag"]
    assert_equal '"q"', @log.last[:headers]["if-none-match"]
  end
end
