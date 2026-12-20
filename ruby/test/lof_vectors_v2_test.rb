# frozen_string_literal: true

require "minitest/autorun"
require "json"
$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
require "linearjeph"

# Runs every applicable case of docs/lof/vectors-v2.json and docs/lof/vectors-v2-firewall.json (falling back to
# test/vectors/ when the package is used outside the monorepo).
class LofVectorsV2Test < Minitest::Test
  Lof = Linearjeph::Lof

  def self.load_vectors(name)
    [File.expand_path("../../../docs/lof/#{name}", __dir__), File.join(__dir__, "vectors", name)].each do |p|
      return JSON.parse(File.read(p, encoding: "UTF-8")) if File.exist?(p)
    end
    raise "vector file #{name} not found in docs/lof or test/vectors"
  end

  V2 = load_vectors("vectors-v2.json")
  FW = load_vectors("vectors-v2-firewall.json")

  def test_canonical_json
    V2["canonical_json"].each { |c| assert_equal c["canonical"], Lof::Canonical.encode(c["input"]) }
    V2["canonical_json_invalid"].each do |c|
      assert_raises(Lof::Error, c["note"]) { Lof::Canonical.encode(JSON.parse(c["input_json"])) }
    end
  end

  def jwt_key(k)
    case k["type"]
    when "hmac" then k["value"]
    when "public_pem" then k["pem"]
    when "hmac_map" then k["keys"]
    else raise "unknown key type #{k['type']}"
    end
  end

  def test_jwt
    j = V2["jwt"]
    j["cases"].each do |c|
      o = c["options"]
      opts = { algorithms: o["algorithms"], now: o["now"] }
      opts[:issuer] = o["issuer"] if o["issuer"]
      opts[:audience] = o["audience"] if o["audience"]
      opts[:leeway] = o["leeway"] if o["leeway"]
      opts[:max_age] = o["max_age"] if o["max_age"]
      e = c["expect"]
      if e["ok"]
        assert_equal e["payload"], Lof::Jwt.verify(c["token"], jwt_key(c["key"]), **opts), c["name"]
      else
        err = assert_raises(Lof::JwtError, c["name"]) { Lof::Jwt.verify(c["token"], jwt_key(c["key"]), **opts) }
        assert_equal e["code"], err.code, c["name"]
      end
    end
  end

  def test_session
    s = V2["session"]
    s["cases"].each do |c|
      assert_equal c["token"], Lof::Session.sign(c["value"], s["secret"], c["ttl"], c["now"]) if c["now"]
      r = Lof::Session.verify_full(c["token"], s["secret"], c["verify_at"])
      if c["expect"]["ok"]
        assert_equal({ value: c["expect"]["value"], iat: c["expect"]["iat"], exp: c["expect"]["exp"] }, r)
      else
        assert_nil r
      end
    end
  end

  def test_csrf
    c = V2["csrf"]
    c["cases"].each do |x|
      assert_equal x["token"], Lof::Csrf.issue(x["session_id"], c["secret"], nonce: x["nonce"])
      assert_equal x["valid"], Lof::Csrf.verify(x["verify_session_id"], c["secret"], x["token"])
    end
  end

  def test_request_signing
    r = V2["request_signing"]
    r["cases"].each do |x|
      assert_equal x["valid"], Lof::RequestSigning.verify(r["secret"], x["method"], x["path"], x["body"], x["header"], now: x["verify_at"]), x.inspect
    end
    x = r["cases"][0]
    assert_equal({ "LOF-Signature" => x["header"] }, Lof::RequestSigning.sign(x["method"], x["path"], x["body"], r["secret"], now: x["t"]))
  end

  def test_bundle
    b = V2["bundle"]
    body = b["bundle"].reject { |k, _| k == "signature" }
    assert_equal b["canonical"], Lof::Canonical.encode(body)
    assert_equal b["bundle"], Lof::Bundle.verify(b["bundle"], b["key"])
    assert_equal b["bundle"], Lof::Bundle.sign(body, b["key"])
    assert_equal false, b["tampered_valid"]
    assert_raises(Lof::Error) { Lof::Bundle.verify(b["bundle"].merge("version" => 43), b["key"]) }
  end

  def test_audit_chain
    a = V2["audit_chain"]
    r = Linearjeph::LofAuditApi.verify_chain(a["events"])
    assert_equal [true, a["head_hash"]], [r[:ok], r[:head_hash]]
    assert_equal a["tampered_first_bad_seq"], Linearjeph::LofAuditApi.verify_chain(a["tampered_events"])[:first_bad_seq]
    assert_equal a["gap_first_bad_seq"], Linearjeph::LofAuditApi.verify_chain(a["gap_events"])[:first_bad_seq]
  end

  def test_glob_v2
    V2["glob"].each { |g| assert_equal g["match"], Lof::Policy.glob_match?(g["pattern"], g["path"]), g.inspect }
  end

  # ---- firewall -------------------------------------------------------------------------------------------------

  def test_firewall_signatures
    FW["signature_cases"].each do |c|
      assert_equal c["canonical"], Lof::Canonical.encode(c["bundle"].reject { |k, _| k == "signature" }), c["name"]
      if c["valid"]
        assert_equal c["bundle"], Lof::Bundle.verify(c["bundle"], c["key"]), c["name"]
      else
        assert_raises(Lof::Error, c["name"]) { Lof::Bundle.verify(c["bundle"], c["key"]) }
      end
    end
    FW["bundles"].each do |name, b|
      assert_equal b, Lof::Bundle.verify(b, FW["bundle_key"]), name if b.key?("signature")
    end
  end

  def test_firewall_globs
    FW["glob_cases"].each { |g| assert_equal g["match"], Lof::Policy.glob_match?(g["pattern"], g["path"]), g.inspect }
  end

  def test_firewall_cases
    FW["cases"].each do |c|
      got = Lof::Policy.decide(FW["bundles"].fetch(c["bundle"]), c["request"])
      want = c["expect"]
      assert_equal want, { "decision" => got[:decision], "rule" => got[:rule], "reason" => got[:reason] }, "#{c['name']} #{c['request'].inspect}"
    end
  end
end
