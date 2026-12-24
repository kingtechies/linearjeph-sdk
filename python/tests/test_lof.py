import hashlib
import hmac
import json
import os
import sys

import pytest

import linearjeph
from linearjeph import ApiError, lof
from linearjeph.lof import crypto, money, nuban
from test_products import KEY, fake, lj, run_cli  # noqa: F401  (fixtures)

HERE = os.path.dirname(__file__)
V = json.load(open(os.path.join(HERE, "fixtures", "lof-vectors.json")))
_repo_vectors = os.path.join(HERE, "..", "..", "..", "docs", "lof", "vectors.json")
if os.path.exists(_repo_vectors):  # the shared contract file wins when it is in the checkout
    V = json.load(open(_repo_vectors))


def tok(kind, value):
    return next(t["token"] for t in V["tokenize"] if t["kind"] == kind and t["value"] == value)


BVN_TOKEN = tok("bvn", "22212345678")


# ------------------------------------------------------------------------------------------------ vectors
@pytest.mark.parametrize("t", V["tokenize"], ids=lambda t: "%s-%s" % (t["kind"], t["value"]))
def test_tokenize_vectors(t):
    assert lof.normalize(t["kind"], t["value"]) == t["normalized"]
    assert lof.tokenize(t["kind"], t["value"]) == t["token"]
    assert t["token"].startswith("lofh1_") and len(t["token"]) == 70


@pytest.mark.parametrize("t", V["tokenize_invalid"], ids=lambda t: "%s-%s" % (t["kind"], t["value"]))
def test_tokenize_invalid(t):
    with pytest.raises(lof.LofError) as ei:
        lof.tokenize(t["kind"], t["value"])
    assert t["value"] == "" or t["value"] not in str(ei.value)


def test_tokenize_type_and_kind_errors():
    with pytest.raises(TypeError):
        lof.tokenize("bvn", 22212345678)
    with pytest.raises(lof.LofError):
        lof.tokenize("passport", "A1234567")


@pytest.mark.parametrize("t", V["mask"], ids=lambda t: t["kind"])
def test_mask_vectors(t):
    assert lof.mask(t["kind"], t["value"]) == t["masked"]


@pytest.mark.parametrize("t", V["money_parse"], ids=lambda t: t["input"])
def test_money_parse_vectors(t):
    got = money.parse(t["input"])
    assert got == t["kobo"] and type(got) is int


@pytest.mark.parametrize("text", V["money_parse_invalid"])
def test_money_parse_invalid(text):
    with pytest.raises(ValueError):
        money.parse(text)


@pytest.mark.parametrize("bad", [12.3, 0.0, float("nan"), 1e3, 12, None, b"12.30", True])
def test_money_parse_rejects_non_strings(bad):
    with pytest.raises(TypeError):
        money.parse(bad)


@pytest.mark.parametrize("t", V["money_format"], ids=lambda t: t["text"])
def test_money_format_vectors(t):
    assert money.format(t["kobo"]) == t["text"]


def test_money_format_rejects_float():
    with pytest.raises(TypeError):
        money.format(12.5)


@pytest.mark.parametrize("t", V["allocate"], ids=lambda t: "%d-%s" % (t["total"], t["ratios"]))
def test_allocate_vectors(t):
    parts = money.allocate(t["total"], t["ratios"])
    assert parts == t["parts"] and sum(parts) == t["total"]


def test_allocate_always_sums_and_rejects_floats():
    for total in (0, 1, 7, 100, 12345):
        for ratios in ([1], [1, 1, 1], [5, 3, 2], [0, 1], [7, 7, 7, 7]):
            assert sum(money.allocate(total, ratios)) == total
    with pytest.raises(TypeError):
        money.allocate(100.0, [1, 1])
    with pytest.raises(TypeError):
        money.allocate(100, [0.5, 0.5])
    with pytest.raises(ValueError):
        money.allocate(100, [0, 0])


@pytest.mark.parametrize("t", V["fee_bps"], ids=lambda t: "%d@%d" % (t["amount_kobo"], t["bps"]))
def test_fee_bps_vectors(t):
    assert money.fee_bps(t["amount_kobo"], t["bps"]) == t["fee_kobo"]


def test_checked_arithmetic():
    assert money.add(1, 2) == 3 and money.sub(1, 2) == -1
    with pytest.raises(OverflowError):
        money.add(money.INT64_MAX, 1)
    with pytest.raises(OverflowError):
        money.sub(money.INT64_MIN, 1)
    with pytest.raises(OverflowError):
        money.fee_bps(money.INT64_MAX, 10000 * 2)
    with pytest.raises(TypeError):
        money.add(1, 0.5)
    with pytest.raises(TypeError):
        money.sub(True, 1)


@pytest.mark.parametrize("t", V["nuban"], ids=lambda t: "%s-%s" % (t["bank_code"], t["account"]))
def test_nuban_vectors(t):
    assert nuban.valid(t["bank_code"], t["account"]) is t["valid"]


def test_nuban_check_digit():
    assert nuban.check_digit("058", "012345678") == 5
    assert nuban.check_digit("000058", "012345678") == 5
    with pytest.raises(ValueError):
        nuban.check_digit("058", "12345")
    assert nuban.valid("058", "012345678") is False and nuban.valid("058", 123) is False


def test_webhook_vectors():
    w = V["webhook"]
    assert crypto.verify_webhook(w["secret"], w["body"], w["header"], w["now"], w["tolerance_s"]) is w["valid"]
    assert crypto.verify_webhook(w["secret"], w["body"].encode(), w["header"], w["now"]) is True
    assert crypto.verify_webhook(w["secret"], w["tampered_body"], w["header"], w["now"]) is False
    assert crypto.verify_webhook(w["secret"], w["body"], w["header"], w["expired_now"]) is False
    assert crypto.verify_webhook(w["secret"], w["body"], w["header"], w["timestamp"] + 300) is True
    assert crypto.verify_webhook("wrong", w["body"], w["header"], w["now"]) is False
    for junk in ("", "t=abc,v1=00", "v1=" + "0" * 64, "t=1766232000", None):
        assert crypto.verify_webhook(w["secret"], w["body"], junk, w["now"]) is False


def test_webhook_default_now_uses_the_clock(monkeypatch):
    t = 1700000000
    sig = hmac.new(b"s", ("%d.body" % t).encode(), hashlib.sha256).hexdigest()
    header = "t=%d,v1=%s" % (t, sig)
    monkeypatch.setattr(crypto.time, "time", lambda: t + 10)
    assert crypto.verify_webhook("s", "body", header) is True
    monkeypatch.setattr(crypto.time, "time", lambda: t + 1000)
    assert crypto.verify_webhook("s", "body", header) is False


# ------------------------------------------------------------------------------------------------ crypto
def test_hash_pin_scrypt_format_and_verify(monkeypatch):
    monkeypatch.setattr(crypto, "_argon2", lambda: None)
    stored = crypto.hash_pin("1234")
    parts = stored.split("$")
    assert parts[:4] == ["scrypt", "32768", "8", "1"] and len(parts) == 6
    assert crypto.verify_pin("1234", stored) is True
    assert crypto.verify_pin("1235", stored) is False
    assert crypto.hash_pin("1234") != stored  # random salt
    for bad in ("", "scrypt$x", "scrypt$32768$8$1$!!$!!", "scrypt$3$8$1$AAAA$AAAA", "scrypt$1099511627776$8$1$AAAA$AAAA", None):
        assert crypto.verify_pin("1234", bad) is False
    with pytest.raises(TypeError):
        crypto.hash_pin(1234)


def test_argon2_used_when_installed():
    pytest.importorskip("argon2")
    stored = crypto.hash_pin("0420")
    assert stored.startswith("$argon2id$") and crypto.verify_pin("0420", stored) and not crypto.verify_pin("0421", stored)


def test_argon2_hash_without_library_raises_a_hint(monkeypatch):
    monkeypatch.setattr(crypto, "_argon2", lambda: None)
    with pytest.raises(ImportError, match="argon2-cffi"):
        crypto.verify_pin("1", "$argon2id$v=19$m=65536,t=3,p=4$c29tZXNhbHQ$aGFzaA")


KEY32 = bytes(range(32))


def test_seal_open_roundtrip_and_tamper():
    pytest.importorskip("cryptography")
    s = crypto.seal(KEY32, "secret data", b"row-1")
    assert s.startswith("lofe1.") and len(s.split(".")) == 3
    assert crypto.open_sealed(KEY32, s, b"row-1") == b"secret data"
    assert crypto.open is crypto.open_sealed
    assert crypto.seal(KEY32, "secret data", b"row-1") != s  # fresh nonce
    with pytest.raises(ValueError):
        crypto.open_sealed(KEY32, s, b"row-2")
    with pytest.raises(ValueError):
        crypto.open_sealed(bytes(32), s, b"row-1")
    head, nonce, ct = s.split(".")
    flipped = ct[:-4] + ("AAAA" if ct[-4:] != "AAAA" else "BBBB")
    with pytest.raises(ValueError):
        crypto.open_sealed(KEY32, ".".join([head, nonce, flipped]), b"row-1")
    with pytest.raises(ValueError):
        crypto.open_sealed(KEY32, "nope", b"")
    with pytest.raises(ValueError):
        crypto.seal(b"short", "x")


def test_seal_without_cryptography_raises_import_hint(monkeypatch):
    for name in [m for m in sys.modules if m == "cryptography" or m.startswith("cryptography.")]:
        monkeypatch.setitem(sys.modules, name, None)
    monkeypatch.setitem(sys.modules, "cryptography", None)
    monkeypatch.setitem(sys.modules, "cryptography.hazmat.primitives.ciphers.aead", None)
    with pytest.raises(ImportError, match="pip install cryptography"):
        crypto.seal(KEY32, "x")
    with pytest.raises(ImportError, match="pip install cryptography"):
        crypto.open_sealed(KEY32, "lofe1.AA.AA")


# ------------------------------------------------------------------------------------------------ client
def test_namespace_and_exports():
    c = linearjeph.Client(api_key=KEY)
    assert c.lof.__class__.__name__ == "LofApi" and linearjeph.lof is lof
    assert linearjeph.__version__ == "1.7.0"


DECISION = {"assessment_id": "asm_1", "decision": "allow", "score": 120, "algorithm": "lof-lattice/1"}


def test_assess_tokenises_values_and_sends_idempotency_key(fake, lj):
    fake.on("POST", "/api/v1/lof/assess", (200, DECISION))
    r = lj.lof.assess(event="transfer", event_id="tx_9001", user_ref="u1", ip="102.89.33.7", amount_kobo=250000, kyc_tier=1,
                      identifiers=[{"kind": "bvn", "value": "222-1234-5678"}, {"kind": "phone", "token": tok("phone", "08031234567")}],
                      device={"id": "a1b2c3-device", "new": False},
                      beneficiary={"identifiers": [{"kind": "account", "value": "058:0123456789"}], "new": True})
    assert r == DECISION
    call = fake.calls[0]
    assert call["headers"]["Idempotency-Key"] == "tx_9001" and call["auth"] == "Bearer " + KEY
    b = call["body"]
    assert b["identifiers"][0] == {"kind": "bvn", "token": BVN_TOKEN}
    assert b["device"] == {"new": False, "token": tok("device", "a1b2c3-device")}
    assert b["beneficiary"]["identifiers"][0]["token"] == tok("account", "058:0123456789")
    raw = json.dumps(b)
    for secret in ("22212345678", "222-1234-5678", "0123456789", "a1b2c3-device"):
        assert secret not in raw


def test_assess_validation_and_float_rejection(fake, lj):
    with pytest.raises(ValueError):
        lj.lof.assess(event="nope", event_id="x")
    with pytest.raises(ValueError):
        lj.lof.assess(event="login")
    with pytest.raises(TypeError, match="kobo"):
        lj.lof.assess(event="transfer", event_id="x", amount_kobo=2500.0)
    with pytest.raises(TypeError):
        lj.lof.assess(event="transfer", event_id="x", amount_kobo=True)
    with pytest.raises(TypeError):
        lj.lof.ledger_snapshot("2026-12-20", [{"ref": "w", "kind": "settlement", "balance_kobo": 10.5}], 10)
    with pytest.raises(TypeError):
        lj.lof.sweep("a", "b", 99.99, "2026-12-20T00:00:00Z", "r1")
    with pytest.raises(lof.LofError):
        lj.lof.assess(event="login", event_id="x", identifiers=[{"kind": "bvn", "token": "22212345678"}])
    with pytest.raises(lof.LofError):
        lj.lof.assess(event="login", event_id="x", identifiers=[{"kind": "bvn", "value": "123"}])
    assert fake.calls == []  # nothing was sent


def test_post_retried_on_429_and_5xx_with_same_key(fake, lj):
    fake.on("POST", "/api/v1/lof/assess", (429, {"error": {"code": "rate_limited", "message": "slow"}}, {"Retry-After": "0"}),
            (503, {"error": {"code": "down", "message": "x"}}), (200, DECISION))
    assert lj.lof.assess(event="login", event_id="e1")["decision"] == "allow"
    assert len(fake.calls) == 3
    assert {c["headers"]["Idempotency-Key"] for c in fake.calls} == {"e1"}


def test_error_not_retried_for_4xx(fake, lj):
    fake.on("POST", "/api/v1/lof/assess", (402, {"error": {"code": "plan_required", "message": "Subscribe to LOF."}}))
    with pytest.raises(ApiError) as ei:
        lj.lof.assess(event="login", event_id="e2")
    assert ei.value.status == 402 and ei.value.code == "plan_required" and len(fake.calls) == 1


def test_existing_writes_still_not_retried(fake, lj):
    fake.on("POST", "/api/v1/fixops/jobs", (503, {"error": {"code": "down", "message": "x"}}), (200, {"id": 1}))
    with pytest.raises(ApiError):
        lj.request("POST", "fixops/jobs", {"a": 1})
    assert len(fake.calls) == 1


def test_outcome_check_report(fake, lj):
    fake.on("POST", "/api/v1/lof/assessments/asm_1/outcome", (200, {"ok": True}))
    fake.on("POST", "/api/v1/lof/consortium/check", (200, {"hits": []}))
    fake.on("POST", "/api/v1/lof/consortium/reports", (201, {"id": 5, "status": "pending"}))
    assert lj.lof.outcome("asm_1", "fraud") == {"ok": True}
    assert fake.calls[0]["body"] == {"outcome": "fraud"} and fake.calls[0]["headers"]["Idempotency-Key"]
    with pytest.raises(ValueError):
        lj.lof.outcome("asm_1", "maybe")
    lj.lof.check(identifiers=[{"kind": "email", "value": " John.Doe+promo@GoogleMail.com "}], ips=["102.89.33.7"])
    assert fake.calls[1]["body"] == {"identifiers": [{"kind": "email", "token": tok("email", " John.Doe+promo@GoogleMail.com ")}],
                                     "ips": ["102.89.33.7"]}
    r = lj.lof.report("bvn", "mule", value="22212345678", description="cash out ring", evidence_refs=["case-1"],
                      occurred_at="2026-12-19T10:00:00Z")
    assert r["status"] == "pending"
    body = fake.calls[2]["body"]
    assert body["token"] == BVN_TOKEN and body["category"] == "mule" and "22212345678" not in json.dumps(body)
    lj.lof.report("ip", "attack_ip", ip="203.0.113.9")
    assert fake.calls[3]["body"]["ip"] == "203.0.113.9"
    with pytest.raises(ValueError):
        lj.lof.report("bvn", "spam", token=BVN_TOKEN)
    with pytest.raises(ValueError):
        lj.lof.report("bvn", "mule")


def test_ledger_policy_overview_posture(fake, lj):
    fake.on("POST", "/api/v1/lof/ledger/snapshots", (200, {"id": 1, "status": "balanced", "difference_kobo": 0}))
    fake.on("POST", "/api/v1/lof/ledger/sweeps", (201, {"id": 2}))
    fake.on("GET", "/api/v1/lof/policy", (200, {"deny": 850}))
    fake.on("PUT", "/api/v1/lof/policy", (200, {"deny": 800}))
    fake.on("GET", "/api/v1/lof/overview", (500, {"error": {"code": "x", "message": "x"}}), (200, {"decisions_24h": {}}))
    fake.on("POST", "/api/v1/lof/posture", (200, {"score": 71}))
    fake.on("GET", "/api/v1/lof/posture", (200, {"score": 70}))
    fake.on("GET", "/api/v1/lof/assessments", (200, {"count": 0, "results": []}))
    snap = lj.lof.ledger_snapshot("2026-12-20", [{"ref": "w", "kind": "customer_wallets", "balance_kobo": 100}], 100, tolerance_kobo=0)
    assert snap["status"] == "balanced"
    assert fake.calls[0]["body"]["bank_balance_kobo"] == 100
    with pytest.raises(ValueError):
        lj.lof.ledger_snapshot("d", [{"ref": "w", "kind": "other", "balance_kobo": 1}], 1)
    assert lj.lof.sweep("settlement", "sweep", 5000, "2026-12-20T01:00:00Z", "swp-1")["id"] == 2
    assert fake.calls[1]["headers"]["Idempotency-Key"] == "sweep-swp-1"
    assert lj.lof.policy_get() == {"deny": 850}
    assert lj.lof.policy_put({"deny": 800, "new_device_cap_kobo": 2000000}) == {"deny": 800}
    put = [c for c in fake.calls if c["method"] == "PUT"][0]
    assert put["headers"]["Idempotency-Key"] and put["body"]["deny"] == 800
    with pytest.raises(TypeError):
        lj.lof.policy_put({"new_device_cap_kobo": 1.5})
    assert lj.lof.overview() == {"decisions_24h": {}}  # GET retried past the 500
    assert lj.lof.posture({"schema": "lof.manifest/1"}) == {"score": 71}
    assert lj.lof.posture() == {"score": 70}
    assert lj.lof.assessments(decision="deny", limit=5)["count"] == 0
    assert "decision=deny" in [c for c in fake.calls if c["path"].startswith("/api/v1/lof/assessments")][0]["path"]


def test_cli_posture_and_overview(fake):
    fake.on("GET", "/api/v1/lof/posture", (200, {"score": 66, "results": [
        {"rule_id": "MON-001", "status": "red", "severity": "red", "title": "Floats for money"},
        {"rule_id": "OK-1", "status": "green", "severity": "amber", "title": "fine"}]}))
    code, out, err = run_cli(fake, "lof", "posture")
    assert code == 0 and "MON-001" in out and "OK-1" not in out and "score 66" in out
    fake.on("GET", "/api/v1/lof/overview", (200, {"decisions_24h": {"allow": 4}}))
    code, out, err = run_cli(fake, "lof", "overview", "--json")
    assert code == 0 and json.loads(out)["decisions_24h"]["allow"] == 4


def test_base64_is_standard_padded(monkeypatch):
    import base64
    monkeypatch.setattr(crypto, "_argon2", lambda: None)
    salt_b64, hash_b64 = crypto.hash_pin("1234").split("$")[4:]
    assert len(base64.b64decode(salt_b64, validate=True)) == 16 and len(base64.b64decode(hash_b64, validate=True)) == 32
    assert salt_b64.endswith("==") and hash_b64.endswith("=") and not set(salt_b64 + hash_b64) & set("-_")
    pytest.importorskip("cryptography")
    _, nonce, ct = crypto.seal(KEY32, "abc", b"").split(".")
    assert len(base64.b64decode(nonce, validate=True)) == 12 and len(base64.b64decode(ct, validate=True)) == 3 + 16
