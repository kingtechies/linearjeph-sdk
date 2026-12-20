"""Shared cross-language vectors: docs/lof/vectors-v2.json (canonical JSON, JWT, session, CSRF, request signing, bundle
signature, audit chain, glob) and docs/lof/vectors-v2-firewall.json (bundle signatures, glob, 102 request -> decision
cases from the server evaluator). A missing file is a failure, not a skip: these are the contract."""
import json
import os

import pytest

from linearjeph.lof import audit, bundle as bun, csrf, firewall, jwt, reqsign, session
from linearjeph.lof._util import canonical
from linearjeph.lof.policy import CompiledBundle, match_pattern

HERE = os.path.dirname(os.path.abspath(__file__))
_DIRS = [os.path.join(HERE, "..", "..", "..", "docs", "lof"), os.path.join(HERE, "fixtures")]  # repo docs, then a packaged copy


def _load(name):
    for d in _DIRS:
        path = os.path.join(d, name)
        if os.path.exists(path):
            with open(path, encoding="utf-8") as fh:
                return json.load(fh)
    raise AssertionError("%s not found in docs/lof or tests/fixtures" % name)


V = _load("vectors-v2.json")
F = _load("vectors-v2-firewall.json")


# ------------------------------------------------------------------------------------------------ firewall
@pytest.mark.parametrize("case", F["signature_cases"], ids=lambda c: c["name"])
def test_firewall_signature(case):
    assert canonical({k: v for k, v in case["bundle"].items() if k != "signature"}) == case["canonical"]
    assert firewall.verify(case["key"], case["bundle"]) is case["valid"]
    if case["key"].startswith("lofbk_") and len(case["key"]) == 49:
        assert bun.verify_bundle(case["bundle"], case["key"]) is case["valid"]


@pytest.mark.parametrize("case", F["glob_cases"], ids=lambda c: "%s %s" % (c["pattern"], c["path"]))
def test_firewall_glob(case):
    assert firewall.glob_match(case["pattern"], case["path"]) is case["match"]
    assert match_pattern(case["pattern"], case["path"]) is case["match"]


@pytest.mark.parametrize("case", F["cases"], ids=lambda c: c["name"])
def test_firewall_decision(case):
    b = F["bundles"][case["bundle"]]
    assert firewall.evaluate(b, case["request"]) == case["expect"]
    assert CompiledBundle(b).decide(case["request"]) == case["expect"]


def test_firewall_case_count():
    assert len(F["cases"]) == 102


# ------------------------------------------------------------------------------------------------ v2: canonical JSON
@pytest.mark.parametrize("case", V["canonical_json"])
def test_canonical_json(case):
    assert canonical(case["input"]) == case["canonical"]


@pytest.mark.parametrize("case", V["canonical_json_invalid"])
def test_canonical_json_rejects_floats(case):
    with pytest.raises(ValueError):
        canonical(json.loads(case["input_json"]))


# ------------------------------------------------------------------------------------------------ v2: JWT
def _key(k):
    if k["type"] == "hmac":
        return k["value"]
    if k["type"] == "public_pem":
        return k["pem"]
    return dict(k["keys"])


@pytest.mark.parametrize("case", V["jwt"]["cases"], ids=lambda c: c["name"])
def test_jwt(case):
    o = case["options"]
    kw = dict(issuer=o.get("issuer"), audience=o.get("audience"), max_age=o.get("max_age"), leeway=o.get("leeway") or 0,
              now=o["now"])
    if case["key"]["type"] == "public_pem" and "cryptography" not in _installed():
        pytest.skip("needs the optional cryptography package")
    if case["expect"]["ok"]:
        assert jwt.verify(case["token"], _key(case["key"]), o["algorithms"], **kw) == case["expect"]["payload"]
    else:
        with pytest.raises(jwt.JwtError) as ei:
            jwt.verify(case["token"], _key(case["key"]), o["algorithms"], **kw)
        assert ei.value.wire_code == case["expect"]["code"]


def _installed():
    try:
        import cryptography  # noqa: F401
        return ["cryptography"]
    except ImportError:
        return []


# ------------------------------------------------------------------------------------------------ v2: session, CSRF, request signing
@pytest.mark.parametrize("case", V["session"]["cases"])
def test_session(case):
    secret = V["session"]["secret"]
    if "now" in case:
        assert session.sign(case["value"], secret, ttl=case["ttl"], now=case["now"]) == case["token"]
    exp = case["expect"]
    if exp["ok"]:
        assert session.verify(case["token"], secret, now=case["verify_at"]) == exp["value"]
    else:
        with pytest.raises(session.SessionError):
            session.verify(case["token"], secret, now=case["verify_at"])


@pytest.mark.parametrize("case", V["csrf"]["cases"])
def test_csrf(case):
    secret = V["csrf"]["secret"]
    assert csrf.issue(case["session_id"], secret, nonce=case["nonce"]) == case["token"]
    assert csrf.is_valid(case["token"], case["verify_session_id"], secret) is case["valid"]


@pytest.mark.parametrize("case", V["request_signing"]["cases"])
def test_request_signing(case):
    secret = V["request_signing"]["secret"]
    hdr = {reqsign.SIG_HEADER: case["header"]}
    assert reqsign.verify_request(case["method"], case["path"], case["body"], hdr, secret, now=case["verify_at"]) is case["valid"]
    if case["valid"]:
        assert reqsign.sign_request(case["method"], case["path"], case["body"], secret, timestamp=case["t"])[reqsign.SIG_HEADER] == case["header"]


# ------------------------------------------------------------------------------------------------ v2: bundle, audit chain, glob
def test_bundle_vector():
    b = V["bundle"]
    body = {k: v for k, v in b["bundle"].items() if k != "signature"}
    assert bun.canonical_bundle(b["bundle"]) == b["canonical"] == canonical(body)
    assert bun.sign_bundle(b["bundle"], b["key"]) == b["bundle"]["signature"]
    assert bun.verify_bundle(b["bundle"], b["key"]) is True
    tampered = dict(b["bundle"], version=b["bundle"]["version"] + 1)
    assert bun.verify_bundle(tampered, b["key"]) is b["tampered_valid"]
    assert CompiledBundle(b["bundle"]).version == 42


def test_audit_chain_vectors():
    a = V["audit_chain"]
    res = audit.verify_chain(a["events"])
    assert res["ok"] and res["head_hash"] == a["head_hash"] and a["genesis"] == audit.GENESIS
    bad = audit.verify_chain(a["tampered_events"])
    assert bad["ok"] is False and bad["first_bad_seq"] == a["tampered_first_bad_seq"]
    gap = audit.verify_chain(a["gap_events"])
    assert gap["ok"] is False and gap["first_bad_seq"] == a["gap_first_bad_seq"]


@pytest.mark.parametrize("case", V["glob"], ids=lambda c: "%s %s" % (c["pattern"], c["path"]))
def test_v2_glob(case):
    assert firewall.glob_match(case["pattern"], case["path"]) is case["match"]
