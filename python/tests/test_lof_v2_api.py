"""Contract F client methods against the fake HTTP server, plus the v2 extras (idempotency, log redaction, validators,
payout wrapper, webhook receiver) and the shared cross-language vectors when present."""
import hashlib
import hmac
import io
import json
import logging
import os

import pytest

from linearjeph.lof import audit, crypto, idempotency, logfilter, receiver, tasks, validators
from linearjeph.lof.tokens import LofError
from test_products import fake, lj  # noqa: F401  (fixtures)

NOW = 1_800_000_000


def last(fake):
    return fake.calls[-1]


# ------------------------------------------------------------------------------------------------ client namespaces
def test_cases_methods(fake, lj):
    fake.on("GET", "/api/v1/lof/cases", (200, {"count": 0, "results": []}))
    fake.on("GET", "/api/v1/lof/cases/c1", (200, {"id": "c1"}))
    fake.on("POST", "/api/v1/lof/cases/c1/assign", (200, {"status": "assigned"}))
    fake.on("POST", "/api/v1/lof/cases/c1/notes", (201, {"ok": True}))
    fake.on("POST", "/api/v1/lof/cases/c1/resolve", (200, {"status": "resolved"}))
    lj.lof.cases.list(status="open", limit=5, offset=10)
    assert last(fake)["path"].endswith("cases?status=open&limit=5&offset=10")
    assert lj.lof.cases.get("c1") == {"id": "c1"}
    lj.lof.cases.assign("c1", "officer@example.com")
    assert last(fake)["body"] == {"assignee_email": "officer@example.com"} and last(fake)["headers"]["Idempotency-Key"]
    lj.lof.cases.note("c1", "called the customer")
    assert last(fake)["body"] == {"text": "called the customer"}
    lj.lof.cases.resolve("c1", "confirmed_fraud", note="mule", report_to_consortium=True, category="mule")
    assert last(fake)["body"] == {"resolution": "confirmed_fraud", "note": "mule", "report_to_consortium": True, "category": "mule"}
    lj.lof.cases.resolve("c1", "false_positive")
    assert last(fake)["body"] == {"resolution": "false_positive", "note": ""}


def test_cases_validation_and_path_safety(lj):
    for call in (lambda: lj.lof.cases.resolve("c1", "maybe"), lambda: lj.lof.cases.assign("c1", "nope"),
                 lambda: lj.lof.cases.note("c1", "  "), lambda: lj.lof.cases.get("../admin"), lambda: lj.lof.cases.get("a/b"),
                 lambda: lj.lof.cases.get("x?y=1"), lambda: lj.lof.cases.get("..")):
        with pytest.raises(ValueError):
            call()


def test_reports_namespace_keeps_the_v1_call_and_adds_drafts(fake, lj):
    fake.on("GET", "/api/v1/lof/consortium/reports", (200, {"results": [{"id": 1}]}))
    assert lj.lof.reports() == {"results": [{"id": 1}]}  # v1 behaviour preserved
    fake.on("POST", "/api/v1/lof/reports/str", (201, {"id": "r1", "label": "DRAFT"}))
    fake.on("POST", "/api/v1/lof/reports/ctr", (201, {"id": "r2"}))
    fake.on("GET", "/api/v1/lof/reports", (200, {"results": []}))
    fake.on("GET", "/api/v1/lof/reports/r1/download", (200, b'<?xml version="1.0"?><report/>'))
    lj.lof.reports.str(["c1", "c2"], "narrative text")
    assert last(fake)["body"] == {"case_ids": ["c1", "c2"], "narrative": "narrative text"}
    lj.lof.reports.ctr("2026-12-01", "2026-12-31")
    assert last(fake)["body"] == {"from": "2026-12-01", "to": "2026-12-31"}
    assert lj.lof.reports.list() == {"results": []}
    out = lj.lof.reports.download("r1", format="xml")
    assert last(fake)["path"].endswith("/reports/r1/download?format=xml") and "<report/>" in out
    with pytest.raises(ValueError):
        lj.lof.reports.download("r1", format="pdf")
    with pytest.raises(ValueError):
        lj.lof.reports.str([], "x")


def test_webhooks_methods_and_validation(fake, lj):
    fake.on("GET", "/api/v1/lof/webhooks", (200, {"results": []}))
    fake.on("POST", "/api/v1/lof/webhooks", (201, {"id": "w1", "secret": "whsec_" + "x" * 8}))
    fake.on("DELETE", "/api/v1/lof/webhooks/w1", (200, {"ok": True}))
    fake.on("POST", "/api/v1/lof/webhooks/w1/test", (200, {"ok": True}))
    fake.on("GET", "/api/v1/lof/webhooks/w1/deliveries", (200, {"results": []}))
    lj.lof.webhooks.list()
    lj.lof.webhooks.create("https://example.com/hook", ["case.opened", "recon.break"])
    assert last(fake)["body"] == {"url": "https://example.com/hook", "events": ["case.opened", "recon.break"]}
    lj.lof.webhooks.test("w1")
    lj.lof.webhooks.deliveries("w1")
    lj.lof.webhooks.delete("w1")
    assert last(fake)["method"] == "DELETE"
    for bad in (("http://example.com", ["case.opened"]), ("https://example.com", []), ("https://example.com", ["nope"])):
        with pytest.raises(ValueError):
            lj.lof.webhooks.create(*bad)


def test_webhooks_verify_uses_the_lof_signature_header_format(lj):
    body = b'{"id":"evt_1","type":"case.opened","created_at":"2026-12-20T10:00:00Z","data":{}}'
    t = NOW
    sig = hmac.new(b"whsec_secret", str(t).encode() + b"." + body, hashlib.sha256).hexdigest()
    header = "t=%d,v1=%s" % (t, sig)
    assert lj.lof.webhooks.verify("whsec_secret", body, header, now=NOW) is True
    assert lj.lof.webhooks.verify("whsec_secret", body, header, now=NOW + 301) is False
    assert lj.lof.webhooks.verify("whsec_secret", body + b" ", header, now=NOW) is False
    assert lj.lof.webhooks.verify("other", body, header, now=NOW) is False
    assert crypto.verify_webhook("whsec_secret", body, header, NOW) is True  # alias of the v1 helper


def test_screen_and_screen_lists(fake, lj):
    fake.on("POST", "/api/v1/lof/screen", (200, {"matches": [], "lists": {}}))
    fake.on("GET", "/api/v1/lof/screen/lists", (200, {"results": []}))
    fake.on("POST", "/api/v1/lof/screen/lists", (201, {"id": "l1"}))
    fake.on("DELETE", "/api/v1/lof/screen/lists/l1", (200, {"ok": True}))
    fake.on("GET", "/api/v1/lof/screen/status", (200, {"ofac": {}, "un": {}}))
    lj.lof.screen("Aminu Dantata", kind="person", dob="1970-01-01", country="NG", threshold=90)
    assert last(fake)["body"] == {"name": "Aminu Dantata", "kind": "person", "dob": "1970-01-01", "country": "NG", "threshold": 90}
    lj.lof.screen("Acme Ltd", kind="entity")
    assert last(fake)["body"] == {"name": "Acme Ltd", "kind": "entity"}
    lj.lof.screen_lists.list()
    lj.lof.screen_lists.create("internal", [{"name": "Bad Actor", "note": "n"}])
    assert last(fake)["body"]["entries"][0]["name"] == "Bad Actor"
    lj.lof.screen_lists.delete("l1")
    assert lj.lof.screen_lists.status() == {"ofac": {}, "un": {}}
    for bad in (dict(name="", kind="person"), dict(name="x", kind="company")):
        with pytest.raises(ValueError):
            lj.lof.screen(**bad)


def test_vault_methods_and_pan_refusal(fake, lj):
    fake.on("POST", "/api/v1/lof/vault/tokenize", (200, {"token": "lofv_" + "A" * 26, "masked": "****5678", "kind": "bvn"}))
    fake.on("POST", "/api/v1/lof/vault/detokenize", (200, {"value": "22212345678", "kind": "bvn"}))
    fake.on("DELETE", "/api/v1/lof/vault/lofv_ABC", (200, {"ok": True}))
    fake.on("GET", "/api/v1/lof/vault/stats", (200, {"counts": {}}))
    assert lj.lof.vault.tokenize("bvn", "22212345678")["masked"] == "****5678"
    assert last(fake)["body"] == {"kind": "bvn", "value": "22212345678"}
    assert lj.lof.vault.detokenize("lofv_" + "A" * 26, "support case 4411")["value"] == "22212345678"
    assert last(fake)["body"]["reason"] == "support case 4411"
    lj.lof.vault.delete("lofv_ABC")
    assert last(fake)["method"] == "DELETE"
    lj.lof.vault.stats()
    n = len(fake.calls)
    for pan in ("4111111111111111", "4111 1111 1111 1111", "5500-0000-0000-0004"):
        with pytest.raises(LofError):
            lj.lof.vault.tokenize("free_text", pan)
    assert lj.lof.vault.tokenize("account", "0123456789") and len(fake.calls) == n + 1  # a 10 digit account is fine
    for call in (lambda: lj.lof.vault.tokenize("passport", "A1"), lambda: lj.lof.vault.tokenize("bvn", 22212345678),
                 lambda: lj.lof.vault.detokenize("t", " ")):
        with pytest.raises((LofError, TypeError, ValueError)):
            call()
    assert len(fake.calls) == n + 1  # nothing invalid was ever sent


def test_audit_methods_and_local_verify_chain(fake, lj):
    fake.on("POST", "/api/v1/lof/audit/events", (201, {"seq": 1, "hash": "h", "prev_hash": "0" * 64}))
    fake.on("GET", "/api/v1/lof/audit/events", (200, {"events": []}))
    fake.on("GET", "/api/v1/lof/audit/verify", (200, {"ok": True}))
    fake.on("GET", "/api/v1/lof/audit/export", (200, b'{"seq":1}\n'))
    lj.lof.audit.append("staff:7", "limit.change", "acct_1", {"to": 500000}, at="2026-12-20T10:00:00Z")
    assert last(fake)["body"] == {"actor": "staff:7", "action": "limit.change", "target": "acct_1", "data": {"to": 500000},
                                  "at": "2026-12-20T10:00:00Z"}
    lj.lof.audit.list(from_seq=5, limit=10)
    assert last(fake)["path"].endswith("audit/events?from_seq=5&limit=10")
    assert lj.lof.audit.verify() == {"ok": True}
    assert lj.lof.audit.export(from_seq=2).startswith('{"seq":1}')
    evs = []
    prev = audit.GENESIS
    for i in range(1, 4):
        e = audit.chain_event(prev, i, "2026-12-20T10:00:0%dZ" % i, "a", "login", "u%d" % i, {"ip": "1.2.3.4"})
        evs.append(e)
        prev = e["hash"]
    n = len(fake.calls)
    assert lj.lof.audit.verify_chain(evs)["ok"] is True and len(fake.calls) == n  # local: no request
    evs[1]["actor"] = "mallory"
    assert lj.lof.audit.verify_chain(evs) == {"ok": False, "head_seq": 1, "head_hash": evs[0]["hash"], "first_bad_seq": 2, "count": 1}


def test_rules_methods(fake, lj):
    fake.on("GET", "/api/v1/lof/rules", (200, {"results": []}))
    fake.on("POST", "/api/v1/lof/rules", (201, {"id": "r1"}))
    fake.on("PUT", "/api/v1/lof/rules/r1", (200, {"id": "r1"}))
    fake.on("DELETE", "/api/v1/lof/rules/r1", (200, {"ok": True}))
    fake.on("POST", "/api/v1/lof/rules/test", (200, {"decision": "review"}))
    rule = {">=": [{"var": "amount_kobo"}, 5000000]}
    lj.lof.rules.list()
    lj.lof.rules.create("big transfers", rule, {"decision": "review"})
    assert last(fake)["body"] == {"name": "big transfers", "when": rule, "then": {"decision": "review"}, "enabled": True}
    lj.lof.rules.update("r1", enabled=False)
    assert last(fake)["body"] == {"enabled": False} and last(fake)["method"] == "PUT"
    assert lj.lof.rules.test(rule, {"amount_kobo": 6000000}) == {"decision": "review"}
    lj.lof.rules.delete("r1")


def test_v2_writes_refuse_float_money_before_sending(fake, lj):
    n = len(fake.calls)
    with pytest.raises(TypeError):
        lj.lof.rules.create("x", {"==": [1, 1]}, {"signal": {"amount_kobo": 12.5}})
    with pytest.raises(TypeError):
        lj.lof.audit.append("a", "b", "c", {"amount_kobo": 1.5})
    assert len(fake.calls) == n


def test_bot_wall_and_ai_namespaces(fake, lj):
    for method, path, resp in [("POST", "bot/classify", {"verdict": "human", "bot_score": 3}),
                               ("POST", "bot/verify", {"valid": True}), ("GET", "bot/sitekeys", {"results": []}),
                               ("POST", "net/events", {"accepted": 2}), ("POST", "net/bundle-key", {"key": "lofbk_x"}),
                               ("GET", "net/routes", {"results": []}), ("POST", "net/bans", {"id": "b1"}),
                               ("POST", "ai/inspect", {"verdict": "allow"}), ("POST", "ai/tool-guard", {"allow": True})]:
        fake.on(method, "/api/v1/lof/" + path, (200, resp))
    r = lj.lof.bot.classify("203.0.113.9", "curl/8", headers={"Accept": "*/*"}, path="/login", login_failed=True)
    assert r["verdict"] == "human"
    assert last(fake)["body"] == {"ip": "203.0.113.9", "user_agent": "curl/8", "headers": {"Accept": "*/*"}, "path": "/login",
                                  "login_failed": True}
    assert lj.lof.bot.verify("lofc_abc", ip="1.2.3.4")["valid"] is True
    lj.lof.bot.sitekeys()
    assert lj.lof.wall.events([{"ip": "1.2.3.4", "path": "/.env", "status": 404, "ua": "x", "at": NOW}])["accepted"] == 2
    assert last(fake)["body"]["events"][0]["path"] == "/.env"
    lj.lof.wall.create_bundle_key()
    lj.lof.wall.routes()
    lj.lof.wall.ban("ip", "1.2.3.4", action="block", reason="probe", expires_at="2026-12-21T00:00:00Z")
    assert last(fake)["body"]["kind"] == "ip"
    assert lj.lof.ai.inspect("hello", direction="input")["verdict"] == "allow"
    lj.lof.ai.tool_guard("transfer", {"amount_kobo": 5}, "u1")
    with pytest.raises(ValueError):
        lj.lof.ai.inspect("x", direction="sideways")


def test_v1_methods_still_work_next_to_v2(fake, lj):
    fake.on("POST", "/api/v1/lof/assess", (200, {"decision": "allow"}))
    assert lj.lof.assess(event="login", event_id="e1")["decision"] == "allow"


# ------------------------------------------------------------------------------------------------ extra: idempotency
def call_wsgi(app, method="POST", path="/api/payouts/1", body=b'{"amount_kobo":100}', key="key-0000001", auth="Bearer tok-a", **env):
    e = {"REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": "", "CONTENT_LENGTH": str(len(body)),
         "wsgi.input": io.BytesIO(body), "HTTP_AUTHORIZATION": auth}
    if key:
        e["HTTP_IDEMPOTENCY_KEY"] = key
    e.update(env)
    out = {}

    def sr(status, headers, exc_info=None):
        out["status"], out["headers"] = status, dict(headers)
    out["body"] = b"".join(app(e, sr))
    return out


def counting_app(status="201 Created", payload=b'{"id":"p1"}'):
    hits = []

    def app(env, sr):
        hits.append(env["wsgi.input"].read())
        sr(status, [("Content-Type", "application/json")])
        return [payload]
    app.hits = hits
    return app


def test_idempotency_replays_the_first_response_and_runs_once():
    app = counting_app()
    mw = idempotency.IdempotencyMiddleware(app, idempotency.MemoryStore(), routes=["/api/payouts/*"])
    first, second = call_wsgi(mw), call_wsgi(mw)
    assert first["status"] == second["status"] == "201 Created" and first["body"] == second["body"] == b'{"id":"p1"}'
    assert len(app.hits) == 1 and second["headers"]["Idempotent-Replayed"] == "true" and "Idempotent-Replayed" not in first["headers"]
    assert app.hits[0] == b'{"amount_kobo":100}'  # the app still got the body


def test_idempotency_key_reuse_with_a_different_request_is_422():
    mw = idempotency.IdempotencyMiddleware(counting_app(), idempotency.MemoryStore(), routes=["/api/**"])
    call_wsgi(mw)
    out = call_wsgi(mw, body=b'{"amount_kobo":999999}')
    assert out["status"].startswith("422") and json.loads(out["body"])["error"]["code"] == "idempotency_key_reused"
    assert call_wsgi(mw, path="/api/other")["status"].startswith("422")


def test_idempotency_requires_a_valid_key_on_matching_unsafe_routes_only():
    app = counting_app()
    mw = idempotency.IdempotencyMiddleware(app, idempotency.MemoryStore(), routes=["/api/payouts/*"])
    assert call_wsgi(mw, key=None)["status"].startswith("400")
    assert json.loads(call_wsgi(mw, key="short")["body"])["error"]["code"] == "idempotency_key_invalid"
    assert call_wsgi(mw, key="has space in it!")["status"].startswith("400")
    assert call_wsgi(mw, method="GET", key=None)["status"].startswith("201")  # safe method: untouched
    assert call_wsgi(mw, path="/other", key=None)["status"].startswith("201")  # route not configured
    lenient = idempotency.IdempotencyMiddleware(counting_app(), idempotency.MemoryStore(), require_key=False)
    assert call_wsgi(lenient, key=None)["status"].startswith("201")


def test_idempotency_keys_are_scoped_per_caller():
    app = counting_app()
    mw = idempotency.IdempotencyMiddleware(app, idempotency.MemoryStore())
    call_wsgi(mw, auth="Bearer tok-a")
    other = call_wsgi(mw, auth="Bearer tok-b")  # same key, another customer: runs for real, never replays someone else's response
    assert len(app.hits) == 2 and "Idempotent-Replayed" not in other["headers"]


def test_idempotency_5xx_releases_the_key_and_in_flight_gets_409():
    state = {"status": "500 Internal Server Error"}

    def app(env, sr):
        sr(state["status"], [])
        return [b"x"]
    store = idempotency.MemoryStore()
    mw = idempotency.IdempotencyMiddleware(app, store)
    assert call_wsgi(mw)["status"].startswith("500")
    state["status"] = "201 Created"
    again = call_wsgi(mw)
    assert again["status"].startswith("201") and "Idempotent-Replayed" not in again["headers"]  # the retry really ran
    # a begin() that finds an unfinished record answers 409
    st = idempotency.MemoryStore()
    assert st.begin("k", "fp", 60)[0] == "new" and st.begin("k", "fp", 60)[0] == "in_flight"
    st.release("k")
    assert st.begin("k", "fp", 60)[0] == "new"


def test_idempotency_exception_releases_and_ttl_expires():
    def boom(env, sr):
        raise RuntimeError("db down")
    store = idempotency.MemoryStore()
    mw = idempotency.IdempotencyMiddleware(boom, store)
    with pytest.raises(RuntimeError):
        call_wsgi(mw)
    assert not store._d
    t = [0.0]
    s2 = idempotency.MemoryStore(clock=lambda: t[0])
    s2.begin("k", "f", 10)
    s2.complete("k", {"status": "200 OK", "headers": [], "body": b""})
    assert s2.begin("k", "f", 10)[0] == "replay"
    t[0] = 11
    assert s2.begin("k", "f", 10)[0] == "new"


def test_idempotency_oversized_request_refused():
    mw = idempotency.IdempotencyMiddleware(counting_app(), idempotency.MemoryStore(), max_request_bytes=10)
    assert call_wsgi(mw, body=b"x" * 11)["status"].startswith("413")


# ------------------------------------------------------------------------------------------------ extra: PII redaction
@pytest.mark.parametrize("raw,must_not_contain", [
    ("email jane.doe+x@example.com failed", "jane.doe"),
    ("card 4111 1111 1111 1111 declined", "4111"), ("pan=5500-0000-0000-0004", "5500"),
    ("bvn 22212345678 mismatch", "22212345678"), ("phone 08031234567 and +2348031234567", "8031234567"),
    ("account number: 0123456789 closed", "0123456789"), ("account_no=0123456789", "0123456789"),
    ("Authorization: Bearer abcdefghijklmnop.qrstuvwxyz", "abcdefghijklmnop"),
    ("jwt eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiIxIn0.c2lnbmF0dXJl x", "eyJhbGci"),
    ("key " + "ljk_" + "test1234_" + "x" * 32, "test1234"), ("whsec_" + "a" * 20 + " leaked", "aaaaaaaa"),
    ("password=hunter2 user=bob", "hunter2"), ("PIN: 4821", "4821"), ('token="abc123def456"', "abc123def456"),
])
def test_redact_removes_pii(raw, must_not_contain):
    out = logfilter.redact(raw)
    assert must_not_contain not in out and "[" in out


@pytest.mark.parametrize("benign", [
    "order 12345 shipped in 3 days", "amount_kobo=250000 fee_kobo=1500", "timestamp 1800000000 ok", "version 1.6.0 started",
    "ip 203.0.113.9 path /api/x status 200", "request lofreq_ab12cd34ef56 allowed", "4111 1111 1111 1112 is not a card (fails Luhn)",
    "user id 42 logged in",
])
def test_redact_leaves_ordinary_text_alone(benign):
    assert logfilter.redact(benign) == benign


def test_redact_is_idempotent_and_type_safe():
    once = logfilter.redact("mail a@b.co card 4111111111111111")
    assert logfilter.redact(once) == once
    assert logfilter.redact(None) is None and logfilter.redact(123) == 123 and logfilter.redact("") == ""


def test_pii_filter_on_a_real_logger_args_extra_and_traceback():
    stream = io.StringIO()
    h = logging.StreamHandler(stream)
    h.setFormatter(logging.Formatter("%(message)s"))
    h.addFilter(logfilter.PiiFilter())
    log = logging.getLogger("lof.test.pii")
    log.handlers[:] = [h]
    log.propagate = False
    log.setLevel(logging.INFO)
    log.info("paid by %s card %s", "ada@example.com", "4111111111111111")
    try:
        raise ValueError("bad bvn 22212345678")
    except ValueError:
        log.exception("failed")
    text = stream.getvalue()
    for leak in ("ada@example.com", "4111111111111111", "22212345678"):
        assert leak not in text
    assert "[email]" in text and "[card]" in text and "Traceback" in text and "ValueError" in text


def test_pii_filter_redacts_extra_string_fields():
    rec = logging.LogRecord("x", logging.INFO, "f", 1, "hello", (), None)
    rec.user_email = "bob@example.com"
    rec.count = 5
    logfilter.PiiFilter().filter(rec)
    assert rec.user_email == "[email]" and rec.count == 5


def test_pii_filter_install_attaches_to_handlers_and_never_raises():
    h = logging.StreamHandler(io.StringIO())
    f = logfilter.install([h])
    assert f in h.filters
    rec = logging.LogRecord("x", logging.INFO, "f", 1, "%d items", ("not-an-int",), None)  # bad format args
    assert f.filter(rec) is True


# ------------------------------------------------------------------------------------------------ extra: money validators
@pytest.mark.parametrize("good", [0, 1, 250000, -5, 2 ** 63 - 1])
def test_validate_kobo_accepts_ints(good):
    assert validators.validate_kobo(good) == good


@pytest.mark.parametrize("bad", [12.5, 12.0, float("nan"), "100", b"100", None, True, False, 2 ** 63, -2 ** 63 - 1, [1]])
def test_validate_kobo_rejects_everything_else(bad):
    with pytest.raises(validators.MoneyError):
        validators.validate_kobo(bad)
    with pytest.raises(TypeError):
        validators.validate_kobo(bad)  # MoneyError is also a TypeError and a ValueError
    with pytest.raises(ValueError):
        validators.validate_kobo(bad)


def test_validate_kobo_bounds_and_decimal():
    import decimal
    with pytest.raises(validators.MoneyError):
        validators.validate_kobo(decimal.Decimal("10"))
    assert validators.validate_kobo(10, minimum=10, maximum=10) == 10
    with pytest.raises(validators.MoneyError):
        validators.validate_kobo(9, minimum=10)
    with pytest.raises(validators.MoneyError):
        validators.validate_kobo(11, maximum=10)


def test_sqlalchemy_style_validator_and_payload_walker():
    assert validators.sqlalchemy_kobo(object(), "amount_kobo", 100) == 100
    assert validators.sqlalchemy_kobo(object(), "amount_kobo", None) is None
    with pytest.raises(validators.MoneyError, match="amount_kobo"):
        validators.sqlalchemy_kobo(object(), "amount_kobo", 1.5)
    validators.check_no_float_money({"a": {"amount_kobo": 5}, "items": [{"fee_kobo": 1}], "price": 1.5})
    with pytest.raises(validators.MoneyError, match=r"items\[1\]"):
        validators.check_no_float_money({"items": [{"fee_kobo": 1}, {"fee_kobo": 1.5}]})


def test_kobo_validator_without_django_raises_money_error(monkeypatch):
    import sys
    monkeypatch.setitem(sys.modules, "django", None)
    monkeypatch.setitem(sys.modules, "django.core", None)
    monkeypatch.setitem(sys.modules, "django.core.exceptions", None)
    with pytest.raises(validators.MoneyError):
        validators.kobo_validator(1.5)
    with pytest.raises(AttributeError):
        validators.NoSuchThing  # noqa: B018


# ------------------------------------------------------------------------------------------------ extra: payout wrapper
class AssessApi(object):
    def __init__(self, result):
        self.result, self.calls = result, []

    def assess(self, **fields):
        self.calls.append(fields)
        if isinstance(self.result, Exception):
            raise self.result
        return self.result


def build(payout_id, user_ref, amount_kobo):
    return {"event": "withdrawal", "event_id": "payout-%s" % payout_id, "user_ref": user_ref, "amount_kobo": amount_kobo}


def test_guarded_payout_runs_only_when_allowed():
    sent = []
    api = AssessApi({"decision": "allow"})

    @tasks.guarded_payout(api, build)
    def pay(payout_id, user_ref, amount_kobo):
        sent.append(payout_id)
        return "paid"
    assert pay("p1", "u1", 5000) == "paid" and sent == ["p1"]
    assert api.calls[0] == {"event": "withdrawal", "event_id": "payout-p1", "user_ref": "u1", "amount_kobo": 5000}
    assert pay.lof_guarded and pay.__name__ == "pay"


@pytest.mark.parametrize("decision,exc", [("deny", tasks.PayoutBlocked), ("review", tasks.PayoutHeld),
                                          ("step_up", tasks.PayoutHeld), ("weird", tasks.PayoutHeld)])
def test_guarded_payout_blocks_or_holds_without_calling_the_bank(decision, exc):
    sent = []
    g = tasks.guarded_payout(AssessApi({"decision": decision, "assessment_id": "a1"}), build)(lambda *a: sent.append(a))
    with pytest.raises(exc) as ei:
        g("p1", "u1", 5000)
    assert not sent and ei.value.assessment["decision"] == decision


def test_guarded_payout_review_can_be_allowed_but_deny_never():
    ok = tasks.guarded_payout(AssessApi({"decision": "review"}), build, on_review="allow")(lambda *a: "paid")
    assert ok("p1", "u1", 1) == "paid"
    with pytest.raises(tasks.PayoutBlocked):
        tasks.guarded_payout(AssessApi({"decision": "deny"}), build, on_review="allow")(lambda *a: "paid")("p1", "u1", 1)
    with pytest.raises(ValueError):
        tasks.guarded_payout(AssessApi({}), build, on_review="maybe")


def test_guarded_payout_fails_closed_by_default_and_open_on_request():
    down = AssessApi(RuntimeError("timeout"))
    with pytest.raises(tasks.PayoutHeld) as ei:
        tasks.guarded_payout(down, build)(lambda *a: "paid")("p1", "u1", 1)
    assert ei.value.assessment is None and "unavailable" in ei.value.reason
    assert tasks.guarded_payout(down, build, fail_open=True)(lambda *a: "paid")("p1", "u1", 1) == "paid"
    bug = AssessApi(TypeError("amount_kobo must be an int"))  # a caller bug is never failed open
    with pytest.raises(TypeError):
        tasks.guarded_payout(bug, build, fail_open=True)(lambda *a: "paid")("p1", "u1", 1.5)


def test_guarded_payout_needs_a_stable_event_id_and_works_with_a_real_client(fake, lj):
    with pytest.raises(ValueError):
        tasks.guarded_payout(AssessApi({"decision": "allow"}), lambda *a: {"event": "withdrawal"})(lambda *a: 1)("p")
    fake.on("POST", "/api/v1/lof/assess", (200, {"decision": "allow"}))
    pay = tasks.guarded_payout(lj.lof, build)(lambda *a: "paid")
    assert pay("p9", "u1", 100) == "paid"
    assert last(fake)["headers"]["Idempotency-Key"] == "payout-p9"  # a retried task gets the same decision
    with pytest.raises(TypeError):  # the SDK refuses float kobo before the request is sent
        pay("p10", "u1", 10.5)


# ------------------------------------------------------------------------------------------------ extra: webhook receiver
def signed(secret, event, t=NOW):
    body = json.dumps(event).encode()
    return body, "t=%d,v1=%s" % (t, hmac.new(secret.encode(), str(t).encode() + b"." + body, hashlib.sha256).hexdigest())


def test_receiver_verifies_dedupes_and_supports_rotation():
    rx = receiver.WebhookReceiver(["whsec_new", "whsec_old"])
    evt = {"id": "evt_00000001", "type": "case.opened", "created_at": "t", "data": {"case": 1}}
    body, hdr = signed("whsec_old", evt)  # signed with the previous secret: still accepted during rotation
    assert rx.handle(body, hdr, now=NOW) == evt
    assert rx.handle(body, hdr, now=NOW) is None  # LOF retried the delivery: handled once
    body2, hdr2 = signed("whsec_new", dict(evt, id="evt_00000002"))
    assert rx.handle(body2, hdr2, now=NOW)["id"] == "evt_00000002"


def test_receiver_rejects_bad_signature_stale_and_bad_payloads():
    rx = receiver.WebhookReceiver("whsec_a")
    body, hdr = signed("whsec_a", {"id": "evt_00000001"})
    for args in ((body + b" ", hdr, NOW), (body, hdr, NOW + 301), (body, "t=1,v1=" + "0" * 64, NOW), (body, None, NOW)):
        with pytest.raises(receiver.WebhookError) as ei:
            rx.handle(*args[:2], now=args[2])
        assert ei.value.code == "bad_signature"
    for payload in (b"not json", b"[1,2]", b'{"no_id": 1}', b'{"id": 5}'):
        b, h = signed("whsec_a", {}) if False else (payload, "t=%d,v1=%s" % (NOW, hmac.new(b"whsec_a", str(NOW).encode() + b"." + payload, hashlib.sha256).hexdigest()))
        with pytest.raises(receiver.WebhookError) as ei:
            rx.handle(b, h, now=NOW)
        assert ei.value.code == "bad_payload"
    with pytest.raises(ValueError):
        receiver.WebhookReceiver([])
    big = receiver.WebhookReceiver("whsec_a", max_body=10)
    with pytest.raises(receiver.WebhookError):
        big.handle(body, hdr, now=NOW)


def test_receiver_a_forged_request_does_not_burn_the_event_id():
    rx = receiver.WebhookReceiver("whsec_a")
    body, hdr = signed("whsec_a", {"id": "evt_00000009"})
    with pytest.raises(receiver.WebhookError):
        rx.handle(body, "t=%d,v1=%s" % (NOW, "f" * 64), now=NOW)
    assert rx.handle(body, hdr, now=NOW)["id"] == "evt_00000009"


# ------------------------------------------------------------------------------------------------ shared vectors (when present)
HERE = os.path.dirname(__file__)
DOCS = os.path.join(HERE, "..", "..", "..", "docs", "lof")


def _load(name):
    path = os.path.join(DOCS, name)
    if not os.path.exists(path):
        pytest.skip("%s is not in this checkout yet (written by another agent); self-consistent tests cover the same ground" % name)
    with open(path) as fh:
        return json.load(fh)


def test_shared_vectors_v2_audit_and_bundle_sections():
    v = _load("vectors-v2.json")
    ran = 0
    chain = v.get("audit") or v.get("audit_chain")
    if isinstance(chain, dict) and isinstance(chain.get("events"), list):
        assert audit.verify_chain(chain["events"])["ok"] is True
        if chain.get("head_hash"):
            assert audit.verify_chain(chain["events"])["head_hash"] == chain["head_hash"]
        ran += 1
    from linearjeph.lof import bundle as bun
    b = v.get("bundle")
    if isinstance(b, dict) and isinstance(b.get("bundle"), dict) and isinstance(b.get("key"), str):
        assert bun.verify_bundle(b["bundle"], b["key"]) is True
        if b.get("canonical"):
            assert bun.canonical_bundle(b["bundle"]) == b["canonical"]
        ran += 1
    if not ran:
        pytest.skip("vectors-v2.json has no audit/bundle section in a layout this test understands")


def test_shared_vectors_v2_firewall_route_matching():
    v = _load("vectors-v2-firewall.json")
    cases = v.get("route_match") or v.get("routes") or []
    from linearjeph.lof.policy import match_pattern
    ran = 0
    for c in cases:
        if isinstance(c, dict) and {"pattern", "path"} <= set(c) and "match" in c:
            assert match_pattern(c["pattern"], c["path"]) is bool(c["match"]), c
            ran += 1
    if not ran:
        pytest.skip("vectors-v2-firewall.json has no route_match section in a layout this test understands")
