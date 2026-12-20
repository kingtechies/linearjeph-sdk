"""Policy bundle, local evaluator (contract O order) and the framework-neutral guard with WSGI and ASGI adapters."""
import asyncio
import io
import json
import threading
import time

import pytest

from linearjeph.lof import bundle as bun
from linearjeph.lof import policy
from linearjeph.lof.guards import EventQueue, GuardRequest, LofAsgiMiddleware, LofGuard, LofWsgiMiddleware, client_ip
from linearjeph.lof.policy import CompiledBundle, RateLimiter, RequestInfo, match_pattern
from test_products import fake, lj  # noqa: F401  (fixtures)

KEY = "lofbk_" + "A" * 43
NOW = 1_800_000_000


def make_bundle(routes=None, version=1, **extra):
    b = {"version": version, "issued_at": "2026-12-20T00:00:00Z", "routes": routes or [], "intel": extra.pop("intel", {})}
    b.update(extra)
    b["signature"] = bun.sign_bundle(b, KEY)
    return b


def route(pattern, methods=None, rid=None, **rules):
    return {"id": rid or pattern, "pattern": pattern, "methods": methods or [], "rules": rules}


def req(path="/api/transfers/1", method="POST", ip="203.0.113.9", **kw):
    kw.setdefault("now", NOW)
    return RequestInfo(method=method, path=path, ip=ip, **kw)


# ------------------------------------------------------------------------------------------------ bundle signature (R)
def test_bundle_canonical_form_and_signature():
    b = {"version": 3, "routes": [{"pattern": "/a/*", "rules": {"z": 1, "a": ["é", True, None]}}], "signature": "ignored"}
    assert bun.canonical_bundle(b) == '{"routes":[{"pattern":"/a/*","rules":{"a":["é",true,null],"z":1}}],"version":3}'
    import hashlib
    import hmac
    assert bun.sign_bundle(b, KEY) == hmac.new(KEY.encode(), bun.canonical_bundle(b).encode(), hashlib.sha256).hexdigest()


def test_bundle_verify_detects_tampering_and_bad_keys():
    b = make_bundle([route("/api/**", block_tor=True)])
    assert bun.verify_bundle(b, KEY)
    t = json.loads(json.dumps(b))
    t["routes"][0]["rules"]["block_tor"] = False
    assert not bun.verify_bundle(t, KEY)
    assert not bun.verify_bundle(b, "lofbk_" + "B" * 43)
    for bad in ({}, {"signature": "xyz"}, {"signature": "g" * 64}, None, "text"):
        assert bun.verify_bundle(bad, KEY) is False
    for k in ("", "lofbk_short", "bk_" + "A" * 43, None):
        with pytest.raises(ValueError):
            bun.sign_bundle({"a": 1}, k)


def test_bundle_refuses_floats():
    with pytest.raises(ValueError):
        bun.canonical_bundle({"version": 1, "rules": {"rate": 1.5}})


# ------------------------------------------------------------------------------------------------ BundleClient
class Source(object):
    def __init__(self, *items):
        self.items, self.calls = list(items), []

    def __call__(self, etag):
        self.calls.append(etag)
        it = self.items.pop(0) if len(self.items) > 1 else self.items[0]
        if isinstance(it, Exception):
            raise it
        return it


def test_bundle_client_caches_uses_etag_and_304():
    clock = [1000.0]
    b1 = make_bundle([route("/a")], version=1)
    src = Source((200, b1, '"v1"'), (304, None, '"v1"'))
    bc = bun.BundleClient(src, KEY, ttl=60, clock=lambda: clock[0])
    c1 = bc.get()
    assert c1.version == 1 and bc.get() is c1 and len(src.calls) == 1  # inside the TTL: no fetch
    clock[0] += 61
    assert bc.get() is c1 and src.calls == [None, '"v1"']  # revalidated with If-None-Match, not modified


def test_bundle_client_rejects_bad_signature_and_rollback():
    clock = [0.0]
    good2 = make_bundle(version=2)
    bad = dict(make_bundle(version=3), version=4)  # signature no longer matches
    old = make_bundle(version=1)
    src = Source((200, good2, "e2"), (200, bad, "e3"), (200, old, "e1"), (200, make_bundle(version=5), "e5"))
    bc = bun.BundleClient(src, KEY, ttl=10, clock=lambda: clock[0])
    assert bc.get().version == 2
    for expected in (2, 2, 5):
        clock[0] += 100
        assert bc.get().version == expected  # forged and rolled-back bundles are never used; the last good one stays
    assert bc.last_error is None


def test_bundle_client_fail_open_and_fail_closed_without_cache():
    clock = [0.0]
    boom = Source(RuntimeError("down"))
    assert bun.BundleClient(boom, KEY, fail_open=True, clock=lambda: clock[0]).get() is None
    bc = bun.BundleClient(boom, KEY, fail_open=False, clock=lambda: clock[0])
    with pytest.raises(bun.BundleError):
        bc.get()
    with pytest.raises(bun.BundleError):  # and it does not hammer the API on every request
        bc.get()
    assert len(boom.calls) == 2  # one for the fail-open client, one for this one


def test_bundle_client_keeps_serving_last_good_bundle_on_error_and_retries_soon():
    clock = [0.0]
    src = Source((200, make_bundle(version=1), "e1"), OSError("network"))
    bc = bun.BundleClient(src, KEY, ttl=60, clock=lambda: clock[0])
    first = bc.get()
    clock[0] += 61
    assert bc.get() is first and isinstance(bc.last_error, OSError)
    clock[0] += 11  # retry window is short after a failure, not a full TTL
    bc.get()
    assert len(src.calls) == 3


def test_bundle_client_wraps_a_product_client_with_etag(fake, lj):
    b = make_bundle([route("/x")])
    fake.on("GET", "/api/v1/lof/net/policy-bundle", (200, b, {"ETag": '"abc"'}))
    bc = bun.BundleClient(lj, KEY, ttl=0)
    assert bc.get().version == 1
    fake.on("GET", "/api/v1/lof/net/policy-bundle", (304, b"", {"ETag": '"abc"'}))
    assert bc.get().version == 1
    assert fake.calls[-1]["headers"].get("If-None-Match") == '"abc"'


# ------------------------------------------------------------------------------------------------ route matching
@pytest.mark.parametrize("pattern,path,ok", [
    ("/api/transfers/*", "/api/transfers/1", True), ("/api/transfers/*", "/api/transfers/1/x", False),
    ("/api/transfers/*", "/api/transfers/", False), ("/api/transfers/*", "/api/transfers", False),
    ("/api/**", "/api/a/b/c", True), ("/api/**", "/api/", True), ("/api/**", "/api", True), ("/**", "/anything/x", True),
    ("/a/*/c", "/a/b/c", True), ("/a/*/c", "/a/b/d/c", False), ("/v*/x", "/v2/x", True),
    ("/exact", "/exact", True), ("/exact", "/exact/", True), ("/a.b", "/axb", False),
])
def test_route_pattern_matching(pattern, path, ok):
    assert match_pattern(pattern, path) is ok


def test_first_route_in_order_wins_and_methods_filter():
    cb = CompiledBundle(make_bundle([route("/api/transfers/*", ["POST"], rid="post_only", block_tor=True),
                                     route("/api/**", rid="catch_all")]))
    assert cb.match_route("POST", "/api/transfers/1")["id"] == "post_only"
    assert cb.match_route("GET", "/api/transfers/1")["id"] == "catch_all"
    assert cb.match_route("GET", "/other") is None


# ------------------------------------------------------------------------------------------------ evaluator rules (O order)
def ev(rules, r=None, **fns):
    cb = CompiledBundle(make_bundle([route("/api/**", **rules)]))
    return cb.evaluate(r or req(), **fns)


def test_no_matching_route_allows():
    d = CompiledBundle(make_bundle([route("/admin/**", ip_allow=["10.0.0.0/8"])])).evaluate(req())
    assert d.action == "allow" and d.reason == "no_route"


def test_ip_deny_allow_and_cidr_matching():
    assert ev({"ip_deny": ["203.0.113.0/24"]}).reason == "ip_deny"
    assert ev({"ip_deny": ["198.51.100.0/24"]}).action == "allow"
    assert ev({"ip_allow": ["203.0.113.0/24"]}).action == "allow"
    assert ev({"ip_allow": ["198.51.100.7"]}).reason == "ip_not_allowed"
    assert ev({"ip_allow": ["2001:db8::/32"]}, req(ip="2001:db8::5")).action == "allow"
    assert ev({"ip_deny": ["2001:db8::/32"]}, req(ip="2001:db9::5")).action == "allow"
    assert ev({"ip_allow": ["10.0.0.0/8"]}, req(ip=None)).reason == "ip_not_allowed"


def test_country_and_asn_rules():
    assert ev({"country_deny": ["ng"]}, req(country="NG")).reason == "country_deny"
    assert ev({"country_deny": ["RU"]}, req(country="NG")).action == "allow"
    assert ev({"country_allow": ["NG", "GH"]}, req(country="us")).reason == "country_not_allowed"
    assert ev({"country_allow": ["NG"]}, req(country="NG")).action == "allow"
    assert ev({"country_allow": ["NG"]}, req(country=None)).reason == "country_not_allowed"  # unknown is not admitted
    assert ev({"country_deny": ["RU"]}, req(country=None)).action == "allow"
    assert ev({"asn_deny": [64500, "AS64501"]}, req(asn="AS64501")).reason == "asn_deny"
    assert ev({"asn_deny": [64500]}, req(asn=64999)).action == "allow"


def test_tor_and_datacenter_from_context_and_bundle_intel():
    cb = CompiledBundle(make_bundle([route("/api/**", block_tor=True, block_datacenter=True)],
                                    intel={"tor_cidrs": ["198.51.100.0/24"], "datacenter_cidrs_compact": "192.0.2.0/24 203.0.113.0/25"}))
    assert cb.evaluate(req(ip="198.51.100.7")).reason == "tor"
    assert cb.evaluate(req(ip="203.0.113.5")).reason == "datacenter"
    assert cb.evaluate(req(ip="203.0.113.200")).action == "allow"
    assert cb.evaluate(req(ip="8.8.8.8", tor=True)).reason == "tor"  # the guard's own knowledge wins
    assert cb.evaluate(req(ip="198.51.100.7", tor=False)).action == "allow"


def test_ai_agent_and_bot_policies_call_classify_only_when_needed():
    calls = []

    def bot(verdict):
        def fn():
            calls.append(1)
            return {"verdict": verdict}
        return fn
    assert ev({"block_tor": True}, bot_fn=bot("bot")).action == "allow" and calls == []  # no rule needs it
    assert ev({"ai_agents": "block"}, bot_fn=bot("ai_agent")).reason == "ai_agent_block"
    assert ev({"ai_agents": "allow"}, bot_fn=bot("ai_agent")).action == "allow"
    assert ev({"ai_agents": "challenge"}, bot_fn=bot("ai_agent")).action == "challenge"
    assert ev({"ai_agents": "challenge"}, req(challenge_passed=True), bot_fn=bot("ai_agent")).action == "challenge"  # server: a pass does not lift it
    assert ev({"bots": "block"}, bot_fn=bot("bot")).reason == "bot_block"
    assert ev({"bots": "allow_verified"}, bot_fn=bot("verified_bot")).action == "allow"
    assert ev({"bots": "allow_verified"}, bot_fn=bot("bot")).reason == "bot_block"
    assert ev({"bots": "allow_verified"}, bot_fn=bot("suspicious")).action == "challenge"
    assert ev({"bots": "challenge"}, bot_fn=bot("bot")).action == "challenge"
    assert ev({"bots": "block"}, bot_fn=bot("human")).action == "allow"
    assert ev({"bots": "tarpit"}, bot_fn=bot("bot")).action == "tarpit"
    assert ev({"ai_agents": "tarpit"}, bot_fn=bot("ai_agent")).action == "tarpit"


def test_rate_limit_per_ip_and_per_account_with_retry_after():
    cb = CompiledBundle(make_bundle([route("/api/**", rate={"per_ip": 2, "per_account": 3, "window_s": 60})]),
                        limiter=RateLimiter(clock=lambda: 100.0))
    r = lambda ip, acct=None: cb.evaluate(req(ip=ip, account=acct))  # noqa: E731
    assert [r("1.1.1.1").action for _ in range(3)] == ["allow", "allow", "rate_limited"]
    d = r("1.1.1.1")
    assert d.status == 429 and d.retry_after == 60 and d.reason == "rate_ip"
    assert r("2.2.2.2").action == "allow"  # other IP has its own budget
    assert [r("3.3.3.%d" % i, "acct").action for i in range(4)] == ["allow", "allow", "allow", "rate_limited"]
    assert r("4.4.4.4", "acct").reason == "rate_account"


def test_rate_limiter_window_resets_and_is_bounded():
    t = [0.0]
    rl = RateLimiter(max_keys=3, clock=lambda: t[0])
    assert rl.hit("k", 1, 10) == (True, 0) and rl.hit("k", 1, 10)[0] is False
    t[0] = 11
    assert rl.hit("k", 1, 10) == (True, 0)
    for i in range(50):
        rl.hit("flood%d" % i, 5, 10)
    assert len(rl._d) <= 3


def test_hours_window_with_timezone_and_midnight_wrap():
    noon_utc = 1_800_000_000 - (1_800_000_000 % 86400) + 12 * 3600
    allow = lambda *w: {"hours": {"tz": "UTC", "allow": [list(x) for x in w]}}  # noqa: E731
    assert ev(allow(("08:00", "20:00")), req(now=noon_utc)).action == "allow"
    assert ev(allow(("13:00", "20:00")), req(now=noon_utc)).reason == "outside_hours"
    assert ev(allow(("22:00", "06:00")), req(now=noon_utc)).reason == "outside_hours"
    assert ev(allow(("22:00", "13:00")), req(now=noon_utc)).action == "allow"  # window wraps midnight
    assert ev(allow(("08:00", "09:00"), ("11:00", "12:30")), req(now=noon_utc)).action == "allow"
    lagos = {"hours": {"tz": "Africa/Lagos", "allow": [["13:00", "14:00"]]}}  # UTC+1: noon UTC is 13:00 there
    try:
        import zoneinfo  # noqa: F401
        assert ev(lagos, req(now=noon_utc)).action == "allow"
    except ImportError:  # pragma: no cover
        pass
    assert ev({"hours": {"tz": "Not/AZone", "allow": [["01:00", "02:00"]]}}, req(now=noon_utc)).action == "block"  # unknown zone: UTC


def test_body_size_rule():
    assert ev({"max_body_kb": 1}, req(body_size=1024)).action == "allow"
    assert ev({"max_body_kb": 1}, req(body_size=1025)).reason == "body_too_large"


def test_waf_rule_modes_from_route():
    def waf_fn(mode):
        return {"blocked": mode == "block", "findings": [{"category": "sqli"}], "score": 60}
    assert ev({"waf": "block"}, waf_fn=waf_fn).reason == "waf_block"
    d = ev({"waf": "report"}, waf_fn=waf_fn)
    assert d.action == "allow" and "waf_report" in d.flags and d.findings
    assert ev({"waf": "off"}, waf_fn=waf_fn).action == "allow"


def test_challenge_rule_and_assess_event():
    assert ev({"require_challenge": True}).action == "challenge"
    assert ev({"require_challenge": True}, req(challenge_passed=True)).action == "allow"
    assert ev({"require_challenge": True}, challenge_fn=lambda: True).action == "allow"
    d = ev({"assess_event": "transfer"})
    assert d.action == "allow" and d.assess_event == "transfer"
    assert ev({"require_challenge": True, "assess_event": "transfer"}).assess_event is None  # no assess until the challenge passes


def test_order_deny_beats_rate_and_challenge_waits_for_blocks():
    cb = CompiledBundle(make_bundle([route("/api/**", ip_deny=["203.0.113.9"], rate={"per_ip": 1, "window_s": 60},
                                           require_challenge=True)]))
    assert cb.evaluate(req()).reason == "ip_deny"
    cb2 = CompiledBundle(make_bundle([route("/api/**", ai_agents="challenge", max_body_kb=1)]))
    d = cb2.evaluate(req(body_size=5000), bot_fn=lambda: {"verdict": "ai_agent"})
    assert d.reason == "ai_agent_challenge"  # server order: the AI-agent challenge is decided before the body size rule


def test_bans_scope_expiry_allowlist_and_actions():
    bans = [{"kind": "ip", "value": "203.0.113.9", "action": "block"},
            {"kind": "cidr", "value": "198.51.100.0/24", "action": "challenge"},
            {"kind": "country", "value": "KP", "action": "block"},
            {"kind": "asn", "value": "AS64666", "action": "block"},
            {"kind": "device", "value": "lofh1_dev", "action": "block"},
            {"kind": "account", "value": "u9", "action": "block", "scope": {"routes": ["only_here"]}},
            {"kind": "user_agent", "value": "BadBot/*", "action": "block"},
            {"kind": "user_agent", "value": "curl/7.*", "action": "block"},
            {"kind": "ip", "value": "192.0.2.50", "action": "block", "expires_at": NOW - 1}]
    cb = CompiledBundle(make_bundle([route("/api/**", rid="r1")], bans=bans, allow=[{"kind": "ip", "value": "203.0.113.9"}, {"kind": "account", "value": "vip"}]))
    assert cb.evaluate(req()).action == "allow"  # allow-list wins over the ban
    assert cb.evaluate(req(ip="203.0.113.10")).action == "allow"
    assert cb.evaluate(req(ip="198.51.100.4")).action == "challenge"
    assert cb.evaluate(req(ip="198.51.100.4", challenge_passed=True)).action == "challenge"  # a ban challenge is not lifted by a pass
    assert cb.evaluate(req(ip="8.8.8.8", country="KP")).reason == "ban_block"
    assert cb.evaluate(req(ip="8.8.8.8", asn=64666)).reason == "ban_block"
    assert cb.evaluate(req(ip="8.8.8.8", device="lofh1_dev")).reason == "ban_block"
    assert cb.evaluate(req(ip="8.8.8.8", account="u9")).action == "allow"  # scoped to another route id
    assert cb.evaluate(req(ip="8.8.8.8", user_agent="BadBot/2.0")).reason == "ban_block"
    assert cb.evaluate(req(ip="8.8.8.8", user_agent="curl/7.2.1")).reason == "ban_block"
    assert cb.evaluate(req(ip="8.8.8.8", user_agent="curl/8.0")).action == "allow"
    assert cb.evaluate(req(ip="192.0.2.50")).action == "allow"  # expired ban
    assert cb.evaluate(req(ip="8.8.8.8", device="lofh1_dev", account="vip")).action == "allow"  # an allow-listed entity beats every ban


def test_ipset_membership_and_merging():
    s = policy.IpSet(["10.0.0.0/8", "10.1.0.0/16", "192.168.1.5", "2001:db8::/32", "garbage"])
    assert "10.200.1.1" in s and "192.168.1.5" in s and "192.168.1.6" not in s and "2001:db8::1" in s and "::ffff:10.0.0.1" in s
    assert "nope" not in s and len(s) == 3


# ------------------------------------------------------------------------------------------------ guard core
class FakeApi(object):
    """Stands in for ``lj.lof``: records calls and answers from scripted values."""

    def __init__(self, classify=None, verify=None, assess=None):
        self.calls = []
        self.events = []
        outer = self
        self._classify = classify or {"verdict": "human"}
        self._verify = verify if verify is not None else {"valid": True}
        self._assess = assess or {"decision": "allow", "assessment_id": "a1"}

        class Bot(object):
            def classify(s, **kw):
                outer.calls.append(("classify", kw))
                if isinstance(outer._classify, Exception):
                    raise outer._classify
                return outer._classify

            def verify(s, token, **kw):
                outer.calls.append(("verify", token))
                return outer._verify

        class Wall(object):
            def events(s, batch):
                outer.events.extend(batch)
                return {"ok": True}
        self.bot, self.wall = Bot(), Wall()

    def assess(self, **fields):
        self.calls.append(("assess", fields))
        if isinstance(self._assess, Exception):
            raise self._assess
        return self._assess


def guard(routes=None, api=None, **kw):
    kw.setdefault("report_events", False)
    kw.setdefault("clock", lambda: NOW)
    return LofGuard(api=api or FakeApi(), bundle=make_bundle(routes or []), **kw)


def greq(path="/api/transfers/1", method="POST", **kw):
    kw.setdefault("ip", "203.0.113.9")
    kw.setdefault("headers", {"User-Agent": "Mozilla/5.0"})
    return GuardRequest(method=method, path=path, **kw)


def test_guard_allows_and_adds_headers_and_request_id():
    g = guard([route("/api/**")])
    r = g.inspect(greq())
    assert r.allowed and r.status == 200
    assert r.headers["LOF-Request-Id"].startswith("lofreq_") and r.headers["X-Content-Type-Options"] == "nosniff"
    assert "Content-Security-Policy" in r.headers and r.request_id == r.headers["LOF-Request-Id"]
    assert g.inspect(greq()).request_id != r.request_id


def test_guard_decisions_map_to_contract_statuses():
    g = guard([route("/b/**", ip_deny=["203.0.113.9"]), route("/c/**", require_challenge=True),
               route("/r/**", rate={"per_ip": 1, "window_s": 30}), route("/t/**", bots="tarpit")],
              api=FakeApi(classify={"verdict": "bot"}), tarpit_seconds=0.01)
    blocked = g.inspect(greq("/b/x"))
    assert (blocked.status, blocked.action) == (403, "block") and blocked.decision.reason == "ip_deny"
    body = json.loads(blocked.body_bytes())
    assert body["request_id"] == blocked.request_id and body["error"]["code"] == "ip_deny"
    ch = g.inspect(greq("/c/x"))
    assert ch.status == 401 and ch.headers["LOF-Challenge"] == "required"
    g.inspect(greq("/r/x"))
    rl = g.inspect(greq("/r/x"))
    assert rl.status == 429 and int(rl.headers["Retry-After"]) >= 1
    tp = g.inspect(greq("/t/x"))
    assert tp.action == "tarpit" and tp.status == 403 and tp.delay == 0.01


def test_guard_error_text_never_names_providers():
    g = guard([route("/b/**", ip_deny=["203.0.113.9"])])
    text = g.inspect(greq("/b/x")).body_bytes().decode().lower()
    for word in ("cloudflare", "aws", "maxmind", "ipinfo", "openai", "anthropic", "claude"):
        assert word not in text


def test_guard_classify_only_runs_when_a_rule_needs_it_and_fails_open():
    api = FakeApi(classify={"verdict": "bot"})
    g = guard([route("/plain/**"), route("/guarded/**", bots="block")], api=api)
    assert g.inspect(greq("/plain/x")).allowed and not [c for c in api.calls if c[0] == "classify"]
    assert g.inspect(greq("/guarded/x")).decision.reason == "bot_block"
    kw = [c for c in api.calls if c[0] == "classify"][0][1]
    assert kw["ip"] == "203.0.113.9" and kw["user_agent"] == "Mozilla/5.0" and kw["path"] == "/guarded/x"
    down = FakeApi(classify=RuntimeError("timeout"))
    assert guard([route("/g/**", bots="block")], api=down).inspect(greq("/g/x")).allowed  # fail-open default


def test_guard_fail_closed_returns_503_and_retry_after():
    down = FakeApi(classify=RuntimeError("timeout"))
    r = guard([route("/g/**", bots="block")], api=down, fail_open=False).inspect(greq("/g/x"))
    assert r.status == 503 and r.headers["Retry-After"] == "5" and r.decision.reason == "unavailable"
    assert "Service temporarily unavailable" in json.loads(r.body_bytes())["error"]["message"]


def test_guard_challenge_pass_verification_single_call():
    api = FakeApi(verify={"valid": True})
    g = guard([route("/c/**", require_challenge=True)], api=api)
    ok = g.inspect(greq("/c/x", headers={"User-Agent": "u", "LOF-Challenge-Token": "lofc_abc"}))
    assert ok.allowed and [c for c in api.calls if c[0] == "verify"] == [("verify", "lofc_abc")]
    ck = g.inspect(greq("/c/x", cookies={"lofc": "lofc_zzz"}))
    assert ck.allowed
    api._verify = {"valid": False}
    assert g.inspect(greq("/c/x", headers={"LOF-Challenge-Token": "lofc_replayed"})).status == 401
    assert g.inspect(greq("/c/x")).status == 401  # no token at all: nothing to verify, no call
    assert len([c for c in api.calls if c[0] == "verify"]) == 3


def test_guard_assess_on_configured_routes_and_decision_mapping():
    api = FakeApi(assess={"decision": "deny", "assessment_id": "a9"})
    builder = lambda r: {"event": "transfer", "event_id": r.request_id, "ip": r.ip, "amount_kobo": 5000}  # noqa: E731
    g = guard([route("/api/**")], api=api, assess_routes={"/api/transfers/*": builder})
    r = g.inspect(greq())
    assert r.status == 403 and r.decision.reason == "assess_deny" and r.assess["assessment_id"] == "a9"
    sent = [c for c in api.calls if c[0] == "assess"][0][1]
    assert sent["event"] == "transfer" and sent["event_id"] == r.request_id and sent["amount_kobo"] == 5000
    assert g.inspect(greq("/api/other")).allowed  # not an assess route
    api._assess = {"decision": "step_up"}
    assert g.inspect(greq()).status == 401
    api._assess = {"decision": "review"}
    rv = g.inspect(greq())
    assert rv.allowed and rv.review and rv.headers["LOF-Decision"] == "review"
    assert guard([route("/api/**")], api=api, assess_routes={"/api/**": builder}, review_action="block").inspect(greq()).status == 403
    assert guard([route("/api/**")], api=api, assess_routes={"/api/**": builder}, review_action="challenge").inspect(greq()).status == 401
    api._assess = RuntimeError("down")
    assert g.inspect(greq()).allowed  # fail open
    assert guard([route("/api/**")], api=api, assess_routes={"/api/**": builder}, fail_open=False).inspect(greq()).status == 503


def test_guard_assess_event_from_bundle_route_default_builder():
    api = FakeApi(assess={"decision": "allow"})
    g = guard([route("/api/**", assess_event="withdrawal")], api=api)
    assert g.inspect(greq()).allowed
    sent = [c for c in api.calls if c[0] == "assess"][0][1]
    assert sent["event"] == "withdrawal" and sent["ip"] == "203.0.113.9"


def test_guard_assess_builder_returning_none_skips_the_call():
    api = FakeApi()
    g = guard([route("/api/**")], api=api, assess_routes={"/api/**": lambda r: None})
    assert g.inspect(greq()).allowed and not [c for c in api.calls if c[0] == "assess"]


def test_guard_waf_default_report_and_block_modes():
    g = guard([route("/api/**")])
    r = g.inspect(greq(query="q=1' OR 1=1--"))
    assert r.allowed and "waf_report" in r.decision.flags
    gb = guard([route("/api/**")], waf="block")
    assert gb.inspect(greq(query="q=1' OR 1=1--")).decision.reason == "waf"
    assert gb.inspect(greq(body=b'{"x": "<script>alert(1)</script>"}')).decision.reason == "waf"
    assert gb.inspect(greq(query="q=shoes")).allowed
    assert guard([route("/api/**", waf="off")], waf="block").inspect(greq(query="q=<script>")).allowed  # route says off, but...
    off = guard([], waf="off")
    assert off.inspect(greq(query="q=<script>alert(1)</script>")).allowed


def test_guard_route_waf_overrides_guard_default():
    g = guard([route("/strict/**", waf="block"), route("/lax/**", waf="off")], waf="report")
    assert g.inspect(greq("/strict/x", query="q=<script>alert(1)</script>")).decision.reason == "waf_block"
    assert g.inspect(greq("/lax/x", query="q=<script>alert(1)</script>")).allowed


def test_guard_body_limit_before_anything_else():
    g = guard([], max_body_bytes=100)
    r = g.inspect(greq(content_length=101))
    assert r.decision.reason == "body_too_large" and r.status == 403
    assert g.inspect(greq(content_length=100)).allowed


def test_guard_csrf_double_submit_on_unsafe_methods():
    from linearjeph.lof import csrf
    secret = "csrf-secret-" + "c" * 20
    g = guard([], csrf={"secret": secret, "exempt": ["/webhooks/**"]})
    tok = csrf.issue("sid-1", secret, now=NOW)
    base = {"cookies": {"sid": "sid-1", "lof_csrf": tok}}
    assert g.inspect(greq(method="GET", **base)).allowed
    assert g.inspect(greq(headers={"X-CSRF-Token": tok}, **base)).allowed
    assert g.inspect(greq(**base)).decision.reason == "csrf_missing"
    assert g.inspect(greq(headers={"X-CSRF-Token": "forged"}, **base)).decision.reason == "csrf_invalid"
    other = csrf.issue("sid-2", secret, now=NOW)
    assert g.inspect(greq(headers={"X-CSRF-Token": other}, cookies={"sid": "sid-1", "lof_csrf": other})).decision.reason == "csrf_invalid"
    assert g.inspect(greq("/webhooks/x", **base)).allowed  # exempt path
    assert g.inspect(greq(headers={"Authorization": "Bearer abc"}, **base)).allowed  # not cookie auth
    assert g.inspect(greq(cookies={})).allowed  # anonymous: no session to ride
    with pytest.raises(ValueError):
        guard([], csrf={"x": 1})


def test_guard_tarpit_runs_sleep_and_is_bounded():
    slept = []
    g = guard([route("/t/**", bots="tarpit")], api=FakeApi(classify={"verdict": "bot"}), tarpit_seconds=99, tarpit_max_concurrent=1,
              sleep=slept.append)
    r = g.inspect(greq("/t/x"))
    assert r.delay == 10.0  # capped
    assert g.tarpit(r) is True and slept == [10.0]
    g._tarpit_sem.acquire()  # the one slot is busy: answer immediately instead of tying up another worker
    assert g.tarpit(r) is False and slept == [10.0]
    assert g.tarpit(g.inspect(greq("/x"))) is False


def test_guard_events_are_batched_and_the_queue_is_bounded():
    api = FakeApi()
    g = LofGuard(api=api, bundle=make_bundle([route("/api/**", ip_deny=["203.0.113.9"])]), clock=lambda: NOW,
                 event_queue=EventQueue(lambda b: api.wall.events(b), batch_size=10, flush_s=0.01))
    for _ in range(3):
        r = g.inspect(greq())
        g.finish(greq(), r, r.status)
    ok = g.inspect(greq("/other", method="GET"))
    g.finish(greq("/other", method="GET"), ok, 200)  # a plain success is not reported (sample rate 0)
    assert g.events.flush(3)
    assert len(api.events) == 3 and api.events[0]["status"] == 403 and api.events[0]["decision"] == "block"
    assert set(api.events[0]) >= {"ip", "path", "status", "ua", "at"}
    g.close()


def test_event_queue_drops_when_full_and_survives_sender_errors():
    release = threading.Event()
    got = []

    def slow(batch):
        release.wait(2)
        got.extend(batch)
    q = EventQueue(slow, max_size=2, batch_size=1, flush_s=0)
    results = [q.put({"n": i}) for i in range(10)]
    assert results.count(False) >= 5 and q.dropped >= 5  # never blocked the caller
    release.set()
    assert q.flush(3)
    bad = EventQueue(lambda b: (_ for _ in ()).throw(RuntimeError("down")), flush_s=0)
    bad.put({"a": 1})
    assert bad.flush(3) and bad.failed == 1  # a failing sender never raises into the app
    bad.close()
    q.close()
    assert q.put({"x": 1}) is False


def test_guard_event_sampling_keeps_a_fraction_of_successes():
    api = FakeApi()
    g = LofGuard(api=api, bundle=make_bundle([]), clock=lambda: NOW, event_sample=1.0,
                 event_queue=EventQueue(lambda b: api.wall.events(b), flush_s=0.01))
    r = g.inspect(greq("/x", method="GET"))
    g.finish(greq("/x", method="GET"), r, 200)
    assert g.events.flush(3) and len(api.events) == 1


def test_guard_without_bundle_still_applies_waf_csrf_and_assess():
    g = LofGuard(api=FakeApi(assess={"decision": "deny"}), report_events=False, waf="block",
                 assess_routes={"/pay": lambda r: {"event": "transfer", "event_id": "e1"}})
    assert g.inspect(greq("/pay")).decision.reason == "assess_deny"
    assert g.inspect(greq("/x", query="q=<script>alert(1)</script>")).decision.reason == "waf"


def test_guard_error_in_builder_fails_open_not_500():
    def bad_builder(r):
        raise KeyError("oops")
    g = guard([], assess_routes={"/api/**": bad_builder})
    assert g.inspect(greq()).allowed
    assert guard([], assess_routes={"/api/**": bad_builder}, fail_open=False).inspect(greq()).status == 503


def test_guard_validates_options():
    with pytest.raises(ValueError):
        guard([], review_action="maybe")
    with pytest.raises(ValueError):
        guard([], waf="loud")


def test_guard_uses_account_fn_for_per_account_rate_and_bans():
    g = guard([route("/api/**", rate={"per_account": 1, "window_s": 60})], account_fn=lambda r: r.header("X-User"))
    assert g.inspect(greq(headers={"X-User": "u1"})).allowed
    assert g.inspect(greq(headers={"X-User": "u1"})).status == 429
    assert g.inspect(greq(headers={"X-User": "u2"})).allowed


def test_guard_country_header_feeds_geo_rules():
    g = guard([route("/api/**", country_allow=["NG"])], country_header="CF-IPCountry")
    assert g.inspect(greq(headers={"CF-IPCountry": "NG"})).allowed
    assert g.inspect(greq(headers={"CF-IPCountry": "RU"})).decision.reason == "country_not_allowed"


# ------------------------------------------------------------------------------------------------ client ip
def test_client_ip_trusts_forwarded_for_only_from_trusted_proxies():
    trusted = ["10.0.0.0/8"]
    nets = [policy.ipaddress.ip_network(t) for t in trusted]
    assert client_ip("203.0.113.9", "1.2.3.4", nets) == "203.0.113.9"  # untrusted peer cannot choose its address
    assert client_ip("10.0.0.2", "1.2.3.4", nets) == "1.2.3.4"
    assert client_ip("10.0.0.2", "9.9.9.9, 1.2.3.4, 10.0.0.7", nets) == "1.2.3.4"  # read from the right
    assert client_ip("10.0.0.2", "garbage", nets) == "10.0.0.2"
    assert client_ip("10.0.0.2", None, nets) == "10.0.0.2"
    assert client_ip("10.0.0.2", "1.2.3.4", []) == "10.0.0.2" and client_ip("10.0.0.2", "1.2.3.4", ["10.0.0.0/8"]) == "1.2.3.4"


# ------------------------------------------------------------------------------------------------ WSGI
def run_wsgi(app, method="GET", path="/", body=b"", headers=None, remote="203.0.113.9", query=""):
    env = {"REQUEST_METHOD": method, "PATH_INFO": path, "QUERY_STRING": query, "REMOTE_ADDR": remote,
           "wsgi.input": io.BytesIO(body), "CONTENT_LENGTH": str(len(body)), "wsgi.url_scheme": "https",
           "HTTP_USER_AGENT": "Mozilla/5.0"}
    for k, v in (headers or {}).items():
        if k.lower() == "content-type":
            env["CONTENT_TYPE"] = v
        else:
            env["HTTP_" + k.upper().replace("-", "_")] = v
    out = {}

    def sr(status, hdrs, exc_info=None):
        out["status"], out["headers"] = status, dict(hdrs)
    out["body"] = b"".join(app(env, sr))
    out["env"] = env
    return out


def inner(env, sr):
    data = env["wsgi.input"].read()
    sr("200 OK", [("Content-Type", "text/plain")])
    return [b"echo:" + data]


def test_wsgi_passes_allowed_requests_with_headers_and_restores_body():
    g = guard([route("/api/**")])
    out = run_wsgi(LofWsgiMiddleware(inner, g), "POST", "/api/x", b'{"a": 1}', {"Content-Type": "application/json"})
    assert out["status"].startswith("200") and out["body"] == b'echo:{"a": 1}'  # the app still sees the body
    assert out["headers"]["LOF-Request-Id"].startswith("lofreq_") and out["headers"]["X-Frame-Options"] == "DENY"
    assert out["env"]["lof.result"].allowed


def test_wsgi_blocks_with_json_error_and_never_calls_the_app():
    called = []
    g = guard([route("/api/**", ip_deny=["203.0.113.9"])])
    out = run_wsgi(LofWsgiMiddleware(lambda e, s: called.append(1) or inner(e, s), g), "GET", "/api/x")
    assert out["status"] == "403 Forbidden" and not called
    assert out["headers"]["Content-Type"] == "application/json" and json.loads(out["body"])["error"]["code"] == "ip_deny"
    assert int(out["headers"]["Content-Length"]) == len(out["body"])


def test_wsgi_waf_inspects_json_body_and_rate_limits():
    g = guard([route("/api/**", rate={"per_ip": 2, "window_s": 60})], waf="block")  # the rate step runs before the WAF (contract O order)
    mw = LofWsgiMiddleware(inner, g)
    out = run_wsgi(mw, "POST", "/api/x", b'{"n": "<script>alert(1)</script>"}', {"Content-Type": "application/json"})
    assert out["status"].startswith("403")
    out = run_wsgi(mw, "GET", "/api/x")
    assert out["status"].startswith("200")
    out = run_wsgi(mw, "GET", "/api/x")
    assert out["status"].startswith("429") and "Retry-After" in out["headers"]


def test_wsgi_ignores_spoofed_forwarded_for_unless_proxy_trusted():
    g = guard([route("/api/**", ip_deny=["1.2.3.4"])])
    assert run_wsgi(LofWsgiMiddleware(inner, g), "GET", "/api/x", headers={"X-Forwarded-For": "1.2.3.4"})["status"].startswith("200")
    gt = guard([route("/api/**", ip_deny=["1.2.3.4"])], trusted_proxies=["10.0.0.0/8"])
    assert run_wsgi(LofWsgiMiddleware(inner, gt), "GET", "/api/x", headers={"X-Forwarded-For": "1.2.3.4"},
                    remote="10.0.0.2")["status"].startswith("403")


def test_wsgi_tarpit_delays_then_403_and_oversized_body_not_read():
    slept = []
    g = guard([route("/t/**", bots="tarpit")], api=FakeApi(classify={"verdict": "bot"}), sleep=slept.append, tarpit_seconds=1.5)
    out = run_wsgi(LofWsgiMiddleware(inner, g), "GET", "/t/x")
    assert out["status"].startswith("403") and slept == [1.5]
    big = guard([], max_body_bytes=10)
    env_body = io.BytesIO(b"x" * 50)
    out = run_wsgi(LofWsgiMiddleware(inner, big), "POST", "/p", b"x" * 50, {"Content-Type": "application/json"})
    assert out["status"].startswith("403") and json.loads(out["body"])["error"]["code"] == "body_too_large"
    assert env_body.tell() == 0


def test_wsgi_reports_real_status_to_the_event_queue():
    api = FakeApi()
    g = LofGuard(api=api, bundle=make_bundle([]), clock=lambda: NOW, event_queue=EventQueue(lambda b: api.wall.events(b), flush_s=0.01))

    def not_found(env, sr):
        sr("404 Not Found", [])
        return [b""]
    run_wsgi(LofWsgiMiddleware(not_found, g), "GET", "/.env")
    assert g.events.flush(3) and api.events[0]["status"] == 404 and api.events[0]["path"] == "/.env"


# ------------------------------------------------------------------------------------------------ ASGI
def run_asgi(app, method="GET", path="/", body=b"", headers=None, client=("203.0.113.9", 1234), query=b""):
    hdrs = [(b"user-agent", b"Mozilla/5.0"), (b"content-length", str(len(body)).encode())]
    for k, v in (headers or {}).items():
        hdrs.append((k.lower().encode(), v.encode()))
    scope = {"type": "http", "method": method, "path": path, "query_string": query, "headers": hdrs, "client": client,
             "scheme": "https"}
    sent, msgs = [], [{"type": "http.request", "body": body, "more_body": False}]

    async def receive():
        return msgs.pop(0) if msgs else {"type": "http.disconnect"}

    async def send(m):
        sent.append(m)
    asyncio.run(app(scope, receive, send))
    start = next(m for m in sent if m["type"] == "http.response.start")
    return {"status": start["status"], "headers": {k.decode(): v.decode() for k, v in start["headers"]},
            "body": b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body"), "scope": scope}


def make_asgi_inner(seen=None):
    async def app(scope, receive, send):
        msg = await receive()
        if seen is not None:
            seen.append(msg["body"])
        await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"text/plain")]})
        await send({"type": "http.response.body", "body": b"ok"})
    return app


def test_asgi_allows_with_headers_and_replays_the_body():
    seen = []
    g = guard([route("/api/**")])
    out = run_asgi(LofAsgiMiddleware(make_asgi_inner(seen), g), "POST", "/api/x", b'{"a":1}', {"Content-Type": "application/json"})
    assert out["status"] == 200 and out["body"] == b"ok" and seen == [b'{"a":1}']
    assert out["headers"]["lof-request-id"].startswith("lofreq_") and out["headers"]["x-content-type-options"] == "nosniff"
    assert out["scope"]["state"]["lof_result"].allowed


def test_asgi_blocks_challenges_and_rate_limits():
    g = guard([route("/b/**", ip_deny=["203.0.113.9"]), route("/c/**", require_challenge=True),
               route("/r/**", rate={"per_ip": 1, "window_s": 60})])
    mw = LofAsgiMiddleware(make_asgi_inner(), g)
    out = run_asgi(mw, "GET", "/b/x")
    assert out["status"] == 403 and json.loads(out["body"])["error"]["code"] == "ip_deny"
    out = run_asgi(mw, "GET", "/c/x")
    assert out["status"] == 401 and out["headers"]["lof-challenge"] == "required"
    assert run_asgi(mw, "GET", "/r/x")["status"] == 200
    out = run_asgi(mw, "GET", "/r/x")
    assert out["status"] == 429 and "retry-after" in out["headers"]


def test_asgi_waf_body_and_non_http_scopes_pass_through():
    g = guard([route("/api/**")], waf="block")
    out = run_asgi(LofAsgiMiddleware(make_asgi_inner(), g), "POST", "/api/x", b'{"q":"1 UNION SELECT a,b FROM t"}',
                   {"Content-Type": "application/json"})
    assert out["status"] == 403
    called = []

    async def ws_app(scope, receive, send):
        called.append(scope["type"])
    asyncio.run(LofAsgiMiddleware(ws_app, g)({"type": "websocket"}, None, None))
    assert called == ["websocket"]


def test_asgi_does_not_block_the_event_loop_during_inspect():
    class SlowApi(FakeApi):
        def __init__(self):
            FakeApi.__init__(self)

            class Bot(object):
                def classify(s, **kw):
                    time.sleep(0.3)
                    return {"verdict": "human"}
            self.bot = Bot()
    g = guard([route("/g/**", bots="block")], api=SlowApi())
    mw = LofAsgiMiddleware(make_asgi_inner(), g)
    ticks = []

    async def main():
        async def ticker():
            for _ in range(5):
                await asyncio.sleep(0.05)
                ticks.append(1)
        scope = {"type": "http", "method": "GET", "path": "/g/x", "query_string": b"", "headers": [(b"user-agent", b"u")],
                 "client": ("203.0.113.9", 1), "scheme": "https"}
        msgs = [{"type": "http.request", "body": b"", "more_body": False}]

        async def receive():
            return msgs.pop(0) if msgs else {"type": "http.disconnect"}

        async def send(m):
            pass
        await asyncio.gather(mw(scope, receive, send), ticker())
    asyncio.run(main())
    assert len(ticks) == 5
