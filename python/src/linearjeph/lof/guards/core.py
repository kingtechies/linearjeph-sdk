"""Framework-neutral guard core (contract F, J, O, R). Standard library only; every framework adapter is a thin shell
around ``LofGuard.inspect``.

    guard = LofGuard(client=lj, bundle_key=BUNDLE_KEY,
                     assess_routes={"/api/transfers/*": lambda r: {"event": "transfer", "event_id": r.request_id, ...}})
    result = guard.inspect(GuardRequest(method="POST", path="/api/transfers/1", ip="203.0.113.9", headers={...}))
    if not result.allowed: respond(result.status, result.headers, result.body_bytes())

Per request, in order: global body limit; signed bundle (cached, ETag, verified) evaluated locally in the contract O order
(bans, deny lists, geo/ASN, Tor/datacenter, AI agent and bot policy via ``bot.classify`` only when a rule needs it, rate,
hours, body size, WAF, challenge pass via ``bot.verify``); the guard-wide WAF default; CSRF on unsafe methods; ``assess`` on
configured money routes. Network calls use a short timeout (800 ms) and **fail open by default** (a logged warning), or closed
with ``fail_open=False`` (503). Security headers and ``LOF-Request-Id`` are on every response. Events go to a bounded
background queue and are dropped, never blocked on.
"""
import ipaddress
import json
import logging
import os
import threading
import time

from .. import csrf as _csrf
from .. import headers as _headers
from .. import policy as _policy
from .. import waf as _waf
from ..bundle import BundleClient
from .eventq import EventQueue

__all__ = ["LofGuard", "GuardRequest", "GuardResult", "client_ip", "REASON_TEXT"]

log = logging.getLogger("linearjeph.lof")
REASON_TEXT = {"block": "Request blocked.", "challenge": "Verification required.", "rate_limited": "Too many requests.",
               "tarpit": "Request blocked.", "unavailable": "Service temporarily unavailable."}
DEFAULT_MAX_BODY = 1024 * 1024
CHALLENGE_HEADER = "LOF-Challenge-Token"
CHALLENGE_COOKIE = "lofc"


class _Unavailable(Exception):
    pass


class GuardRequest(object):
    """What a guard needs to know about one request. ``headers`` may use any case; ``body`` is bytes or ``None``."""

    def __init__(self, method="GET", path="/", query="", headers=None, ip=None, body=None, content_length=None,
                 cookies=None, scheme="https"):
        self.method = (method or "GET").upper()
        self.path = path or "/"
        self.query = query or ""
        self.headers = {str(k): str(v) for k, v in (headers or {}).items()}
        self._lower = {k.lower(): v for k, v in self.headers.items()}
        self.ip = ip
        self.body = body
        self.content_length = content_length if content_length is not None else (len(body) if body is not None else 0)
        self.cookies = dict(cookies or {})
        self.scheme = scheme
        self.request_id = None

    def header(self, name, default=None):
        return self._lower.get(name.lower(), default)


class GuardResult(object):
    def __init__(self, decision, request_id, headers, assess=None):
        self.decision = decision
        self.request_id = request_id
        self.headers = headers          # response headers to add (security headers, LOF-Request-Id, Retry-After, ...)
        self.assess = assess            # the assess response when one was made
        self.delay = 0.0                # tarpit seconds, applied by ``guard.tarpit``
        self.status = decision.status
        self.review = "review" in decision.flags

    @property
    def allowed(self):
        return self.decision.action == "allow"

    @property
    def action(self):
        return self.decision.action

    def body_bytes(self):
        d = self.decision
        text = REASON_TEXT["unavailable"] if d.reason == "unavailable" else REASON_TEXT.get(d.action, "Request blocked.")
        return json.dumps({"error": {"code": d.reason, "message": text}, "request_id": self.request_id},
                          separators=(",", ":")).encode("utf-8")


def _nets(items):
    out = []
    for i in items or ():
        try:
            out.append(ipaddress.ip_network(str(i), strict=False))
        except ValueError:
            pass
    return out


def client_ip(remote_addr, forwarded_for=None, trusted_proxies=()):
    """The caller's address. ``X-Forwarded-For`` is honoured only when the immediate peer is a trusted proxy, and then read
    from the right, skipping trusted hops, so a client cannot choose its own address by sending the header."""
    nets = trusted_proxies if trusted_proxies and not isinstance(trusted_proxies[0], str) else _nets(trusted_proxies)
    if not nets or not remote_addr:
        return remote_addr

    def trusted(ip):
        try:
            a = ipaddress.ip_address(ip)
        except ValueError:
            return False
        return any(a in n for n in nets if n.version == a.version)
    if not trusted(remote_addr) or not forwarded_for:
        return remote_addr
    hops = [h.strip() for h in forwarded_for.split(",") if h.strip()]
    for h in reversed(hops):
        try:
            ipaddress.ip_address(h)
        except ValueError:
            return remote_addr  # a malformed chain is not believed
        if not trusted(h):
            return h
    return remote_addr


def _fast_client(client, timeout):
    """A copy of a ``linearjeph.Client`` with a short timeout and no retries (the guard must never stall a request)."""
    try:
        from ..products import Client
    except Exception:  # pragma: no cover
        return client
    if isinstance(client, Client):
        c = Client(api_key=client.api_key, base_url=client.base_url, org=client.org, timeout=timeout)
        c.retries = 1
        return c
    return client


class LofGuard(object):
    """See the module docstring. Common options:

    ``client`` a ``linearjeph.Client`` (or anything with ``.lof``); ``api`` overrides the LOF API object (tests);
    ``bundle_key`` + ``client`` fetch and verify the bundle, ``bundle`` is a pre-verified static bundle dict;
    ``fail_open`` (default True); ``timeout`` seconds for network calls (0.8); ``assess_routes`` ``{pattern: builder}`` where
    ``builder(request) -> dict of assess fields or None``; ``review_action`` what a ``review`` decision does (allow,
    challenge or block; default allow, flagged on the result); ``waf`` guard-wide mode (off, report, block; default report);
    ``csrf`` ``{"secret", "session_id": callable(request)->str|None, "cookie": "lof_csrf", "header": "X-CSRF-Token",
    "exempt": [patterns]}``; ``max_body_bytes``; ``security_headers`` (True, or an options dict for ``headers.secure``);
    ``trusted_proxies`` CIDRs for ``X-Forwarded-For``; ``country_header`` (for example ``CF-IPCountry``);
    ``tarpit_seconds`` (2, capped at 10) and ``tarpit_max_concurrent`` (50); ``account_fn(request) -> str|None`` names the
    signed-in account for ``per_account`` rate rules and account bans; ``challenge_routes`` / ``classify_routes`` are extra
    path patterns that require a challenge pass or a bot verdict even without a bundle rule."""

    def __init__(self, client=None, api=None, bundle_key=None, bundle=None, fail_open=True, timeout=0.8,
                 assess_routes=None, review_action="allow", waf="report", csrf=None, max_body_bytes=DEFAULT_MAX_BODY,
                 security_headers=True, trusted_proxies=(), country_header=None, tarpit_seconds=2.0,
                 tarpit_max_concurrent=50, report_events=True, event_sample=0.0, bundle_ttl=60, limiter=None,
                 event_queue=None, sleep=time.sleep, clock=time.time, challenge_routes=None, classify_routes=None,
                 account_fn=None):
        if review_action not in ("allow", "challenge", "block"):
            raise ValueError("review_action must be allow, challenge or block")
        if waf not in _waf.WAF_MODES:
            raise ValueError("waf must be one of: " + ", ".join(_waf.WAF_MODES))
        self.account_fn = account_fn
        self.fail_open = fail_open
        self.timeout = timeout
        self.review_action = review_action
        self.waf = waf
        self.max_body_bytes = max_body_bytes
        self.trusted = _nets(trusted_proxies)
        self.country_header = country_header
        self.tarpit_seconds = max(0.0, min(10.0, float(tarpit_seconds)))
        self._tarpit_sem = threading.BoundedSemaphore(max(1, tarpit_max_concurrent))
        self._sleep = sleep
        self._clock = clock
        self.event_sample = event_sample
        self.csrf = dict(csrf) if csrf else None
        if self.csrf:
            if not self.csrf.get("secret"):
                raise ValueError("csrf needs a secret")
            self.csrf.setdefault("cookie", "lof_csrf")
            self.csrf.setdefault("header", "X-CSRF-Token")
            self.csrf.setdefault("exempt", [])
        self.sec_headers = security_headers
        self.assess_routes = [(_policy._compile_pattern(p), b) for p, b in (assess_routes or {}).items()]
        self.challenge_routes = [_policy._compile_pattern(p) for p in (challenge_routes or ())]
        self.classify_routes = [_policy._compile_pattern(p) for p in (classify_routes or ())]
        fast = _fast_client(client, timeout) if client is not None else None
        self.api = api if api is not None else (fast.lof if fast is not None else None)
        self._limiter = limiter or _policy.RateLimiter()
        self._static = None
        self._bundles = None
        if bundle is not None:
            self._static = _policy.CompiledBundle(bundle, limiter=self._limiter)
        elif bundle_key and fast is not None:
            self._bundles = BundleClient(fast, bundle_key, ttl=bundle_ttl, fail_open=fail_open, clock=clock,
                                         limiter=self._limiter)
        self.events = None
        if report_events and self.api is not None:
            self.events = event_queue or EventQueue(lambda batch: self.api.wall.events(batch))

    # ------------------------------------------------------------------ pieces
    def _bundle(self):
        if self._static is not None:
            return self._static
        if self._bundles is None:
            return None
        try:
            return self._bundles.get()
        except Exception as exc:
            log.warning("LOF policy bundle unavailable (%s)", exc.__class__.__name__)
            if not self.fail_open:
                raise _Unavailable()
            return None

    def _remote(self, label, fn, default):
        """Run a network call; on any failure fail open (return ``default``) or closed (raise ``_Unavailable``)."""
        if self.api is None:
            return default
        try:
            return fn()
        except Exception as exc:
            log.warning("LOF %s call failed (%s); %s", label, exc.__class__.__name__,
                        "failing open" if self.fail_open else "failing closed")
            if not self.fail_open:
                raise _Unavailable()
            return default

    def _classify(self, req):
        return self._remote("classify", lambda: self.api.bot.classify(
            ip=req.ip, user_agent=req.header("User-Agent", ""), headers=req.headers, path=req.path), {"verdict": "human"})

    def _challenge_ok(self, req):
        token = req.header(CHALLENGE_HEADER) or req.cookies.get(CHALLENGE_COOKIE)
        if not token:
            return False
        res = self._remote("challenge verify", lambda: self.api.bot.verify(token, ip=req.ip,
                                                                           user_agent=req.header("User-Agent")),
                           {"valid": True})
        return bool(isinstance(res, dict) and res.get("valid"))

    def _csrf_failure(self, req):
        c = self.csrf
        if not c or req.method in _csrf.SAFE_METHODS:
            return None
        if (req.header("Authorization") or "").lower().startswith("bearer "):
            return None  # not ambient (cookie) credentials: CSRF does not apply
        if any(_policy.match_pattern(p, req.path) for p in c["exempt"]):
            return None
        sid_fn = c.get("session_id")
        sid = sid_fn(req) if callable(sid_fn) else req.cookies.get(sid_fn or "sid")
        if not sid:
            return None  # anonymous: there is no session to ride
        cookie = req.cookies.get(c["cookie"])
        sent = req.header(c["header"])
        if not cookie or not sent:
            return "csrf_missing"
        return None if _csrf.is_valid(cookie, sid, c["secret"], submitted=sent, now=self._clock()) else "csrf_invalid"

    def _assess_builder(self, req, event, override=None):
        if override is not None:
            if callable(override):
                return override
            ev = override
            return lambda r: {"event": ev, "event_id": r.request_id, "ip": r.ip}
        for rx, builder in self.assess_routes:
            if rx.match(req.path):
                return builder
        if event:
            return lambda r: {"event": event, "event_id": r.request_id, "ip": r.ip}
        return None

    def _assess(self, req, event, override=None):
        builder = self._assess_builder(req, event, override)
        if builder is None:
            return None, None
        fields = builder(req)
        if not fields:
            return None, None
        res = self._remote("assess", lambda: self.api.assess(**fields), None)
        if not isinstance(res, dict):
            return None, None
        dec = res.get("decision")
        if dec == "deny":
            return _policy.Decision("block", "assess_deny"), res
        if dec == "step_up":
            return _policy.Decision("challenge", "assess_step_up"), res
        if dec == "review":
            if self.review_action == "block":
                return _policy.Decision("block", "assess_review"), res
            if self.review_action == "challenge":
                return _policy.Decision("challenge", "assess_review"), res
            d = _policy.Decision("allow", "assess_review", flags=["review"])
            return d, res
        return None, res

    # ------------------------------------------------------------------ main entry
    def inspect(self, req, assess=None, only_assess=False):
        """Evaluate one request. ``assess`` (an event name, or a builder ``request -> assess fields``) forces an assess on this
        request regardless of the route table (used by the Django decorator and the Flask ``protect`` decorator);
        ``only_assess=True`` skips everything else because a middleware already ran it. Returns a ``GuardResult``; call ``guard.tarpit(result)`` before responding when its
        ``action`` is ``tarpit``, and ``guard.finish(req, result, status)`` after the response is known."""
        rid = "lofreq_" + os.urandom(8).hex()
        req.request_id = rid
        h = _headers.secure(self.sec_headers if isinstance(self.sec_headers, dict) else None) if self.sec_headers else {}
        h = dict(h)
        h["LOF-Request-Id"] = rid
        assess_res = None
        try:
            decision, assess_res = self._decide(req, assess, only_assess)
        except _Unavailable:
            decision = _policy.Decision("block", "unavailable")
            decision.status = 503
            h["Retry-After"] = "5"
        except Exception as exc:  # a bug here must not take the application down
            log.error("LOF guard error (%s)", exc.__class__.__name__)
            if self.fail_open:
                decision = _policy.Decision("allow", "guard_error")
            else:
                decision = _policy.Decision("block", "unavailable")
                decision.status = 503
        if decision.action == "challenge":
            h["LOF-Challenge"] = "required"
        if decision.action == "rate_limited":
            h["Retry-After"] = str(decision.retry_after or 1)
        if "review" in decision.flags:
            h["LOF-Decision"] = "review"
        result = GuardResult(decision, rid, h, assess_res)
        if decision.action == "tarpit":
            result.delay = self.tarpit_seconds
        return result

    def _decide(self, req, assess=None, only_assess=False):
        if only_assess:
            if assess is None:
                return _policy.Decision("allow", "ok"), None
            d, res = self._assess(req, None, assess)
            return (d if d is not None and d.action != "allow" else (d or _policy.Decision("allow", "ok"))), res
        if self.max_body_bytes and req.content_length > self.max_body_bytes:
            return _policy.Decision("block", "body_too_large"), None
        compiled = self._bundle()
        country = req.header(self.country_header) if self.country_header else None
        info = _policy.RequestInfo(method=req.method, path=req.path, ip=req.ip, headers=req.headers, country=country,
                                   body_size=req.content_length, now=self._clock(),
                                   account=self.account_fn(req) if self.account_fn else None)
        cache = {}

        def bot_fn():
            if "bot" not in cache:
                cache["bot"] = self._classify(req)
            return cache["bot"]

        def waf_fn(mode):
            return _waf.inspect(path=req.path, query=req.query, body=req.body, mode=mode)

        def challenge_fn():
            if "ch" not in cache:
                cache["ch"] = self._challenge_ok(req)
            return cache["ch"]
        route = compiled.match_route(req.method, req.path) if compiled is not None else None
        rules = (route or {}).get("rules") or {}
        if compiled is not None:
            decision = compiled.evaluate(info, bot_fn=bot_fn, waf_fn=waf_fn, challenge_fn=challenge_fn)
        else:
            decision = _policy.Decision("allow", "no_bundle")
        if decision.action != "allow":
            return decision, None
        if any(rx.match(req.path) for rx in self.classify_routes) and "bot" not in cache:
            v = (bot_fn() or {}).get("verdict")
            if v in ("bot", "ai_agent"):
                return _policy.Decision("block", "bot_blocked", decision.route), None
        if any(rx.match(req.path) for rx in self.challenge_routes) and not challenge_fn():
            return _policy.Decision("challenge", "challenge_required", decision.route), None
        if rules.get("waf") is None and self.waf != "off":
            res = _waf.inspect(path=req.path, query=req.query, body=req.body, mode=self.waf)
            if res["blocked"]:
                return _policy.Decision("block", "waf", decision.route, findings=res["findings"]), None
            if res["findings"]:
                decision.flags.append("waf_report")
                decision.findings = res["findings"]
        bad = self._csrf_failure(req)
        if bad:
            return _policy.Decision("block", bad, decision.route), None
        assess_decision, assess_res = self._assess(req, decision.assess_event, assess)
        if assess_decision is not None:
            assess_decision.route = decision.route
            if assess_decision.action == "allow":
                decision.flags.extend(assess_decision.flags)
                decision.reason = assess_decision.reason
            else:
                return assess_decision, assess_res
        return decision, assess_res

    # ------------------------------------------------------------------ after
    def tarpit(self, result):
        """Sleep ``result.delay`` seconds, unless too many requests are already being tarpitted (then answer at once so the
        tarpit itself cannot exhaust your workers)."""
        if not result.delay:
            return False
        if not self._tarpit_sem.acquire(False):
            return False
        try:
            self._sleep(result.delay)
        finally:
            self._tarpit_sem.release()
        return True

    def finish(self, req, result, status):
        """Report the finished request to the event queue (errors, blocks and a sample of successes)."""
        if self.events is None:
            return
        keep = status >= 400 or result.decision.action != "allow"
        if not keep and self.event_sample > 0:
            keep = (int(result.request_id[-6:], 16) % 10000) < self.event_sample * 10000
        if keep:
            self.events.put({"ip": req.ip, "path": req.path[:512], "method": req.method, "status": int(status),
                             "ua": (req.header("User-Agent", "") or "")[:256], "at": int(self._clock()),
                             "decision": result.decision.action, "reason": result.decision.reason,
                             "request_id": result.request_id})

    def close(self):
        if self.events is not None:
            self.events.close()
