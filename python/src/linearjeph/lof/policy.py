"""Local policy evaluator for the signed policy bundle (contract O, P, R). Standard library only.

    from linearjeph.lof.policy import CompiledBundle, RequestInfo
    cb = CompiledBundle(bundle)                       # a verified bundle (see linearjeph.lof.bundle)
    d = cb.evaluate(RequestInfo(method="POST", path="/api/transfers/1", ip="203.0.113.9"))
    d.action                                          # allow | challenge | block | rate_limited | tarpit

Route matching (contract R): the path is split on ``/`` (empty and ``.`` segments dropped, ``..`` resolved, percent
escapes decoded, case-insensitive); ``*`` matches exactly one segment, ``**`` as the last segment matches the rest of the
path including nothing (``/api/**`` matches ``/api``). The first route in the bundle's order whose pattern and methods
(empty or absent = all) match wins.

The decision logic is ``linearjeph.lof.firewall.evaluate`` (a port of the server's ``lofwall/evaluate.py``, checked against
``docs/lof/vectors-v2-firewall.json``). ``CompiledBundle.evaluate`` gathers the inputs that pure function needs (bot verdict,
WAF hit, rate counts, challenge pass) lazily through your callbacks and returns a ``Decision`` whose ``rule`` and ``reason``
are the server's stable codes.
"""
import bisect
import ipaddress
import re
import threading
import time

from . import firewall as _fw

__all__ = ["CompiledBundle", "RequestInfo", "Decision", "RateLimiter", "match_pattern", "IpSet", "STATUS"]

STATUS = {"allow": 200, "challenge": 401, "block": 403, "rate_limited": 429, "tarpit": 403}
_POLICIES = ("allow", "challenge", "block", "tarpit")


class Decision(object):
    """The outcome. ``action`` is one of allow, challenge, block, rate_limited, tarpit; ``reason`` is a short code."""

    def __init__(self, action="allow", reason="ok", route=None, retry_after=None, assess_event=None, flags=None,
                 findings=None, rule=None):
        self.action = action
        self.reason = reason
        self.status = STATUS[action]
        self.route = route
        self.rule = rule
        self.retry_after = retry_after
        self.assess_event = assess_event
        self.flags = list(flags or [])
        self.findings = list(findings or [])

    @property
    def allowed(self):
        return self.action == "allow"

    def __repr__(self):
        return "Decision(%s, %s)" % (self.action, self.reason)


class RequestInfo(object):
    """What the evaluator needs about one request. Unknown values stay ``None``."""

    def __init__(self, method="GET", path="/", ip=None, headers=None, country=None, asn=None, user_agent=None,
                 account=None, device=None, identifiers=None, body_size=0, tor=None, datacenter=None, now=None,
                 challenge_passed=None, ja3=None, ja4=None):
        self.method = (method or "GET").upper()
        self.path = path or "/"
        self.ip = ip
        self.headers = headers or {}
        self.country = country.upper() if isinstance(country, str) else None
        digits = str(asn).upper().lstrip("AS") if isinstance(asn, (int, str)) and not isinstance(asn, bool) else ""
        self.asn = int(digits) if digits.isdigit() else None
        self.user_agent = user_agent if user_agent is not None else self.headers.get("User-Agent")
        self.account = account
        self.device = device
        self.identifiers = list(identifiers or [])
        self.body_size = int(body_size or 0)
        self.tor = tor
        self.datacenter = datacenter
        self.now = time.time() if now is None else now
        self.challenge_passed = challenge_passed
        self.ja3 = ja3
        self.ja4 = ja4


# ------------------------------------------------------------------------------------------------ route matching
class _Pattern(object):
    """A validated route pattern with a regex-like ``match(path)``."""

    def __init__(self, pattern):
        if not isinstance(pattern, str) or not pattern.startswith("/"):
            raise ValueError("a route pattern starts with /")
        self.pattern = pattern

    def match(self, path):
        return _fw.glob_match(self.pattern, path)


def _compile_pattern(pattern):
    return _Pattern(pattern)


def match_pattern(pattern, path):
    """True when ``path`` (no query string) matches the route ``pattern``."""
    return _Pattern(pattern).match(path)


# ------------------------------------------------------------------------------------------------ IP sets
def _parse_nets(items):
    if isinstance(items, str):
        items = [x for x in re.split(r"[\s,]+", items) if x]
    nets = []
    for it in items or []:
        try:
            nets.append(ipaddress.ip_network(str(it).strip(), strict=False))
        except ValueError:
            continue
    return nets


class IpSet(object):
    """CIDR and address membership by bisect over merged integer ranges (microseconds per lookup)."""

    def __init__(self, items=()):
        self._r = {4: [], 6: []}
        for n in _parse_nets(items):
            self._r[n.version].append((int(n.network_address), int(n.broadcast_address)))
        self._starts = {}
        for v, rs in self._r.items():
            rs.sort()
            merged = []
            for s, e in rs:
                if merged and s <= merged[-1][1] + 1:
                    merged[-1] = (merged[-1][0], max(merged[-1][1], e))
                else:
                    merged.append((s, e))
            self._r[v] = merged
            self._starts[v] = [m[0] for m in merged]

    def __len__(self):
        return len(self._r[4]) + len(self._r[6])

    def __contains__(self, ip):
        try:
            a = ipaddress.ip_address(str(ip))
        except ValueError:
            return False
        if a.version == 6 and a.ipv4_mapped is not None:
            a = a.ipv4_mapped
        n = int(a)
        i = bisect.bisect_right(self._starts[a.version], n) - 1
        return i >= 0 and self._r[a.version][i][0] <= n <= self._r[a.version][i][1]


# ------------------------------------------------------------------------------------------------ rate limit
class RateLimiter(object):
    """Fixed-window counters, bounded in size. ``hit`` returns ``(allowed, retry_after_seconds)``."""

    def __init__(self, max_keys=50000, clock=time.time):
        self._d = {}
        self._lock = threading.Lock()
        self.max_keys = max_keys
        self._clock = clock

    def hit(self, key, limit, window):
        count, retry = self.count(key, window)
        return (False, retry) if count > limit else (True, 0)

    def count(self, key, window):
        """Count one request under ``key``: returns ``(requests in the current window including this one, retry_after)``."""
        now = self._clock()
        with self._lock:
            rec = self._d.get(key)
            if rec is None or now >= rec[0]:
                if len(self._d) >= self.max_keys:
                    for k in [k for k, v in self._d.items() if now >= v[0]]:
                        del self._d[k]
                    if len(self._d) >= self.max_keys:
                        self._d.clear()  # under a flood of distinct keys, forget rather than grow without bound
                rec = [now + window, 0]
                self._d[key] = rec
            rec[1] += 1
            return rec[1], max(1, int(rec[0] - now + 0.999))


# ------------------------------------------------------------------------------------------------ evaluator
def _int(v, default=None):
    return v if isinstance(v, int) and not isinstance(v, bool) else default


def _as_epoch(v):
    if v is None:
        return None
    if isinstance(v, int) and not isinstance(v, bool):
        return v
    if isinstance(v, str):
        try:
            import datetime
            s = v.replace("Z", "+00:00")
            d = datetime.datetime.fromisoformat(s)
            if d.tzinfo is None:
                d = d.replace(tzinfo=datetime.timezone.utc)
            return int(d.timestamp())
        except ValueError:
            return None
    return None


def _minutes(hhmm):
    m = re.fullmatch(r"([01]?\d|2[0-3]):([0-5]\d)", str(hhmm))
    return int(m.group(1)) * 60 + int(m.group(2)) if m else None


def _local_minutes(now, tz):
    import datetime
    d = datetime.datetime.fromtimestamp(now, datetime.timezone.utc)
    if tz and str(tz).upper() not in ("UTC", "Z", "GMT"):
        try:
            from zoneinfo import ZoneInfo
            d = d.astimezone(ZoneInfo(tz))
        except Exception:
            return None  # unknown zone or no tz database: the rule cannot be evaluated, so it is skipped
    return d.hour * 60 + d.minute


class CompiledBundle(object):
    """A bundle prepared for evaluation. Build once per bundle version."""

    def __init__(self, bundle, limiter=None):
        if not isinstance(bundle, dict):
            raise TypeError("bundle must be a dict")
        self.bundle = bundle
        self.version = bundle.get("version")
        self.limiter = limiter or RateLimiter()
        view = dict(bundle)
        if "allow" not in view and isinstance(bundle.get("allowlist"), list):  # pre-v2 name of the allow list
            view["allow"] = [a for a in bundle["allowlist"] if isinstance(a, dict)]
        self._view = view
        self.routes = [r for r in (bundle.get("routes") or []) if isinstance(r, dict) and isinstance(r.get("pattern"), str)
                       and r["pattern"].startswith("/")]

    def match_route(self, method, path):
        return _fw.match_route(self.routes, method or "GET", path)

    def decide(self, request):
        """The pure server-shaped evaluation: ``request`` is a dict (see ``linearjeph.lof.firewall``)."""
        return _fw.evaluate(self._view, request)

    def evaluate(self, req, bot_fn=None, waf_fn=None, challenge_fn=None):
        """Return a ``Decision``. ``bot_fn()`` returns the bot verdict dict (``{"verdict": ...}``) and is only called when a
        rule needs it; ``waf_fn(mode)`` returns a ``waf.inspect`` result; ``challenge_fn()`` returns True when the request
        carries a valid challenge pass (used when ``req.challenge_passed`` is ``None``)."""
        route = self.match_route(req.method, req.path)
        rules = (route.get("rules") if route else None) or {}
        rid = route.get("id") if route else None
        r = {"method": req.method, "path": req.path, "ip": req.ip, "country": req.country, "asn": req.asn,
             "ua": req.user_agent, "account_ref": req.account, "device_token": req.device, "ja3": req.ja3, "ja4": req.ja4,
             "body_kb": (req.body_size + 1023) // 1024, "at": int(req.now), "tor": req.tor, "datacenter": req.datacenter}
        if (rules.get("ai_agents") or rules.get("bots")) and bot_fn is not None:
            r["bot_verdict"] = (bot_fn() or {}).get("verdict")
        retry = None
        rate = rules.get("rate")
        if isinstance(rate, dict):
            window = _int(rate.get("window_s"), 60)
            if _int(rate.get("per_ip")) and req.ip:
                r["rate_ip_count"], retry = self.limiter.count("%s|per_ip|%s" % (rid, req.ip), window)
            if _int(rate.get("per_account")) and req.account:
                r["rate_account_count"], retry2 = self.limiter.count("%s|per_account|%s" % (rid, req.account), window)
                retry = max(retry or 0, retry2)
        findings = []
        waf_mode = rules.get("waf")
        if waf_mode in ("report", "block") and waf_fn is not None:
            res = waf_fn(waf_mode) or {}
            findings = res.get("findings") or []
            hit = res.get("blocked") if waf_mode == "block" else bool(findings)
            if hit:
                first = findings[0] if findings else None
                r["waf_hit"] = (first.get("id") if isinstance(first, dict) else None) or "waf"
        if rules.get("require_challenge"):
            r["challenge_passed"] = self._passed(req, challenge_fn)
        out = _fw.evaluate(self._view, r)
        if out["decision"] == "allow" and route is not None and route.get("mode") != "report":
            # local extension (not in the server contract): ``tarpit`` as a bots / ai_agents policy slows the response
            v = r.get("bot_verdict")
            if (rules.get("bots") == "tarpit" and v in ("bot", "suspicious")) or (rules.get("ai_agents") == "tarpit" and
                                                                                  v == "ai_agent"):
                return Decision("tarpit", "bot_tarpit", rid, rule="route:%s.bots" % rid)
        action, reason = out["decision"], out["reason"]
        flags, assess = [], None
        if reason == "ban_review":
            flags.append("ban_review")
        elif reason == "report:waf":
            flags.append("waf_report")
        elif reason.startswith("assess:"):
            assess = reason[len("assess:"):]
        if action == "allow" and findings and "waf_report" not in flags and waf_mode == "report" and r.get("waf_hit"):
            flags.append("waf_report")
        return Decision(action, reason, rid, retry_after=retry if action == "rate_limited" else None,
                        assess_event=assess, flags=flags, findings=findings if findings else None, rule=out["rule"])

    @staticmethod
    def _passed(req, challenge_fn):
        if req.challenge_passed is not None:
            return bool(req.challenge_passed)
        return bool(challenge_fn()) if challenge_fn is not None else False
