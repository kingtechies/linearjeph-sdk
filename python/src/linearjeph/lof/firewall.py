"""Pure policy-bundle evaluator: the Python twin of the server's ``apps/api-core/lofwall/evaluate.py`` (contract O, P, R).
Standard library only. Every SDK guard is tested against ``docs/lof/vectors-v2-firewall.json``.

    from linearjeph.lof import firewall
    firewall.evaluate(bundle, {"method": "GET", "path": "/health", "ip": "203.0.113.9", "at": 1767610800})
    # -> {"decision": "allow", "rule": "route:1", "reason": "ok"}

Decisions: allow | challenge | block | rate_limited. ``rule`` says where the decision came from (``ban:12``,
``route:7.country_deny``, ``lockdown.money``, ``vpatch:CVE-...``, ``indicator``, ``route:7`` or ``None``); ``reason`` is a
stable machine code. Order: route match, bans (the allow-list wins), intel indicators, maintenance lockdown, virtual
patches, money kill switch, then the route rules (ip_deny, ip_allow, country_deny, country_allow, asn_deny, block_tor,
block_datacenter, ai_agents, bots, rate, hours, max_body_kb, waf, require_challenge, assess_event). A route with
``mode: "report"`` never enforces: the first violation is returned as allow with reason ``report:<code>``.

Request fields: method, path (decoded, no query), ip, country, asn, ua, account_ref, device_token, ja3, ja4, body_kb, at,
bot_verdict, rate_ip_count, rate_account_count (requests in the route's window including this one), waf_hit,
challenge_passed. Missing fields are empty or zero.
"""
import datetime
import functools
import hashlib
import hmac
import ipaddress
import json
import re

try:  # Python 3.9+
    from zoneinfo import ZoneInfo
except ImportError:  # pragma: no cover
    ZoneInfo = None

from ._util import canonical

__all__ = ["evaluate", "glob_match", "split_path", "wild_match", "match_route", "route_matches", "sign", "verify",
           "ban_scope"]


# ------------------------------------------------------------------------------------------------ signature
def sign(bundle_key, bundle):
    body = dict((k, v) for k, v in bundle.items() if k != "signature")
    return hmac.new(bundle_key.encode("utf-8"), canonical(body).encode("utf-8"), hashlib.sha256).hexdigest()


def verify(bundle_key, bundle):
    sig = bundle.get("signature")
    if not isinstance(sig, str):
        return False
    try:
        return hmac.compare_digest(sig, sign(bundle_key, bundle))
    except (ValueError, TypeError):
        return False


# ------------------------------------------------------------------------------------------------ path + glob
def _unquote(text):
    from urllib.parse import unquote
    return unquote(text)


def split_path(path, resolve=True, decode=True):
    path = str(path or "")
    for ch in ("?", "#"):
        path = path.split(ch, 1)[0]
    if decode:
        path = _unquote(path).replace("\\", "/")
    out = []
    for seg in path.split("/"):
        if seg == "" or seg == ".":
            continue
        if seg == ".." and resolve:
            if out:
                out.pop()
            continue
        out.append(seg)
    return out


def glob_match(pattern, path):
    """``*`` is exactly one path segment (inside a longer segment, such as ``*.png``, it matches within that segment), ``**`` (last segment only) is the rest of the path, zero or more segments.
    Empty and ``.`` segments are ignored, ``..`` is resolved in the request path, matching is case-insensitive."""
    ps = [p.lower() for p in split_path(pattern, resolve=False, decode=False)]
    xs = [x.lower() for x in split_path(path)]
    for i, p in enumerate(ps):
        if p == "**":
            return i == len(ps) - 1
        if i >= len(xs):
            return False
        if p == "*":
            continue
        if "*" in p:  # a wildcard inside a segment (``*.png``, ``v*``) matches within that one segment
            if not re.fullmatch("[^/]*".join(re.escape(q) for q in p.split("*")), xs[i]):
                return False
        elif p != xs[i]:
            return False
    return len(xs) == len(ps)


def wild_match(pattern, text):
    """Case-insensitive match where ``*`` is any run of characters (user-agent bans); no ``*`` means exact."""
    p, t = pattern.lower(), text.lower()
    if "*" not in p:
        return p == t
    parts = p.split("*")
    if not t.startswith(parts[0]):
        return False
    pos = len(parts[0])
    for part in parts[1:-1]:
        idx = t.find(part, pos)
        if idx < 0:
            return False
        pos = idx + len(part)
    last = parts[-1]
    return t.endswith(last) and len(t) - len(last) >= pos


def route_matches(route, method, path):
    methods = [str(m).upper() for m in (route.get("methods") or [])]
    if methods and str(method).upper() not in methods:
        return False
    return glob_match(route.get("pattern", ""), path)


def match_route(routes, method, path):
    for route in routes or []:
        if route_matches(route, method, path):
            return route
    return None


# ------------------------------------------------------------------------------------------------ networks
def parse_ip(text):
    try:
        ip = ipaddress.ip_address(str(text).strip())
    except ValueError:
        return None
    if ip.version == 6 and ip.ipv4_mapped is not None:
        return ip.ipv4_mapped
    return ip


@functools.lru_cache(maxsize=64)
def _nets_cached(entries):
    return _nets_parse(entries)


def _nets(entries):
    if isinstance(entries, str):  # a whitespace or comma separated list is accepted too
        entries = [x for x in re.split(r"[\s,]+", entries) if x]
    return _nets_cached(tuple(entries))


def _nets_parse(entries):
    out = []
    for e in entries:
        try:
            out.append(ipaddress.ip_network(str(e).strip(), strict=False))
        except ValueError:
            continue
    return out


def ip_in(ip, entries):
    if ip is None or not entries:
        return False
    return any(ip.version == n.version and ip in n for n in _nets(entries))


# ------------------------------------------------------------------------------------------------ request
def _int_or_none(v):
    if isinstance(v, bool) or v is None:
        return None
    try:
        return int(v)
    except (TypeError, ValueError):
        return None


def _asn(v):
    t = str(v).strip().upper()
    t = t[2:] if t.startswith("AS") else t
    return int(t) if t.isdigit() else -1


def _norm(req):
    req = req or {}
    return {
        "method": str(req.get("method") or "GET").upper(),
        "path": str(req.get("path") or "/"),
        "ip": parse_ip(req.get("ip")),
        "country": str(req.get("country") or "").upper(),
        "asn": _int_or_none(req.get("asn")),
        "ua": str(req.get("ua") or ""),
        "account_ref": str(req.get("account_ref") or ""),
        "device_token": str(req.get("device_token") or ""),
        "ja3": str(req.get("ja3") or "").lower(),
        "ja4": str(req.get("ja4") or "").lower(),
        "body_kb": _int_or_none(req.get("body_kb")),
        "at": _int_or_none(req.get("at")) or 0,
        "bot_verdict": req.get("bot_verdict") or None,
        "rate_ip": _int_or_none(req.get("rate_ip_count")) or 0,
        "rate_account": _int_or_none(req.get("rate_account_count")) or 0,
        "waf_hit": req.get("waf_hit") or None,
        "challenge_passed": bool(req.get("challenge_passed")),
        # local extensions: an already-known Tor / datacenter verdict overrides the bundle's CIDR lists
        "tor": req.get("tor") if isinstance(req.get("tor"), bool) else None,
        "datacenter": req.get("datacenter") if isinstance(req.get("datacenter"), bool) else None,
    }


def _d(decision, rule, reason):
    return {"decision": decision, "rule": rule, "reason": reason}


# ------------------------------------------------------------------------------------------------ bans, allow-list
def _entry_matches(kind, value, r):
    value = "" if value is None else str(value)
    if kind == "ip":
        ip = parse_ip(value)
        return ip is not None and r["ip"] is not None and ip == r["ip"]
    if kind == "cidr":
        return ip_in(r["ip"], [value])
    if kind == "country":
        return bool(r["country"]) and value.upper() == r["country"]
    if kind == "asn":
        v = value.upper()
        v = v[2:] if v.startswith("AS") else v
        return r["asn"] is not None and v.isdigit() and int(v) == r["asn"]
    if kind == "device":
        return bool(r["device_token"]) and value == r["device_token"]
    if kind == "account":
        return bool(r["account_ref"]) and value == r["account_ref"]
    if kind == "user_agent":
        return bool(r["ua"]) and wild_match(value, r["ua"])
    if kind == "ja3":
        return bool(r["ja3"]) and value.lower() == r["ja3"]
    if kind == "ja4":
        return bool(r["ja4"]) and value.lower() == r["ja4"]
    return False


def ban_scope(scope):
    """Bundle scope is ``"app"`` (whole app) or ``{"routes": [ids]}``; a bare id list is accepted too."""
    if isinstance(scope, dict):
        return list(scope.get("routes") or [])
    if isinstance(scope, list):
        return scope
    return []


def _expired(entry, at):
    exp = entry.get("expires_at")
    return exp is not None and at >= int(exp)


def _allow_listed(allow, r):
    return any(_entry_matches(a.get("kind", ""), a.get("value"), r) and not _expired(a, r["at"]) for a in allow or [])


# ------------------------------------------------------------------------------------------------ hours
def _hm(text):
    h, m = str(text).split(":", 1)
    return int(h) * 60 + int(m)


def _tz(name):
    if ZoneInfo is not None:
        try:
            return ZoneInfo(name or "UTC")
        except Exception:  # unknown zone: fall back to UTC
            pass
    return datetime.timezone.utc


def _in_hours(hours, at):
    windows = hours.get("allow") or []
    if not windows:
        return True
    local = datetime.datetime.fromtimestamp(at, _tz(hours.get("tz")))
    mins = local.hour * 60 + local.minute
    for start, end in windows:
        s, e = _hm(start), _hm(end)
        if s == e:
            return True
        if (s < e and s <= mins < e) or (s > e and (mins >= s or mins < e)):
            return True
    return False


# ------------------------------------------------------------------------------------------------ policy helpers
_BOT_BAD = ("bot", "suspicious")


def _bot_decision(policy, verdict):
    if policy in (None, "", "allow") or verdict not in ("bot", "suspicious", "verified_bot"):
        return None
    if policy == "allow_verified":
        if verdict == "bot":
            return "block", "bot_block"
        if verdict == "suspicious":
            return "challenge", "bot_challenge"
    elif policy == "challenge":
        if verdict in _BOT_BAD:
            return "challenge", "bot_challenge"
    elif policy == "block":
        return "block", "bot_block"
    return None


def _finish(notes, route, assess_event):
    if notes:
        return _d("allow", notes[0][0], notes[0][1])
    if route is None:
        return _d("allow", None, "no_route")
    if assess_event:
        return _d("allow", "route:%s" % route.get("id"), "assess:%s" % assess_event)
    return _d("allow", "route:%s" % route.get("id"), "ok")


# ------------------------------------------------------------------------------------------------ evaluator
def evaluate(bundle, request):
    """``{"decision", "rule", "reason"}`` for ``request`` (a dict, see the module doc) under ``bundle``."""
    r = _norm(request)
    at = r["at"]
    route = match_route(bundle.get("routes") or [], r["method"], r["path"])
    allowed = _allow_listed(bundle.get("allow") or [], r)
    intel = bundle.get("intel") or {}
    lock = bundle.get("lockdown") or {}
    notes = []

    # 2. bans, then threat-intel indicators
    if not allowed:
        for b in bundle.get("bans") or []:
            if _expired(b, at):
                continue
            scope = ban_scope(b.get("scope"))
            if scope and (route is None or route.get("id") not in scope):
                continue
            if not _entry_matches(b.get("kind", ""), b.get("value"), r):
                continue
            rule, action = "ban:%s" % b.get("id"), b.get("action", "block")
            if action == "block":
                return _d("block", rule, "ban_block")
            if action == "challenge":
                return _d("challenge", rule, "ban_challenge")
            if action == "step_up":
                return _d("challenge", rule, "ban_step_up")
            if action == "review":
                notes.append((rule, "ban_review"))
        for ind in intel.get("indicators") or []:
            if ind.get("type") in ("ip", "cidr") and not _expired(ind, at) and _entry_matches(ind["type"], ind.get("value"), r):
                return _d("block", "indicator", "indicator")

    # 3. maintenance lockdown
    maint = lock.get("maintenance") or {}
    if maint.get("active") and not allowed:
        if not ip_in(r["ip"], maint.get("allow_ips") or []) and not any(
                glob_match(p, r["path"]) for p in maint.get("allow_paths") or []):
            return _d("block", "lockdown.maintenance", "maintenance")

    # 4. virtual patches
    vp = bundle.get("vpatch") or {}
    if vp.get("mode") in ("report", "block"):
        for v in vp.get("rules") or []:
            vm = [str(m).upper() for m in (v.get("methods") or [])]
            if vm and r["method"] not in vm:
                continue
            if glob_match(v.get("path", ""), r["path"]):
                if vp["mode"] == "block":
                    return _d("block", "vpatch:%s" % v.get("id"), "vpatch")
                notes.append(("vpatch:%s" % v.get("id"), "report:vpatch"))
                break

    if route is None:
        return _finish(notes, None, None)
    rid = route.get("id")

    # 5. money kill switch
    if route.get("money") and (lock.get("money") or {}).get("active"):
        return _d("block", "lockdown.money", "money_locked")

    # 6. route rules
    rules = route.get("rules") or {}
    report_mode = route.get("mode") == "report"

    def fail(key, code, decision="block"):
        if report_mode:
            notes.append(("route:%s.%s" % (rid, key), "report:" + code))
            return None
        return _d(decision, "route:%s.%s" % (rid, key), code)

    res = None
    ip = r["ip"]
    if rules.get("ip_deny") and ip_in(ip, rules["ip_deny"]):
        res = fail("ip_deny", "ip_deny")
    if res is None and rules.get("ip_allow") and not ip_in(ip, rules["ip_allow"]):
        res = fail("ip_allow", "ip_not_allowed")
    if res is None and rules.get("country_deny") and r["country"] and r["country"] in [str(c).upper() for c in rules["country_deny"]]:
        res = fail("country_deny", "country_deny")
    if res is None and rules.get("country_allow") and r["country"] not in [str(c).upper() for c in rules["country_allow"]]:
        res = fail("country_allow", "country_not_allowed")
    if res is None and rules.get("asn_deny") and r["asn"] is not None and r["asn"] in [_asn(a) for a in rules["asn_deny"]]:
        res = fail("asn_deny", "asn_deny")
    if res is None and rules.get("block_tor") and (
            r["tor"] if r["tor"] is not None else ip_in(ip, intel.get("tor_cidrs") or [])):
        res = fail("block_tor", "tor")
    if res is None and rules.get("block_datacenter") and (
            r["datacenter"] if r["datacenter"] is not None else ip_in(ip, intel.get("datacenter_cidrs_compact") or [])):
        res = fail("block_datacenter", "datacenter")

    verdict = r["bot_verdict"]
    if verdict is None and r["ua"] and any(str(s).lower() in r["ua"].lower() for s in bundle.get("ai_agent_uas") or []):
        verdict = "ai_agent"
    if res is None and verdict == "ai_agent":
        pol = rules.get("ai_agents")
        if pol == "block":
            res = fail("ai_agents", "ai_agent_block")
        elif pol == "challenge":
            res = fail("ai_agents", "ai_agent_challenge", "challenge")
    if res is None:
        bd = _bot_decision(rules.get("bots"), verdict)
        if bd:
            res = fail("bots", bd[1], bd[0])

    rate = rules.get("rate") or {}
    if res is None and rate.get("per_ip") and r["rate_ip"] > int(rate["per_ip"]):
        res = fail("rate", "rate_ip", "rate_limited")
    if res is None and rate.get("per_account") and r["account_ref"] and r["rate_account"] > int(rate["per_account"]):
        res = fail("rate", "rate_account", "rate_limited")
    if res is None and rules.get("hours") and not _in_hours(rules["hours"], at):
        res = fail("hours", "outside_hours")
    if res is None and rules.get("max_body_kb") is not None and r["body_kb"] is not None and r["body_kb"] > int(rules["max_body_kb"]):
        res = fail("max_body_kb", "body_too_large")
    if res is None and rules.get("waf") in ("report", "block") and r["waf_hit"]:
        if rules["waf"] == "block":
            res = fail("waf", "waf_block")
        else:
            notes.append(("route:%s.waf" % rid, "report:waf"))
    if res is None and rules.get("require_challenge") and not r["challenge_passed"]:
        res = fail("require_challenge", "challenge_required", "challenge")
    if res is not None:
        return res
    return _finish(notes, route, rules.get("assess_event"))
