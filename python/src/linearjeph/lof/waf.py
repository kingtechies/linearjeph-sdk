"""Lightweight in-app WAF heuristics (contract J). Standard library only.

Score based and report-only by default. It looks at the path, query and every string in a JSON body (keys and values,
bounded depth and count), URL-decodes up to twice, and matches SQL injection, XSS, path traversal and command injection
shapes. It is a speed bump and a signal for the policy engine, not a replacement for parameterised queries and output
encoding.

    from linearjeph.lof import waf
    r = waf.inspect(path="/a", query="q=1' OR 1=1--", body={"note": "hi"}, mode="block")
    r["action"]   # "block" | "report" | "allow"
"""
import html
import json
import re
from urllib.parse import parse_qsl, unquote_plus

__all__ = ["inspect", "WAF_MODES", "BLOCK_SCORE"]

WAF_MODES = ("off", "report", "block")
BLOCK_SCORE = 50
_MAX_STRINGS = 2000
_MAX_LEN = 4096
_MAX_DEPTH = 10

_I = re.I
_RULES = [
    # (category, name, weight, pattern) matched against the decoded, lower-cased, whitespace-normalised value
    ("sqli", "union_select", 60, re.compile(r"\bunion\b(\s+all)?\s+select\b", _I)),
    ("sqli", "tautology", 55, re.compile(r"\b(or|and)\s+['\"(]*\d+['\"]*\s*(=|<|>|like)\s*['\"(]*\d+|\b(or|and)\s+'[^']*'\s*=\s*'", _I)),
    ("sqli", "quote_or_quote", 55, re.compile(r"'\s*(or|and)\s*'", _I)),
    ("sqli", "stacked_query", 55, re.compile(r";\s*(drop|delete|insert|update|alter|truncate|create|exec|select)\b", _I)),
    ("sqli", "time_based", 55, re.compile(r"\b(sleep|benchmark|pg_sleep)\s*\(|\bwaitfor\s+delay\b", _I)),
    ("sqli", "schema_probe", 45, re.compile(r"\binformation_schema\b|\bsqlite_master\b|\bpg_catalog\b|\bxp_cmdshell\b", _I)),
    ("sqli", "comment_tail", 20, re.compile(r"('|\")\s*(--|#|/\*)", _I)),
    ("xss", "script_tag", 60, re.compile(r"<\s*script\b", _I)),
    ("xss", "js_url", 55, re.compile(r"\bjavascript\s*:|\bvbscript\s*:|\bdata\s*:\s*text/html", _I)),
    ("xss", "event_handler", 55, re.compile(r"<[^>]{0,200}\bon[a-z]{3,20}\s*=", _I)),
    ("xss", "dangerous_tag", 50, re.compile(r"<\s*(iframe|object|embed|svg|math|link|meta|base)\b", _I)),
    ("xss", "cookie_or_eval", 30, re.compile(r"\bdocument\s*\.\s*(cookie|domain|write)\b|\beval\s*\(|\bwindow\s*\.\s*location\b", _I)),
    ("traversal", "dotdot", 55, re.compile(r"(\.\.[/\\])|([/\\]\.\.($|[/\\]))")),
    ("traversal", "sensitive_file", 55, re.compile(r"/etc/(passwd|shadow|hosts)\b|/proc/self/|\bc:[/\\]+windows\b|\bboot\.ini\b|\bwin\.ini\b", _I)),
    ("traversal", "null_byte", 50, re.compile(r"\x00")),
    ("cmdi", "shell_chain", 55, re.compile(r"(;|\|\|?|&&|`)\s*(cat|ls|id|whoami|uname|curl|wget|nc|ncat|bash|sh|zsh|powershell|cmd|python|perl|ruby|php|rm|chmod|chown|ping|nslookup)\b(\s+[-/\w.~$]|\s*$|\s*[;|&`])", _I)),
    ("cmdi", "subshell", 50, re.compile(r"\$\([^)]{1,200}\)|`[^`]{1,200}`")),
    ("cmdi", "redirect_to_dev", 35, re.compile(r">\s*/dev/(tcp|udp|null)/?|\b/bin/(ba)?sh\b", _I)),
]


def _decode(v):
    v = v[:_MAX_LEN]
    for _ in range(2):  # a double-encoded payload is decoded twice, then judged
        d = unquote_plus(v) if ("%" in v or "+" in v) else v
        if d == v:
            break
        v = d
    if "&" in v and ";" in v:
        v = html.unescape(v)
    v = re.sub(r"/\*.*?\*/", " ", v)  # SQL inline comments used as whitespace
    return re.sub(r"[ \t\r\f\v]+", " ", v)


def _strings(obj, out, depth=0):
    if len(out) >= _MAX_STRINGS or depth > _MAX_DEPTH:
        return
    if isinstance(obj, str):
        out.append(obj)
    elif isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str):
                out.append(k)
            _strings(v, out, depth + 1)
    elif isinstance(obj, (list, tuple)):
        for v in obj:
            _strings(v, out, depth + 1)


def _collect(path, query, body):
    items = []  # (where, value)
    if path:
        items.append(("path", path))
    if isinstance(query, dict):
        pairs = [(k, v) for k, v in query.items()]
        flat = []
        for k, v in pairs:
            flat.append(("query", str(k)))
            for x in (v if isinstance(v, (list, tuple)) else [v]):
                flat.append(("query", str(x)))
        items.extend(flat)
    elif isinstance(query, str) and query:
        for k, v in parse_qsl(query, keep_blank_values=True, max_num_fields=200):
            items.append(("query", k))
            items.append(("query", v))
        items.append(("query", query))
    if body is not None:
        parsed = body
        if isinstance(body, (bytes, bytearray)):
            try:
                parsed = json.loads(bytes(body)[:262144].decode("utf-8"))
            except (ValueError, UnicodeDecodeError):
                parsed = bytes(body)[:_MAX_LEN].decode("utf-8", "replace")
        elif isinstance(body, str):
            try:
                parsed = json.loads(body[:262144])
            except ValueError:
                parsed = body[:_MAX_LEN]
        strs = []
        _strings(parsed, strs)
        items.extend(("body", s) for s in strs)
    return items[: _MAX_STRINGS + 10]


def inspect(path=None, query=None, body=None, mode="report", block_score=BLOCK_SCORE):
    """Score the request parts. ``mode``: ``off`` (always allow), ``report`` (findings but never block) or ``block``
    (block when the score reaches ``block_score``). Returns ``{"score" 0-100, "findings", "action", "blocked"}``."""
    if mode not in WAF_MODES:
        raise ValueError("mode must be one of: " + ", ".join(WAF_MODES))
    if mode == "off":
        return {"score": 0, "findings": [], "action": "allow", "blocked": False}
    best = {}  # one finding per (category, rule): the highest weight is kept
    for where, raw in _collect(path, query, body):
        val = _decode(raw)
        low = val.lower()
        for cat, name, weight, rx in _RULES:
            if (cat, name) not in best and rx.search(val if name in ("dotdot", "null_byte", "sensitive_file") else low):
                best[(cat, name)] = {"category": cat, "rule": name, "weight": weight, "where": where}
    findings = sorted(best.values(), key=lambda f: -f["weight"])
    score = 0
    for i, f in enumerate(findings):  # diminishing returns so 5 weak hits do not equal one strong hit
        score += int(f["weight"] * (0.5 ** i))
    score = min(100, score)
    blocked = mode == "block" and score >= block_score
    action = "block" if blocked else ("report" if findings else "allow")
    return {"score": score, "findings": findings, "action": action, "blocked": blocked}
