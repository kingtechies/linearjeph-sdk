"""LOF v2 client namespaces (contract F): ``lj.lof.cases``, ``reports``, ``webhooks``, ``screen``, ``screen_lists``, ``vault``,
``audit``, ``rules`` plus ``bot``, ``wall`` (per-endpoint firewall) and ``ai``. Server side only (``ljk_`` key, scope ``lof``;
``vault.detokenize`` needs ``lof_vault``). Writes carry an ``Idempotency-Key`` like the v1 methods.

    lj = Client()
    lj.lof.cases.list(status="open")
    lj.lof.screen("Aminu Dantata", kind="person", dob="1970-01-01", threshold=90)
    t = lj.lof.vault.tokenize("bvn", "22212345678")           # the raw value goes to your vault, not into your database
    lj.lof.audit.verify_chain(lj.lof.audit.list(from_seq=1)["events"])       # local, no network
    lj.lof.webhooks.verify(secret, raw_body, request.headers["LOF-Signature"])
"""
import re
import uuid

from . import audit as _audit
from . import crypto as _crypto
from .tokens import LofError

__all__ = ["Cases", "Reports", "Webhooks", "ScreenLists", "Vault", "Audit", "Rules", "Bot", "Wall", "Ai"]

VAULT_KINDS = ("bvn", "nin", "phone", "email", "address", "dob", "account", "id_document", "free_text")
RESOLUTIONS = ("confirmed_fraud", "false_positive", "escalated")
REPORT_FORMATS = ("json", "csv", "xml")
WEBHOOK_EVENTS = ("assessment.decided", "case.opened", "case.resolved", "consortium.hit", "recon.break", "posture.red")
_SEG = re.compile(r"^[A-Za-z0-9_.:@-]{1,128}$")


def _seg(v, what="id"):
    s = str(v)
    if not _SEG.match(s) or s in (".", ".."):
        raise ValueError("invalid %s" % what)
    return s


def _luhn(digits):
    total, alt = 0, False
    for ch in reversed(digits):
        d = int(ch)
        if alt:
            d = d * 2 - 9 if d * 2 > 9 else d * 2
        total += d
        alt = not alt
    return total % 10 == 0


class _Base(object):
    def __init__(self, api):
        self._api = api

    def _get(self, path, **q):
        return self._api._get(path, **q)

    def _write(self, method, path, body=None, key=None):
        return self._api._write(method, path, body, key)


class Cases(_Base):
    def list(self, status=None, limit=None, offset=None):
        return self._get("cases", status=status, limit=limit, offset=offset)

    def get(self, case_id):
        return self._get("cases/%s" % _seg(case_id))

    def assign(self, case_id, assignee_email, idempotency_key=None):
        if not isinstance(assignee_email, str) or "@" not in assignee_email:
            raise ValueError("assignee_email must be an email address")
        return self._write("POST", "cases/%s/assign" % _seg(case_id), {"assignee_email": assignee_email}, idempotency_key)

    def note(self, case_id, text, idempotency_key=None):
        if not isinstance(text, str) or not text.strip():
            raise ValueError("text is required")
        return self._write("POST", "cases/%s/notes" % _seg(case_id), {"text": text}, idempotency_key)

    def resolve(self, case_id, resolution, note="", report_to_consortium=False, category=None, idempotency_key=None):
        if resolution not in RESOLUTIONS:
            raise ValueError("resolution must be one of: " + ", ".join(RESOLUTIONS))
        body = {"resolution": resolution, "note": note or ""}
        if report_to_consortium:
            body["report_to_consortium"] = True
            if category is not None:
                body["category"] = category
        return self._write("POST", "cases/%s/resolve" % _seg(case_id), body, idempotency_key)


class Reports(_Base):
    """``lj.lof.reports()`` still lists your consortium reports (v1). ``reports.str/ctr/list/download`` are the regulatory
    report drafts: labelled DRAFT, identifiers masked, you submit through your own regulator account (we never file)."""

    def __call__(self):
        return self._get("consortium/reports")

    def str(self, case_ids, narrative, idempotency_key=None):
        if not case_ids:
            raise ValueError("case_ids is required")
        return self._write("POST", "reports/str", {"case_ids": [_seg(c, "case id") for c in case_ids],
                                                   "narrative": narrative or ""}, idempotency_key)

    def ctr(self, date_from, date_to, idempotency_key=None):
        return self._write("POST", "reports/ctr", {"from": date_from, "to": date_to}, idempotency_key)

    def list(self):
        return self._get("reports")

    def download(self, report_id, format="json"):
        if format not in REPORT_FORMATS:
            raise ValueError("format must be one of: " + ", ".join(REPORT_FORMATS))
        return self._api._c.request("GET", "lof/reports/%s/download" % _seg(report_id), query={"format": format})


class Webhooks(_Base):
    def list(self):
        return self._get("webhooks")

    def create(self, url, events, idempotency_key=None):
        """Register an https endpoint. The secret (``whsec_...``) is in the response once; store it."""
        if not isinstance(url, str) or not url.startswith("https://"):
            raise ValueError("url must be an https URL")
        bad = [e for e in events or [] if e not in WEBHOOK_EVENTS]
        if not events or bad:
            raise ValueError("events must be a non-empty subset of: " + ", ".join(WEBHOOK_EVENTS))
        return self._write("POST", "webhooks", {"url": url, "events": list(events)}, idempotency_key)

    def delete(self, webhook_id):
        return self._write("DELETE", "webhooks/%s" % _seg(webhook_id))

    def test(self, webhook_id, idempotency_key=None):
        return self._write("POST", "webhooks/%s/test" % _seg(webhook_id), {}, idempotency_key)

    def deliveries(self, webhook_id):
        return self._get("webhooks/%s/deliveries" % _seg(webhook_id))

    @staticmethod
    def verify(secret, body, header, now=None, tolerance_s=300):
        """Verify a ``LOF-Signature`` header (``t=<unix>,v1=<hmac-sha256 hex>``) against the exact raw body."""
        return _crypto.verify_webhook(secret, body, header, now, tolerance_s)


class ScreenLists(_Base):
    """Per-organisation custom screening lists."""

    def list(self):
        return self._get("screen/lists")

    def create(self, name, entries, idempotency_key=None):
        return self._write("POST", "screen/lists", {"name": name, "entries": list(entries)}, idempotency_key)

    def delete(self, list_id):
        return self._write("DELETE", "screen/lists/%s" % _seg(list_id))

    def status(self):
        """Sanctions list versions and counts."""
        return self._get("screen/status")


class Vault(_Base):
    def tokenize(self, kind, value, idempotency_key=None):
        """Store a sensitive value and get a ``lofv_`` token back. Card numbers are refused here, before anything is sent."""
        if kind not in VAULT_KINDS:
            raise LofError("kind must be one of: " + ", ".join(VAULT_KINDS))
        if not isinstance(value, str) or not value:
            raise TypeError("value must be a non-empty string")
        digits = re.sub(r"[ -]", "", value)
        if digits.isdigit() and 13 <= len(digits) <= 19 and _luhn(digits):
            raise LofError("card numbers are not accepted by the vault (PCI scope)")
        return self._write("POST", "vault/tokenize", {"kind": kind, "value": value}, idempotency_key)

    def detokenize(self, token, reason):
        """Needs an API key with scope ``lof_vault``. ``reason`` is audited."""
        if not isinstance(reason, str) or not reason.strip():
            raise ValueError("a reason is required (it is written to the audit log)")
        return self._api._c.request("POST", "lof/vault/detokenize", {"token": str(token), "reason": reason})

    def delete(self, token):
        """Crypto-erase a value."""
        return self._write("DELETE", "vault/%s" % _seg(token, "token"))

    def stats(self):
        return self._get("vault/stats")

    def rotate(self, idempotency_key=None):
        return self._write("POST", "vault/rotate", {}, idempotency_key)


class Audit(_Base):
    def append(self, actor, action, target, data=None, at=None, idempotency_key=None):
        body = {"actor": actor, "action": action, "target": target, "data": data or {}}
        if at is not None:
            body["at"] = at
        return self._write("POST", "audit/events", body, idempotency_key)

    def list(self, from_seq=None, limit=None):
        return self._get("audit/events", from_seq=from_seq, limit=limit)

    def verify(self):
        """The server's own check: ``{ok, head_seq, head_hash, first_bad_seq}``."""
        return self._get("audit/verify")

    def export(self, from_seq=None):
        """The chain as JSON lines (always text, so you can pass each line to ``json.loads`` and then ``verify_chain``)."""
        q = {"from_seq": from_seq} if from_seq is not None else None
        return self._api._c.download("lof/audit/export", q).decode("utf-8")

    @staticmethod
    def verify_chain(events, prev_hash=None):
        """Recompute the chain locally (no network). See ``linearjeph.lof.audit.verify_chain``."""
        return _audit.verify_chain(events, prev_hash)


class Rules(_Base):
    def list(self):
        return self._get("rules")

    def create(self, name, when, then, enabled=True, idempotency_key=None):
        return self._write("POST", "rules", {"name": name, "when": when, "then": then, "enabled": bool(enabled)},
                           idempotency_key)

    def update(self, rule_id, **fields):
        return self._write("PUT", "rules/%s" % _seg(rule_id), fields)

    def delete(self, rule_id):
        return self._write("DELETE", "rules/%s" % _seg(rule_id))

    def test(self, rule, request):
        """Preview the decision a rule would give a request, without saving it."""
        return self._api._c.request("POST", "lof/rules/test", {"rule": rule, "request": request},
                                    headers={"Idempotency-Key": uuid.uuid4().hex}, retry=True)


class Bot(_Base):
    """Bot and AI-agent classification, challenge pass verification, site keys."""

    def classify(self, ip, user_agent, headers=None, signals=None, path=None, account_ref=None, login_failed=None):
        body = {"ip": ip, "user_agent": user_agent, "headers": dict(headers or {})}
        for k, v in (("signals", signals), ("path", path), ("account_ref", account_ref), ("login_failed", login_failed)):
            if v is not None:
                body[k] = v
        return self._api._c.request("POST", "lof/bot/classify", body, headers={"Idempotency-Key": uuid.uuid4().hex},
                                    retry=True)

    def verify(self, token, ip=None, user_agent=None):
        """Verify a ``lofc_`` challenge pass (single use)."""
        body = {"token": token}
        if ip is not None:
            body["ip"] = ip
        if user_agent is not None:
            body["user_agent"] = user_agent
        return self._api._c.request("POST", "lof/bot/verify", body)

    def sitekeys(self):
        return self._get("bot/sitekeys")

    def create_sitekey(self, name, origins, idempotency_key=None):
        return self._write("POST", "bot/sitekeys", {"name": name, "origins": list(origins)}, idempotency_key)

    def delete_sitekey(self, key_id):
        return self._write("DELETE", "bot/sitekeys/%s" % _seg(key_id))

    def overview(self):
        return self._get("bot/overview")


class Wall(_Base):
    """Per-endpoint firewall: routes, the signed policy bundle, probe events, blocks and bans."""

    def routes(self):
        return self._get("net/routes")

    def create_route(self, pattern, methods=None, rules=None, idempotency_key=None):
        return self._write("POST", "net/routes", {"pattern": pattern, "methods": list(methods or []),
                                                  "rules": dict(rules or {})}, idempotency_key)

    def update_route(self, route_id, **fields):
        return self._write("PUT", "net/routes/%s" % _seg(route_id), fields)

    def delete_route(self, route_id):
        return self._write("DELETE", "net/routes/%s" % _seg(route_id))

    def create_bundle_key(self):
        """Mint the bundle signing key (``lofbk_...``, returned once)."""
        return self._write("POST", "net/bundle-key", {})

    def events(self, events):
        """Report guard events (``{ip, path, status, ua, at}``) in a batch."""
        return self._api._c.request("POST", "lof/net/events", {"events": list(events)})

    def blocks(self):
        return self._get("net/blocks")

    def lift_block(self, block_id):
        return self._write("DELETE", "net/blocks/%s" % _seg(block_id))

    def bans(self):
        return self._get("net/bans")

    def ban(self, kind, value, action="block", reason="", scope=None, expires_at=None, idempotency_key=None):
        body = {"kind": kind, "value": value, "action": action, "reason": reason}
        if scope:
            body["scope"] = list(scope)
        if expires_at is not None:
            body["expires_at"] = expires_at
        return self._write("POST", "net/bans", body, idempotency_key)

    def unban(self, ban_id):
        return self._write("DELETE", "net/bans/%s" % _seg(ban_id))


class Ai(_Base):
    """LLM firewall for your own AI features."""

    def inspect(self, text, direction="input", context=None):
        if direction not in ("input", "output"):
            raise ValueError("direction must be 'input' or 'output'")
        body = {"direction": direction, "text": text}
        if context:
            body["context"] = context
        return self._api._c.request("POST", "lof/ai/inspect", body, headers={"Idempotency-Key": uuid.uuid4().hex}, retry=True)

    def tool_guard(self, tool, args, user_ref, policy=None):
        body = {"tool": tool, "args": args, "user_ref": user_ref}
        if policy:
            body["policy"] = policy
        return self._api._c.request("POST", "lof/ai/tool-guard", body, headers={"Idempotency-Key": uuid.uuid4().hex},
                                    retry=True)

    def overview(self):
        return self._get("ai/overview")
