"""LOF API client: ``Client().lof``. Server side only (an ``ljk_`` key with scope ``lof``), never in a browser or an app.

    from linearjeph import Client
    lj = Client()
    r = lj.lof.assess(event="transfer", event_id="tx_9001", user_ref="u_42",
                      identifiers=[{"kind": "bvn", "value": bvn}],      # a "value" is tokenised here and never sent
                      ip="102.89.33.7", amount_kobo=250000, kyc_tier=1, channel="app")
    if r["decision"] != "allow": ...

Every write carries an ``Idempotency-Key`` and is retried on 429 and 5xx, so a repeat can never act twice. Amounts are
integer kobo: a float anywhere in a ``*_kobo`` field raises TypeError before anything is sent.
"""
import uuid

from . import api_v2
from .tokens import LofError, TOKEN_PREFIX, tokenize

__all__ = ["LofApi", "OUTCOMES", "CATEGORIES", "EVENTS"]

OUTCOMES = ("fraud", "legit", "chargeback", "mule")
CATEGORIES = ("fraud_confirmed", "account_takeover", "mule", "synthetic_identity", "chargeback_abuse", "insider",
              "attack_ip", "phishing", "leaked_identity")
EVENTS = ("signup", "login", "kyc", "transfer", "card_payment", "withdrawal", "pos_cashout", "bill_payment",
          "password_reset", "device_change", "beneficiary_add", "pin_change", "admin_action")
LEDGER_KINDS = ("customer_wallets", "settlement", "sweep", "fees", "suspense", "float", "bank")
_TOKEN_LEN = len(TOKEN_PREFIX) + 64


def _check_kobo(obj, path="body", _depth=0):
    """Reject floats (and bools) in any ``*_kobo`` field, anywhere in the payload."""
    if _depth > 8:
        return
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(k, str) and k.endswith("_kobo") and v is not None:
                if isinstance(v, bool) or not isinstance(v, int):
                    raise TypeError("%s.%s must be an int number of kobo, got %s (floats are never accepted for money)"
                                    % (path, k, type(v).__name__))
            _check_kobo(v, path + "." + str(k), _depth + 1)
    elif isinstance(obj, (list, tuple)):
        for i, v in enumerate(obj):
            _check_kobo(v, "%s[%d]" % (path, i), _depth + 1)


def _is_token(v):
    return isinstance(v, str) and v.startswith(TOKEN_PREFIX) and len(v) == _TOKEN_LEN


def _ident(item):
    """``{"kind", "token"}`` or ``{"kind", "value"}`` (tokenised here, the raw value is dropped) -> ``{"kind", "token"}``."""
    if not isinstance(item, dict) or "kind" not in item:
        raise ValueError("an identifier is a dict with 'kind' and 'token' (or a raw 'value' to tokenise)")
    out = {k: v for k, v in item.items() if k not in ("value", "token")}
    if item.get("token") is not None:
        if not _is_token(item["token"]):
            raise LofError("token must be a lofh1_ token (use lof.tokenize)")
        out["token"] = item["token"]
    elif item.get("value") is not None:
        out["token"] = tokenize(item["kind"], item["value"])
    else:
        raise ValueError("an identifier needs 'token' or 'value'")
    return out


def _idents(items):
    return [_ident(i) for i in (items or [])]


def _clean_event(fields):
    body = {k: v for k, v in fields.items() if v is not None}
    if "identifiers" in body:
        body["identifiers"] = _idents(body["identifiers"])
    dev = body.get("device")
    if isinstance(dev, dict):
        dev = dict(dev)
        if dev.get("token") is None and dev.get("id") is not None:
            dev["token"] = tokenize("device", dev["id"])
        dev.pop("id", None)
        if dev.get("token") is not None and not _is_token(dev["token"]):
            raise LofError("device token must be a lofh1_ token (use lof.tokenize('device', id))")
        body["device"] = dev
    ben = body.get("beneficiary")
    if isinstance(ben, dict) and "identifiers" in ben:
        ben = dict(ben)
        ben["identifiers"] = _idents(ben["identifiers"])
        body["beneficiary"] = ben
    return body


class LofApi(object):
    """The ``lof`` namespace of the product client. See the module docstring and ``linearjeph.lof.api_v2`` for the v2 namespaces."""

    def __init__(self, client):
        self._c = client
        # v2 namespaces (contract F). ``reports`` is callable: ``lof.reports()`` still lists consortium reports.
        self.cases = api_v2.Cases(self)
        self.reports = api_v2.Reports(self)
        self.webhooks = api_v2.Webhooks(self)
        self.screen_lists = api_v2.ScreenLists(self)
        self.vault = api_v2.Vault(self)
        self.audit = api_v2.Audit(self)
        self.rules = api_v2.Rules(self)
        self.bot = api_v2.Bot(self)
        self.wall = api_v2.Wall(self)
        self.ai = api_v2.Ai(self)

    def _get(self, path, **query):
        return self._c.request("GET", "lof/" + path, query={k: v for k, v in query.items() if v is not None})

    def _write(self, method, path, body, idempotency_key=None):
        _check_kobo(body)
        return self._c.request(method, "lof/" + path, body, headers={"Idempotency-Key": idempotency_key or uuid.uuid4().hex},
                               retry=True)

    # ------------------------------------------------------------------ decisions
    def status(self):
        """``{subscribed, tier, interval, current_period_end}`` (works without a subscription)."""
        return self._get("status")

    def assess(self, event=None, event_id=None, payload=None, idempotency_key=None, **fields):
        """Score one event. ``event`` is one of EVENTS; ``event_id`` is your unique id for it (also the idempotency key,
        so a retry returns the same decision). Pass the contract fields as keywords (``user_ref``, ``identifiers``, ``ip``,
        ``device``, ``amount_kobo``, ``kyc_tier``, ``channel``, ``beneficiary``, ``account_age_days``, ``geo``,
        ``nibss_watchlist``, ``admin``, ``context``) or a ready ``payload`` dict. An identifier given as
        ``{"kind": "bvn", "value": "..."}`` is tokenised here; the raw value is never sent.
        Returns ``{assessment_id, decision, score, layers, reasons, consortium, limits, algorithm}``."""
        data = dict(payload or {})
        data.update(fields)
        if event is not None:
            data["event"] = event
        if event_id is not None:
            data["event_id"] = event_id
        if data.get("event") not in EVENTS:
            raise ValueError("event must be one of: " + ", ".join(EVENTS))
        if not data.get("event_id"):
            raise ValueError("event_id is required (your unique id for this event)")
        return self._write("POST", "assess", _clean_event(data), idempotency_key or str(data["event_id"]))

    def outcome(self, assessment_id, outcome, idempotency_key=None):
        """Tell LOF how an assessment turned out (``fraud``, ``legit``, ``chargeback`` or ``mule``); it feeds calibration."""
        if outcome not in OUTCOMES:
            raise ValueError("outcome must be one of: " + ", ".join(OUTCOMES))
        aid = str(assessment_id)
        if not aid or "/" in aid or "?" in aid:
            raise ValueError("invalid assessment id")
        return self._write("POST", "assessments/%s/outcome" % aid, {"outcome": outcome},
                           idempotency_key or "outcome-%s-%s" % (aid, outcome))

    def assessments(self, decision=None, event=None, limit=None, offset=None):
        return self._get("assessments", decision=decision, event=event, limit=limit, offset=offset)

    # ------------------------------------------------------------------ consortium
    def check(self, identifiers=None, ips=None):
        """Look identifiers and IPs up in the consortium: ``{hits: [{kind, masked_ref, category, reporters, confirmed,
        since}]}``. Identifiers may carry a raw ``value`` (tokenised here) or a ready ``token``. A read, so it retries."""
        body = {"identifiers": _idents(identifiers), "ips": list(ips or [])}
        return self._c.request("POST", "lof/consortium/check", body,
                               headers={"Idempotency-Key": uuid.uuid4().hex}, retry=True)

    def report(self, kind, category, token=None, value=None, ip=None, description="", evidence_refs=None, occurred_at=None,
               idempotency_key=None):
        """Report a confirmed bad actor to the consortium (reviewed by LINEARJEPH staff before it is shared).
        Give ``token`` or a raw ``value`` (tokenised here) for an identifier, or ``ip`` for an address."""
        if category not in CATEGORIES:
            raise ValueError("category must be one of: " + ", ".join(CATEGORIES))
        body = {"kind": kind, "category": category, "description": description or "",
                "evidence_refs": [str(x) for x in (evidence_refs or [])]}
        if occurred_at is not None:
            body["occurred_at"] = occurred_at
        if ip is not None:
            body["ip"] = ip
        elif token is not None or value is not None:
            body["token"] = _ident({"kind": kind, "token": token, "value": value})["token"]
        else:
            raise ValueError("give a token, a value or an ip")
        return self._write("POST", "consortium/reports", body, idempotency_key)

    def screen(self, name, kind="person", dob=None, country=None, threshold=None):
        """Screen a name against the OFAC SDN and UN lists plus your custom lists: ``{matches: [{list, list_id, name,
        matched_alias, score, programs, dob}], lists}``. ``threshold`` defaults to 85 on the server. A read."""
        if kind not in ("person", "entity"):
            raise ValueError("kind must be 'person' or 'entity'")
        if not isinstance(name, str) or not name.strip():
            raise ValueError("name is required")
        body = {"name": name, "kind": kind}
        for k, v in (("dob", dob), ("country", country), ("threshold", threshold)):
            if v is not None:
                body[k] = v
        return self._c.request("POST", "lof/screen", body, headers={"Idempotency-Key": uuid.uuid4().hex}, retry=True)

    # ------------------------------------------------------------------ posture, ledger, policy, overview
    def posture(self, manifest=None, idempotency_key=None):
        """Send a ``lof.manifest/1`` (from ``lof.scan``) and get the red/amber/green posture back; with no manifest,
        return the latest run."""
        if manifest is None:
            return self._get("posture")
        return self._write("POST", "posture", manifest, idempotency_key)

    def ledger_snapshot(self, as_of, accounts, bank_balance_kobo, tolerance_kobo=0, idempotency_key=None):
        """Reconcile: ``accounts`` is ``[{ref, kind, balance_kobo}]`` with kind in customer_wallets, settlement, sweep,
        fees, suspense, float, bank. Returns ``{id, status: "balanced"|"break", difference_kobo, explain}``."""
        for a in accounts:
            if a.get("kind") not in LEDGER_KINDS:
                raise ValueError("account kind must be one of: " + ", ".join(LEDGER_KINDS))
        body = {"as_of": as_of, "accounts": list(accounts), "bank_balance_kobo": bank_balance_kobo,
                "tolerance_kobo": tolerance_kobo}
        return self._write("POST", "ledger/snapshots", body, idempotency_key)

    def sweep(self, from_ref, to_ref, amount_kobo, at, reference, idempotency_key=None):
        """Record a sweep between ledger accounts. ``reference`` is also the default idempotency key."""
        body = {"from_ref": from_ref, "to_ref": to_ref, "amount_kobo": amount_kobo, "at": at, "reference": reference}
        return self._write("POST", "ledger/sweeps", body, idempotency_key or "sweep-%s" % reference)

    def ledger(self):
        return self._get("ledger")

    def policy_get(self):
        return self._get("policy")

    def policy_put(self, policy, idempotency_key=None):
        """Replace the policy (thresholds ``deny``/``review``/``step_up``, ``step_up_events``, ``consortium_identity_action``,
        ``new_device_cap_kobo``, ``new_device_hours``, ``pos_geofence_km``, ``tier_limits``)."""
        return self._write("PUT", "policy", dict(policy), idempotency_key)

    def overview(self):
        return self._get("overview")
