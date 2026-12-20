"""Webhook receiver: signature check, secret rotation and duplicate-delivery protection. Standard library only.

    rx = WebhookReceiver(["whsec_new...", "whsec_old..."])           # first secret is current; all are accepted
    event = rx.handle(raw_body, request.headers["LOF-Signature"])   # {"id", "type", "created_at", "data"}; WebhookError if bad
    if event is None: ...                                           # a duplicate delivery: acknowledge with 200 and do nothing

Deliveries are retried by LOF, so the same event ``id`` can arrive more than once; ``handle`` returns ``None`` for a repeat
(within ``dedupe_ttl``), so your handler runs once. The body must be the exact raw bytes of the request.
"""
import json

from . import crypto
from . import nonce as _nonce

__all__ = ["WebhookReceiver", "WebhookError"]


class WebhookError(ValueError):
    """``code``: bad_signature or bad_payload."""

    def __init__(self, code):
        ValueError.__init__(self, code)
        self.code = code


class WebhookReceiver(object):
    def __init__(self, secrets, store=None, tolerance_s=300, dedupe_ttl=7 * 24 * 3600, max_body=1024 * 1024):
        self.secrets = [secrets] if isinstance(secrets, (str, bytes)) else list(secrets)
        if not self.secrets or not all(self.secrets):
            raise ValueError("at least one webhook secret is required")
        self.store = store if store is not None else _nonce.MemoryStore()
        self.tolerance_s = tolerance_s
        self.dedupe_ttl = dedupe_ttl
        self.max_body = max_body

    def handle(self, body, header, now=None):
        raw = body.encode("utf-8") if isinstance(body, str) else bytes(body)
        if len(raw) > self.max_body:
            raise WebhookError("bad_payload")
        ok = False
        for s in self.secrets:  # every secret is checked, so timing does not reveal which one matched
            ok |= crypto.verify_webhook(s, raw, header, now, self.tolerance_s)
        if not ok:
            raise WebhookError("bad_signature")
        try:
            event = json.loads(raw.decode("utf-8"))
            eid = event["id"]
            if not isinstance(event, dict) or not isinstance(eid, str):
                raise ValueError
        except (ValueError, KeyError, TypeError, UnicodeDecodeError):
            raise WebhookError("bad_payload")
        if not _nonce.check(self.store, eid if len(eid) >= 8 else "evt:" + eid.ljust(8, "_"), self.dedupe_ttl,
                            namespace="lof:webhook:"):
            return None
        return event
