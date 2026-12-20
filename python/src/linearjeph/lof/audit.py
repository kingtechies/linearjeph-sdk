"""Tamper-evident audit chain, local verification (contract D). Standard library only.

    hash = hex(SHA256(prev_hash + "\\n" + canonical_json({seq, at, actor, action, target, data})))

Genesis ``prev_hash`` is 64 zeros. Canonical JSON: sorted keys, no spaces, UTF-8, no floats. ``verify_chain`` recomputes
every hash locally, so you can check an export without trusting the server.
"""
import hashlib
import hmac

from ._util import canonical

__all__ = ["GENESIS", "event_hash", "chain_event", "verify_chain"]

GENESIS = "0" * 64
_FIELDS = ("seq", "at", "actor", "action", "target", "data")


def event_hash(prev_hash, event):
    """The hash of ``event`` (a dict with seq, at, actor, action, target, data) after ``prev_hash``."""
    body = {k: event.get(k) for k in _FIELDS}
    if body["data"] is None:
        body["data"] = {}
    return hashlib.sha256((prev_hash + "\n" + canonical(body)).encode("utf-8")).hexdigest()


def chain_event(prev_hash, seq, at, actor, action, target, data=None):
    """Build the next event of a chain (for tests, or to keep a local mirror)."""
    ev = {"seq": seq, "at": at, "actor": actor, "action": action, "target": target, "data": data or {}}
    ev["prev_hash"] = prev_hash
    ev["hash"] = event_hash(prev_hash, ev)
    return ev


def _rows(events):
    if isinstance(events, dict):
        events = events.get("events", events.get("results", []))
    return list(events or [])


def verify_chain(events, prev_hash=None):
    """Recompute and link-check ``events`` (ascending ``seq``; the list from ``audit.list``/``audit.export``).

    ``prev_hash`` is the trusted hash before the first event (an anchor you stored). With ``None`` the chain must start
    at seq 1 from the genesis hash; for an excerpt starting later, pass the trusted anchor.
    Returns ``{"ok", "head_seq", "head_hash", "first_bad_seq", "count"}``."""
    rows = _rows(events)
    expected_prev = prev_hash
    last_seq, head = None, prev_hash if prev_hash is not None else GENESIS
    for i, ev in enumerate(rows):
        seq = ev.get("seq") if isinstance(ev, dict) else None
        bad = {"ok": False, "head_seq": last_seq, "head_hash": head, "first_bad_seq": seq if isinstance(seq, int) else i,
               "count": i}
        if not isinstance(ev, dict) or not isinstance(seq, int) or isinstance(seq, bool):
            return bad
        if last_seq is None:
            if expected_prev is None:
                if seq != 1:
                    return bad  # cannot prove the start of the chain without an anchor
                expected_prev = GENESIS
        elif seq != last_seq + 1:
            return bad
        got_prev, got_hash = ev.get("prev_hash"), ev.get("hash")
        if not (isinstance(got_prev, str) and isinstance(got_hash, str)) or not hmac.compare_digest(got_prev, expected_prev):
            return bad
        try:
            want = event_hash(expected_prev, ev)
        except (ValueError, TypeError):
            return bad
        if not hmac.compare_digest(got_hash, want):
            return bad
        last_seq, head, expected_prev = seq, got_hash, got_hash
    return {"ok": True, "head_seq": last_seq, "head_hash": head, "first_bad_seq": None, "count": len(rows)}
