"""Assess-before-pay wrapper for background jobs (Celery, RQ, Dramatiq, or a plain function). Standard library only.

    from linearjeph.lof.tasks import guarded_payout, PayoutBlocked, PayoutHeld

    def build(self, payout_id, user_ref, amount_kobo, beneficiary_token, ip=None):
        return {"event": "withdrawal", "event_id": "payout-%s" % payout_id, "user_ref": user_ref,
                "amount_kobo": amount_kobo, "ip": ip,
                "beneficiary": {"identifiers": [{"kind": "account", "token": beneficiary_token}]}}

    @app.task(bind=True)
    @guarded_payout(lj.lof, build)
    def send_payout(self, payout_id, user_ref, amount_kobo, beneficiary_token, ip=None):
        ...call the bank...

``build`` receives the task's arguments and returns the assess fields (``event_id`` must be stable per payout, so a
retried task gets the same decision and never pays twice). ``deny`` raises ``PayoutBlocked`` and ``step_up`` or ``review``
raise ``PayoutHeld`` (route those to your manual queue) before the payout function runs. ``on_review="allow"`` lets a review
decision through. If LOF cannot be reached the payout is **held** (``fail_open=False``, the default here, because moving
money is not the place to guess); pass ``fail_open=True`` to proceed with a logged warning.
"""
import functools
import logging

log = logging.getLogger("linearjeph.lof")

__all__ = ["guarded_payout", "PayoutBlocked", "PayoutHeld"]


class PayoutBlocked(Exception):
    """LOF decided ``deny``. ``.assessment`` is the assess response."""

    def __init__(self, assessment):
        Exception.__init__(self, "payout blocked by LOF")
        self.assessment = assessment


class PayoutHeld(Exception):
    """LOF could not clear the payout (``review``, ``step_up``, or LOF unreachable). ``.assessment`` may be ``None``."""

    def __init__(self, assessment, reason):
        Exception.__init__(self, "payout held: %s" % reason)
        self.assessment = assessment
        self.reason = reason


def guarded_payout(api, build, on_review="hold", fail_open=False):
    """Decorator factory. ``api`` is ``lj.lof`` (anything with ``.assess(**fields)``)."""
    if on_review not in ("hold", "allow"):
        raise ValueError("on_review must be 'hold' or 'allow'")

    def deco(fn):
        @functools.wraps(fn)
        def wrapped(*args, **kwargs):
            fields = build(*args, **kwargs)
            if not isinstance(fields, dict) or not fields.get("event_id"):
                raise ValueError("build() must return a dict with a stable event_id")
            try:
                res = api.assess(**fields)
            except (TypeError, ValueError):
                raise  # a float in a *_kobo field or a bad event: a bug in the caller, never fail open on it
            except Exception as exc:
                if not fail_open:
                    raise PayoutHeld(None, "risk check unavailable (%s)" % exc.__class__.__name__)
                log.warning("LOF assess failed (%s); proceeding because fail_open=True", exc.__class__.__name__)
                return fn(*args, **kwargs)
            decision = res.get("decision") if isinstance(res, dict) else None
            if decision == "deny":
                raise PayoutBlocked(res)
            if decision in ("review", "step_up") and not (decision == "review" and on_review == "allow"):
                raise PayoutHeld(res, decision)
            if decision not in ("allow", "review", "step_up"):
                raise PayoutHeld(res, "unrecognised decision")
            return fn(*args, **kwargs)
        wrapped.lof_guarded = True
        return wrapped
    return deco
