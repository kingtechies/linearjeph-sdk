"""LOF, Layers of Fintech: fintech security helpers and API client. Standard library only (AES sealing needs the optional
``cryptography`` package).

    from linearjeph import lof
    lof.tokenize("bvn", "222-1234-5678")            # lofh1_... (send tokens, never raw BVN/NIN/phone/email/account)
    lof.mask("phone", "08031234567")                # +234803****567
    lof.money.parse("12.30")                        # 1230 kobo (a float raises TypeError)
    lof.nuban.valid("058", "0123456785")            # True
    lof.crypto.hash_pin("1234"); lof.crypto.verify_webhook(secret, body, header)
    lof.scan(".")                                   # the lof.manifest/1 for `lj lof scan` (never source code)

The API client lives on the product client: ``Client().lof.assess(...)`` (see ``linearjeph.lof.client``). v2 adds the
``cases``, ``reports``, ``webhooks``, ``screen``, ``vault``, ``audit`` and ``rules`` namespaces, token and HTTP hardening
helpers (``jwt``, ``session``, ``refresh``, ``csrf``, ``nonce``, ``reqsign``, ``headers``, ``waf``, ``url``), the signed policy
bundle (``bundle``, ``policy``) and framework guards (``linearjeph.lof.guards``: WSGI, ASGI, Django, Flask, FastAPI).
"""
from . import audit, bundle, crypto, csrf, headers, jwt, money, nonce, nuban, policy, refresh, reqsign, session, url, waf
from . import idempotency, logfilter, receiver, tasks, validators
from .reqsign import sign_request, verify_request
from .client import CATEGORIES, EVENTS, OUTCOMES, LofApi
from .scanner import SCHEMA, build_manifest, kobo_plan, render_kobo_plan, scan
from .tokens import KINDS, TOKEN_PREFIX, LofError, mask, normalize, tokenize

__all__ = ["tokenize", "normalize", "mask", "money", "nuban", "crypto", "LofApi", "LofError", "KINDS", "TOKEN_PREFIX",
           "OUTCOMES", "CATEGORIES", "EVENTS", "scan", "build_manifest", "kobo_plan", "render_kobo_plan", "SCHEMA",
           "audit", "bundle", "csrf", "headers", "jwt", "nonce", "policy", "refresh", "reqsign", "session", "url", "waf",
           "idempotency", "logfilter", "receiver", "tasks", "validators", "sign_request", "verify_request"]
