"""Idempotency-key middleware for money routes (WSGI). Standard library only.

    app.wsgi_app = IdempotencyMiddleware(app.wsgi_app, MemoryStore(), routes=["/api/transfers/**", "/api/payouts/*"])

For a matching unsafe request the client must send ``Idempotency-Key`` (8 to 255 printable characters, else 400). The first
request runs; its response (status below 500, body up to 1 MiB) is stored for ``ttl`` seconds and **replayed** for any retry
with the same key and the same method, path, query and body (header ``Idempotent-Replayed: true``). The same key with a different
request is refused with 422 (a client bug or a replay attack), a retry while the first is still running gets 409 with
``Retry-After``, and a 5xx releases the key so the client can retry. Keys are scoped per caller (a hash of the
``Authorization`` header, or ``scope_fn(environ)``), so one customer cannot replay or probe another's keys.

Store interface (atomic in production, for example Redis ``SET NX``): ``begin(key, fingerprint, ttl) -> (state, record)``
with state ``new``, ``replay``, ``conflict`` or ``in_flight``; ``complete(key, record)``; ``release(key)``.
"""
import hashlib
import io
import json
import threading
import time
from http import HTTPStatus

from .policy import _compile_pattern

__all__ = ["IdempotencyMiddleware", "MemoryStore"]

UNSAFE = ("POST", "PUT", "PATCH", "DELETE")
MAX_STORED_BODY = 1024 * 1024


class MemoryStore(object):
    def __init__(self, clock=time.time, max_entries=100000):
        self._d = {}
        self._lock = threading.Lock()
        self._clock = clock
        self.max_entries = max_entries

    def begin(self, key, fingerprint, ttl):
        now = self._clock()
        with self._lock:
            rec = self._d.get(key)
            if rec is not None and rec["exp"] <= now:
                rec = None
                del self._d[key]
            if rec is None:
                if len(self._d) >= self.max_entries:
                    for k in [k for k, v in self._d.items() if v["exp"] <= now]:
                        del self._d[k]
                self._d[key] = {"fp": fingerprint, "exp": now + ttl, "response": None}
                return "new", None
            if rec["fp"] != fingerprint:
                return "conflict", None
            if rec["response"] is None:
                return "in_flight", None
            return "replay", rec["response"]

    def complete(self, key, record):
        with self._lock:
            if key in self._d:
                self._d[key]["response"] = record

    def release(self, key):
        with self._lock:
            self._d.pop(key, None)


def _json_response(start_response, status, payload, extra=None):
    body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
    hdrs = [("Content-Type", "application/json"), ("Content-Length", str(len(body)))] + list(extra or [])
    start_response("%d %s" % (status, HTTPStatus(status).phrase), hdrs)
    return [body]


class IdempotencyMiddleware(object):
    def __init__(self, app, store, routes=("/**",), header="Idempotency-Key", methods=UNSAFE, require_key=True, ttl=86400,
                 scope_fn=None, max_request_bytes=1024 * 1024):
        self.app = app
        self.store = store
        self.routes = [_compile_pattern(r) for r in routes]
        self.environ_key = "HTTP_" + header.upper().replace("-", "_")
        self.methods = tuple(m.upper() for m in methods)
        self.require_key = require_key
        self.ttl = ttl
        self.scope_fn = scope_fn
        self.max_request_bytes = max_request_bytes

    def _scope(self, environ):
        if self.scope_fn:
            return str(self.scope_fn(environ))
        return hashlib.sha256((environ.get("HTTP_AUTHORIZATION") or environ.get("REMOTE_ADDR") or "").encode()).hexdigest()[:24]

    def __call__(self, environ, start_response):
        method, path = environ.get("REQUEST_METHOD", "GET").upper(), environ.get("PATH_INFO", "/")
        if method not in self.methods or not any(rx.match(path) for rx in self.routes):
            return self.app(environ, start_response)
        key = environ.get(self.environ_key)
        if not key:
            if self.require_key:
                return _json_response(start_response, 400, {"error": {"code": "idempotency_key_required",
                                                                      "message": "Send an Idempotency-Key header."}})
            return self.app(environ, start_response)
        if not (8 <= len(key) <= 255) or any(ord(c) < 33 or ord(c) > 126 for c in key):
            return _json_response(start_response, 400, {"error": {"code": "idempotency_key_invalid",
                                                                  "message": "Idempotency-Key must be 8 to 255 printable characters."}})
        try:
            length = int(environ.get("CONTENT_LENGTH") or 0)
        except ValueError:
            length = 0
        if length > self.max_request_bytes:
            return _json_response(start_response, 413, {"error": {"code": "body_too_large", "message": "Request body too large."}})
        body = environ["wsgi.input"].read(length) if length > 0 else b""
        environ["wsgi.input"] = io.BytesIO(body)
        fp = hashlib.sha256("\n".join([method, path, environ.get("QUERY_STRING", ""), hashlib.sha256(body).hexdigest()])
                            .encode("utf-8")).hexdigest()
        skey = "lof:idem:%s:%s" % (self._scope(environ), hashlib.sha256(key.encode("utf-8")).hexdigest())
        state, rec = self.store.begin(skey, fp, self.ttl)
        if state == "conflict":
            return _json_response(start_response, 422, {"error": {"code": "idempotency_key_reused",
                                                                  "message": "This Idempotency-Key was used with a different request."}})
        if state == "in_flight":
            return _json_response(start_response, 409, {"error": {"code": "idempotency_in_flight",
                                                                  "message": "The original request is still running."}},
                                  [("Retry-After", "1")])
        if state == "replay":
            start_response(rec["status"], [tuple(h) for h in rec["headers"]] + [("Idempotent-Replayed", "true")])
            return [rec["body"]]
        captured = {}

        def sr(status, headers, exc_info=None):
            captured["status"], captured["headers"] = status, list(headers)
            return start_response(status, headers, exc_info)
        try:
            chunks = []
            result = self.app(environ, sr)
            try:
                for c in result:
                    chunks.append(c)
            finally:
                if hasattr(result, "close"):
                    result.close()
        except Exception:
            self.store.release(skey)
            raise
        data = b"".join(chunks)
        code = int(captured.get("status", "500").split(" ", 1)[0])
        if code >= 500 or len(data) > MAX_STORED_BODY:
            self.store.release(skey)  # a failure is not remembered: the client may retry
        else:
            self.store.complete(skey, {"status": captured["status"], "headers": captured["headers"], "body": data})
        return [data]
