"""Generic ASGI middleware (Starlette, FastAPI, Quart, Django ASGI). No dependencies.

    app = LofAsgiMiddleware(app, guard)                       # or app.add_middleware(LofAsgiMiddleware, guard=guard)

The guard does blocking network calls (800 ms cap), so ``inspect`` runs in the default executor and never stalls the event
loop. HTTP requests only; websocket and lifespan scopes pass through untouched. A request body is buffered (up to
``max_body_bytes``) only when the WAF is on and the content type is JSON or a form; a body over the limit gets a 403
before it is read in full.
"""
import asyncio
from functools import partial

from .core import GuardRequest, client_ip

__all__ = ["LofAsgiMiddleware", "request_from_scope"]

_BODY_TYPES = ("application/json", "application/x-www-form-urlencoded", "text/plain")


def _cookies(raw):
    out = {}
    for part in (raw or "").split(";"):
        k, sep, v = part.strip().partition("=")
        if sep and k and k not in out:
            out[k] = v.strip('"')
    return out


def request_from_scope(scope, guard, body=None, content_length=None):
    headers = {}
    for k, v in scope.get("headers") or []:
        name = k.decode("latin-1").title()
        val = v.decode("latin-1")
        headers[name] = (headers[name] + ", " + val) if name in headers else val
    peer = (scope.get("client") or (None, None))[0]
    ip = client_ip(peer, headers.get("X-Forwarded-For"), guard.trusted)
    if content_length is None:
        try:
            content_length = max(0, int(headers.get("Content-Length") or 0))
        except ValueError:
            content_length = 0
    return GuardRequest(method=scope.get("method", "GET"), path=scope.get("path", "/") or "/",
                        query=(scope.get("query_string") or b"").decode("latin-1"), headers=headers, ip=ip, body=body,
                        content_length=content_length, cookies=_cookies(headers.get("Cookie")),
                        scheme=scope.get("scheme", "http"))


class LofAsgiMiddleware(object):
    def __init__(self, app, guard):
        self.app = app
        self.guard = guard

    async def __call__(self, scope, receive, send):
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return
        g = self.guard
        probe = request_from_scope(scope, g)
        ctype = (probe.header("Content-Type") or "").split(";")[0].strip().lower()
        body = None
        if g.waf != "off" and 0 < probe.content_length <= (g.max_body_bytes or 0) and ctype in _BODY_TYPES:
            chunks, size, more = [], 0, True
            while more:
                msg = await receive()
                if msg["type"] != "http.request":
                    break
                chunks.append(msg.get("body", b""))
                size += len(chunks[-1])
                more = msg.get("more_body", False)
                if size > g.max_body_bytes:
                    break
            body = b"".join(chunks)
            sent = [False]

            async def replay():
                if not sent[0]:
                    sent[0] = True
                    return {"type": "http.request", "body": body, "more_body": False}
                return await receive()
            inner_receive = replay
        else:
            inner_receive = receive
        req = request_from_scope(scope, g, body=body, content_length=max(probe.content_length, len(body or b"")))
        loop = asyncio.get_running_loop()
        result = await loop.run_in_executor(None, g.inspect, req)
        scope.setdefault("state", {})
        if isinstance(scope["state"], dict):
            scope["state"]["lof_result"] = result
        if not result.allowed:
            if result.delay:
                await loop.run_in_executor(None, partial(g.tarpit, result))
            payload = result.body_bytes()
            hdrs = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in result.headers.items()]
            hdrs += [(b"content-type", b"application/json"), (b"content-length", str(len(payload)).encode())]
            await send({"type": "http.response.start", "status": result.status, "headers": hdrs})
            await send({"type": "http.response.body", "body": payload})
            g.finish(req, result, result.status)
            return
        status = {"v": 200}

        async def send_wrapper(message):
            if message["type"] == "http.response.start":
                status["v"] = message["status"]
                have = {k.lower() for k, _ in message.get("headers", [])}
                extra = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in result.headers.items()
                         if k.lower().encode("latin-1") not in have]
                message = dict(message)
                message["headers"] = list(message.get("headers", [])) + extra
            await send(message)
        try:
            await self.app(scope, inner_receive, send_wrapper)
        except Exception:
            g.finish(req, result, 500)
            raise
        g.finish(req, result, status["v"])

