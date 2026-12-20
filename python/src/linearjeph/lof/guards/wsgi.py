"""Generic WSGI middleware (works under Django, Flask, Pyramid, Bottle, anything WSGI). No dependencies.

    app.wsgi_app = LofWsgiMiddleware(app.wsgi_app, guard)

The guard decision is stored in ``environ["lof.result"]``. A body is read (and put back) only when the guard's WAF is on,
the request declares a ``Content-Length`` within ``max_body_bytes`` and the content type is JSON or a form; a request that
declares a larger body is answered without reading it. Requests without a ``Content-Length`` (chunked) are not body
inspected: put a reverse proxy limit in front for those.
"""
import io
from http import HTTPStatus

from .core import GuardRequest

__all__ = ["LofWsgiMiddleware", "request_from_environ"]

_BODY_TYPES = ("application/json", "application/x-www-form-urlencoded", "text/plain")


def _phrase(status):
    try:
        return "%d %s" % (status, HTTPStatus(status).phrase)
    except ValueError:
        return "%d Error" % status


def _cookies(raw):
    out = {}
    for part in (raw or "").split(";"):
        k, sep, v = part.strip().partition("=")
        if sep and k and k not in out:
            out[k] = v.strip('"')
    return out


def request_from_environ(environ, guard):
    headers = {}
    for k, v in environ.items():
        if k.startswith("HTTP_"):
            headers[k[5:].replace("_", "-").title()] = v
    if environ.get("CONTENT_TYPE"):
        headers["Content-Type"] = environ["CONTENT_TYPE"]
    if environ.get("CONTENT_LENGTH"):
        headers["Content-Length"] = environ["CONTENT_LENGTH"]
    try:
        length = max(0, int(environ.get("CONTENT_LENGTH") or 0))
    except ValueError:
        length = 0
    from .core import client_ip
    ip = client_ip(environ.get("REMOTE_ADDR"), environ.get("HTTP_X_FORWARDED_FOR"), guard.trusted)
    body = None
    ctype = (environ.get("CONTENT_TYPE") or "").split(";")[0].strip().lower()
    if guard.waf != "off" and 0 < length <= (guard.max_body_bytes or 0) and ctype in _BODY_TYPES:
        body = environ["wsgi.input"].read(length)
        environ["wsgi.input"] = io.BytesIO(body)
    return GuardRequest(method=environ.get("REQUEST_METHOD", "GET"), path=environ.get("PATH_INFO", "/") or "/",
                        query=environ.get("QUERY_STRING", ""), headers=headers, ip=ip, body=body, content_length=length,
                        cookies=_cookies(environ.get("HTTP_COOKIE")), scheme=environ.get("wsgi.url_scheme", "http"))


class LofWsgiMiddleware(object):
    def __init__(self, app, guard):
        self.app = app
        self.guard = guard

    def __call__(self, environ, start_response):
        req = request_from_environ(environ, self.guard)
        result = self.guard.inspect(req)
        environ["lof.result"] = result
        environ["lof.request"] = req
        if not result.allowed:
            self.guard.tarpit(result)
            body = result.body_bytes()
            hdrs = list(result.headers.items()) + [("Content-Type", "application/json"), ("Content-Length", str(len(body)))]
            start_response(_phrase(result.status), hdrs)
            self.guard.finish(req, result, result.status)
            return [body]
        seen = {}

        def sr(status, headers, exc_info=None):
            have = {k.lower() for k, _ in headers}
            extra = [(k, v) for k, v in result.headers.items() if k.lower() not in have]
            try:
                seen["status"] = int(status.split(" ", 1)[0])
            except ValueError:
                seen["status"] = 200
            return start_response(status, list(headers) + extra, exc_info)

        try:
            out = self.app(environ, sr)
        except Exception:
            self.guard.finish(req, result, 500)
            raise
        self.guard.finish(req, result, seen.get("status", 200))
        return out
