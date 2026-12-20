"""Flask extension. Flask is imported lazily, only when a request is handled.

    from linearjeph.lof.guards.flask import LofFlask
    lof = LofFlask(app, bundle_key=os.environ["LOF_BUNDLE_KEY"], waf="report",
                   assess_routes={"/api/transfers/*": build_transfer_event})   # LofGuard keyword arguments
    # or LofFlask(app, guard=my_guard); or call lof.init_app(app) later (application factory)

    @app.post("/withdraw")
    @lof.protect(assess=lambda r: {"event": "withdrawal", "event_id": r.request_id, "ip": r.ip})
    def withdraw(): ...

The decision is on ``flask.g.lof`` (a ``GuardResult``; ``.review`` is True for a review decision).
"""
from .core import GuardRequest, LofGuard, client_ip

__all__ = ["LofFlask"]


def _greq(guard):
    from flask import request
    env = request.environ
    headers = {k: v for k, v in request.headers.items()}
    ctype = (request.mimetype or "").lower()
    length = request.content_length or 0
    body = None
    if guard.waf != "off" and 0 < length <= (guard.max_body_bytes or 0) and ctype in (
            "application/json", "application/x-www-form-urlencoded", "text/plain"):
        body = request.get_data(cache=True)
    ip = client_ip(env.get("REMOTE_ADDR"), env.get("HTTP_X_FORWARDED_FOR"), guard.trusted)
    return GuardRequest(method=request.method, path=request.path, query=env.get("QUERY_STRING", ""), headers=headers,
                        ip=ip, body=body, content_length=length, cookies=dict(request.cookies), scheme=request.scheme)


def _respond(result):
    from flask import Response
    resp = Response(result.body_bytes(), status=result.status, mimetype="application/json")
    for k, v in result.headers.items():
        resp.headers[k] = v
    return resp


class LofFlask(object):
    def __init__(self, app=None, guard=None, **guard_options):
        self.guard = guard
        self._options = guard_options
        if app is not None:
            self.init_app(app)

    def init_app(self, app):
        if self.guard is None:
            opts = dict(self._options)
            if "client" not in opts and "api" not in opts:
                from ...products import Client
                opts["client"] = Client()
            self.guard = LofGuard(**opts)
        app.extensions["lof"] = self
        app.before_request(self._before)
        app.after_request(self._after)

    def _before(self):
        from flask import g
        greq = _greq(self.guard)
        result = self.guard.inspect(greq)
        g.lof, g.lof_request = result, greq
        if not result.allowed:
            self.guard.tarpit(result)
            self.guard.finish(greq, result, result.status)
            g.lof_finished = True
            return _respond(result)
        return None

    def _after(self, response):
        from flask import g
        result, greq = getattr(g, "lof", None), getattr(g, "lof_request", None)
        if result is None:
            return response
        for k, v in result.headers.items():
            if k not in response.headers:
                response.headers[k] = v
        if not getattr(g, "lof_finished", False):
            self.guard.finish(greq, result, response.status_code)
        return response

    def protect(self, assess=None):
        """View decorator that runs the assess step (with ``assess``, an event name or a builder) after the global checks."""
        def deco(view):
            from functools import wraps

            @wraps(view)
            def wrapped(*args, **kwargs):
                from flask import g
                greq = getattr(g, "lof_request", None) or _greq(self.guard)
                if greq.request_id is None and getattr(g, "lof", None) is not None:
                    greq.request_id = g.lof.request_id
                result = self.guard.inspect(greq, assess=assess, only_assess=getattr(g, "lof", None) is not None)
                if not result.allowed:
                    g.lof = result
                    self.guard.tarpit(result)
                    return _respond(result)
                if result.assess is not None:
                    g.lof.assess = result.assess
                    g.lof.review = result.review
                return view(*args, **kwargs)
            return wrapped
        return deco
