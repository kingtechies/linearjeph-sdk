"""Django adapter: a middleware and a view decorator. Django is imported lazily, only when a request is answered.

settings.py::

    LOF_GUARD = {"bundle_key": os.environ["LOF_BUNDLE_KEY"], "waf": "report",
                 "assess_routes": {"/api/transfers/*": build_transfer_event}}      # LofGuard keyword arguments
    # or: LOF_GUARD = my_guard                                                  # a ready LofGuard
    MIDDLEWARE = ["linearjeph.lof.guards.django.LofMiddleware", ...]              # near the top

``LOF_GUARD`` dicts get ``client=linearjeph.Client()`` (``LJ_API_KEY`` from the environment) unless you pass ``client``.
Per-view assess on top of (or without) the middleware::

    @lof_protect(assess=lambda r: {"event": "withdrawal", "event_id": r.request_id, "ip": r.ip, "amount_kobo": ...})
    def withdraw(request): ...

The decision is on ``request.lof`` (a ``GuardResult``; ``request.lof.review`` is True for a review decision). The middleware
is synchronous (Django runs it in a thread under ASGI), which suits the guard's blocking, time-capped network calls.
"""
import threading

from .core import GuardRequest, LofGuard, client_ip

__all__ = ["LofMiddleware", "lof_protect", "get_guard", "request_from_django"]

_lock = threading.Lock()
_guard = None


def get_guard():
    """The guard built from ``settings.LOF_GUARD`` (once per process)."""
    global _guard
    if _guard is None:
        with _lock:
            if _guard is None:
                from django.conf import settings
                cfg = getattr(settings, "LOF_GUARD", None)
                if isinstance(cfg, LofGuard):
                    _guard = cfg
                else:
                    kw = dict(cfg or {})
                    if "client" not in kw and "api" not in kw:
                        from ...products import Client
                        kw["client"] = Client()
                    _guard = LofGuard(**kw)
    return _guard


def request_from_django(request, guard):
    meta = request.META
    headers = {}
    for k, v in meta.items():
        if k.startswith("HTTP_"):
            headers[k[5:].replace("_", "-").title()] = v
    if meta.get("CONTENT_TYPE"):
        headers["Content-Type"] = meta["CONTENT_TYPE"]
    try:
        length = max(0, int(meta.get("CONTENT_LENGTH") or 0))
    except ValueError:
        length = 0
    ctype = (meta.get("CONTENT_TYPE") or "").split(";")[0].strip().lower()
    body = None
    if guard.waf != "off" and 0 < length <= (guard.max_body_bytes or 0) and ctype in (
            "application/json", "application/x-www-form-urlencoded", "text/plain"):
        body = request.body  # cached by Django, so the view can still read it
    ip = client_ip(meta.get("REMOTE_ADDR"), meta.get("HTTP_X_FORWARDED_FOR"), guard.trusted)
    return GuardRequest(method=request.method, path=request.path, query=meta.get("QUERY_STRING", ""), headers=headers,
                        ip=ip, body=body, content_length=length, cookies=dict(request.COOKIES),
                        scheme=request.scheme)


def _respond(result):
    from django.http import HttpResponse
    resp = HttpResponse(result.body_bytes(), status=result.status, content_type="application/json")
    for k, v in result.headers.items():
        resp[k] = v
    return resp


def _add_headers(response, result):
    for k, v in result.headers.items():
        if k not in response:
            response[k] = v


class LofMiddleware(object):
    sync_capable = True
    async_capable = False

    def __init__(self, get_response, guard=None):
        self.get_response = get_response
        self._guard = guard

    @property
    def guard(self):
        return self._guard or get_guard()

    def __call__(self, request):
        guard = self.guard
        greq = request_from_django(request, guard)
        result = guard.inspect(greq)
        request.lof = result
        request.lof_request = greq
        if not result.allowed:
            guard.tarpit(result)
            guard.finish(greq, result, result.status)
            return _respond(result)
        try:
            response = self.get_response(request)
        except Exception:
            guard.finish(greq, result, 500)
            raise
        _add_headers(response, result)
        guard.finish(greq, result, response.status_code)
        return response


def lof_protect(assess=None, guard=None):
    """View decorator. With the middleware installed it only runs the assess step; without it, it runs the whole guard."""
    def deco(view):
        def wrapped(request, *args, **kwargs):
            g = guard or get_guard()
            prior = getattr(request, "lof", None)
            greq = getattr(request, "lof_request", None) or request_from_django(request, g)
            if greq.request_id is None and prior is not None:
                greq.request_id = prior.request_id
            result = g.inspect(greq, assess=assess, only_assess=prior is not None)
            if prior is not None and result.allowed:
                result.headers = prior.headers
            request.lof = result
            if not result.allowed:
                g.tarpit(result)
                if prior is None:
                    g.finish(greq, result, result.status)
                return _respond(result)
            response = view(request, *args, **kwargs)
            _add_headers(response, result)
            if prior is None:
                g.finish(greq, result, response.status_code)
            return response
        wrapped.__name__ = getattr(view, "__name__", "wrapped")
        wrapped.__doc__ = view.__doc__
        wrapped.csrf_exempt = getattr(view, "csrf_exempt", False)
        return wrapped
    return deco
