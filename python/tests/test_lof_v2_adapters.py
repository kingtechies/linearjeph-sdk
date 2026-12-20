"""Framework adapters. Each class skips when its framework is not importable, so the suite runs anywhere; the
framework-neutral behaviour is covered in test_lof_v2_guards.py."""
import json

import pytest

from linearjeph.lof.guards import LofGuard
from test_lof_v2_guards import FakeApi, NOW, make_bundle, route


def new_guard(routes=None, api=None, **kw):
    kw.setdefault("report_events", False)
    kw.setdefault("clock", lambda: NOW)
    return LofGuard(api=api or FakeApi(), bundle=make_bundle(routes or []), **kw)


def test_adapter_modules_import_without_frameworks_installed():
    # lazy imports: importing the adapter modules must never import the framework
    import importlib
    for name in ("django", "flask", "fastapi"):
        mod = importlib.import_module("linearjeph.lof.guards." + name)
        assert mod.__name__.endswith(name)


# ------------------------------------------------------------------------------------------------ Django
class TestDjango(object):
    @pytest.fixture(autouse=True)
    def _django(self):
        django = pytest.importorskip("django")
        from django.conf import settings
        if not settings.configured:
            settings.configure(DEBUG=False, SECRET_KEY="x" * 40, ALLOWED_HOSTS=["*"], DEFAULT_CHARSET="utf-8")
            django.setup()
        from django.test import RequestFactory
        self.rf = RequestFactory()
        from linearjeph.lof.guards import django as dj
        self.dj = dj

    def _view(self, request):
        from django.http import HttpResponse
        return HttpResponse("ok:" + request.body.decode() if request.body else "ok")

    def test_middleware_allows_and_adds_headers(self):
        g = new_guard([route("/api/**")])
        mw = self.dj.LofMiddleware(self._view, guard=g)
        resp = mw(self.rf.post("/api/x", data=json.dumps({"a": 1}), content_type="application/json", REMOTE_ADDR="203.0.113.9"))
        assert resp.status_code == 200 and resp.content == b'ok:{"a": 1}'  # the view can still read the body
        assert resp["LOF-Request-Id"].startswith("lofreq_") and resp["X-Content-Type-Options"] == "nosniff"

    def test_middleware_blocks_with_json_and_sets_request_lof(self):
        g = new_guard([route("/api/**", ip_deny=["203.0.113.9"])])
        mw = self.dj.LofMiddleware(lambda r: pytest.fail("view must not run"), guard=g)
        req = self.rf.get("/api/x", REMOTE_ADDR="203.0.113.9")
        resp = mw(req)
        assert resp.status_code == 403 and resp["Content-Type"] == "application/json"
        assert json.loads(resp.content)["error"]["code"] == "ip_deny" and req.lof.action == "block"

    def test_middleware_waf_rate_and_forwarded_for(self):
        g = new_guard([route("/api/**", rate={"per_ip": 1, "window_s": 60})], waf="block", trusted_proxies=["10.0.0.0/8"])
        mw = self.dj.LofMiddleware(self._view, guard=g)
        assert mw(self.rf.get("/api/x", {"q": "<script>alert(1)</script>"}, REMOTE_ADDR="203.0.113.9")).status_code == 403
        assert mw(self.rf.get("/api/x", REMOTE_ADDR="10.0.0.2", HTTP_X_FORWARDED_FOR="198.51.100.1")).status_code == 200
        assert mw(self.rf.get("/api/x", REMOTE_ADDR="10.0.0.2", HTTP_X_FORWARDED_FOR="198.51.100.1")).status_code == 429
        assert mw(self.rf.get("/api/x", REMOTE_ADDR="10.0.0.2", HTTP_X_FORWARDED_FOR="198.51.100.2")).status_code == 200

    def test_middleware_reads_guard_from_settings(self):
        from django.test import override_settings
        g = new_guard([route("/api/**", ip_deny=["203.0.113.9"])])
        self.dj._guard = None
        try:
            with override_settings(LOF_GUARD=g):
                mw = self.dj.LofMiddleware(self._view)
                assert mw(self.rf.get("/api/x", REMOTE_ADDR="203.0.113.9")).status_code == 403
        finally:
            self.dj._guard = None

    def test_view_decorator_assess_alone_and_with_middleware(self):
        api = FakeApi(assess={"decision": "deny", "assessment_id": "a1"})
        g = new_guard([], api=api)
        builder = lambda r: {"event": "withdrawal", "event_id": r.request_id, "ip": r.ip, "amount_kobo": 100}  # noqa: E731
        protected = self.dj.lof_protect(assess=builder, guard=g)(self._view)
        resp = protected(self.rf.post("/w", REMOTE_ADDR="203.0.113.9"))
        assert resp.status_code == 403 and json.loads(resp.content)["error"]["code"] == "assess_deny"
        api._assess = {"decision": "allow"}
        assert protected(self.rf.post("/w", REMOTE_ADDR="203.0.113.9")).status_code == 200
        # behind the middleware: the decorator only runs the assess step (no second classify/WAF pass) and reuses the request id
        mw = self.dj.LofMiddleware(protected, guard=g)
        api.calls.clear()
        api._assess = {"decision": "step_up"}
        r = mw(self.rf.post("/w", REMOTE_ADDR="203.0.113.9"))
        assert r.status_code == 401 and r["LOF-Challenge"] == "required"
        assert [c[0] for c in api.calls] == ["assess"]

    def test_view_decorator_event_name_shortcut_and_review_flag(self):
        api = FakeApi(assess={"decision": "review"})
        g = new_guard([], api=api)
        seen = {}

        def view(request):
            from django.http import HttpResponse
            seen["review"] = request.lof.review
            return HttpResponse("ok")
        resp = self.dj.lof_protect(assess="withdrawal", guard=g)(view)(self.rf.post("/w", REMOTE_ADDR="203.0.113.9"))
        assert resp.status_code == 200 and seen["review"] is True
        assert api.calls[0][1]["event"] == "withdrawal"

    def test_float_money_in_a_django_field_is_refused(self):
        from django.core.exceptions import ValidationError
        from linearjeph.lof.validators import KoboField, kobo_validator
        assert kobo_validator(5000) == 5000
        for bad in (50.5, "5000", True):
            with pytest.raises(ValidationError):
                kobo_validator(bad)
        f = KoboField()
        assert f.get_prep_value(5000) == 5000 and f.get_prep_value(None) is None
        with pytest.raises(TypeError):
            f.get_prep_value(12.5)
        assert f.to_python("42") == 42
        assert f.deconstruct()[1] == "linearjeph.lof.validators.KoboField"


# ------------------------------------------------------------------------------------------------ Flask
class TestFlask(object):
    @pytest.fixture(autouse=True)
    def _flask(self):
        self.flask = pytest.importorskip("flask")
        from linearjeph.lof.guards.flask import LofFlask
        self.Ext = LofFlask

    def make(self, guard, protect=None):
        app = self.flask.Flask(__name__)
        ext = self.Ext(app, guard=guard)

        @app.route("/api/x", methods=["GET", "POST"])
        def x():
            return {"ok": True}

        @app.route("/gone")
        def gone():
            return "nope", 404

        @app.post("/withdraw")
        @ext.protect(assess="withdrawal")
        def withdraw():
            return {"review": self.flask.g.lof.review}
        return app

    def test_flask_allows_blocks_and_headers(self):
        c = self.make(new_guard([route("/api/x", ip_deny=["10.9.9.9"])])).test_client()
        r = c.get("/api/x", environ_overrides={"REMOTE_ADDR": "203.0.113.9"})
        assert r.status_code == 200 and r.headers["LOF-Request-Id"].startswith("lofreq_") and r.headers["X-Frame-Options"] == "DENY"
        r = c.get("/api/x", environ_overrides={"REMOTE_ADDR": "10.9.9.9"})
        assert r.status_code == 403 and r.get_json()["error"]["code"] == "ip_deny" and r.headers["LOF-Request-Id"]

    def test_flask_waf_and_rate_limit(self):
        c2 = self.make(new_guard([], waf="block")).test_client()
        assert c2.post("/api/x", json={"q": "<script>alert(1)</script>"}).status_code == 403
        assert c2.post("/api/x", json={"q": "hello"}).status_code == 200
        c3 = self.make(new_guard([route("/api/x", rate={"per_ip": 1, "window_s": 60})])).test_client()
        assert c3.get("/api/x").status_code == 200
        r = c3.get("/api/x")
        assert r.status_code == 429 and "Retry-After" in r.headers

    def test_flask_protect_decorator_runs_assess(self):
        api = FakeApi(assess={"decision": "deny"})
        c = self.make(new_guard([], api=api)).test_client()
        r = c.post("/withdraw")
        assert r.status_code == 403 and r.get_json()["error"]["code"] == "assess_deny"
        api._assess = {"decision": "review"}
        r = c.post("/withdraw")
        assert r.status_code == 200 and r.get_json() == {"review": True}

    def test_flask_reports_real_status_for_probe_detection(self):
        api = FakeApi()
        from linearjeph.lof.guards import EventQueue
        g = LofGuard(api=api, bundle=make_bundle([]), clock=lambda: NOW, event_queue=EventQueue(lambda b: api.wall.events(b), flush_s=0.01))
        self.make(g).test_client().get("/gone")
        assert g.events.flush(3) and api.events[0]["status"] == 404

    def test_flask_application_factory_builds_guard_from_options(self):
        app = self.flask.Flask(__name__)
        ext = self.Ext(api=FakeApi(), bundle=make_bundle([]), report_events=False)
        ext.init_app(app)
        assert app.extensions["lof"] is ext and ext.guard is not None


# ------------------------------------------------------------------------------------------------ FastAPI / Starlette
class TestFastApi(object):
    @pytest.fixture(autouse=True)
    def _fastapi(self):
        pytest.importorskip("fastapi")
        pytest.importorskip("httpx")  # Starlette's TestClient
        from fastapi import Depends, FastAPI
        from fastapi.testclient import TestClient
        from linearjeph.lof.guards.fastapi import LofAsgiMiddleware, lof_dependency
        self.mods = (Depends, FastAPI, TestClient, LofAsgiMiddleware, lof_dependency)

    def build(self, guard, middleware=True):
        Depends, FastAPI, TestClient, Mw, dep = self.mods
        app = FastAPI()
        if middleware:
            app.add_middleware(Mw, guard=guard)

        @app.post("/api/x")
        async def x(payload: dict):
            return {"got": payload}

        @app.post("/pay", dependencies=[Depends(dep(guard, assess="transfer"))])
        async def pay():
            return {"paid": True}

        @app.post("/review")
        async def review(lof=Depends(dep(guard, assess="transfer"))):
            return {"review": lof.review}
        return TestClient(app, client=("203.0.113.9", 5000))

    def test_fastapi_middleware_allows_blocks_and_adds_headers(self):
        c = self.build(new_guard([route("/api/**")], waf="block"))
        r = c.post("/api/x", json={"a": 1})
        assert r.status_code == 200 and r.json() == {"got": {"a": 1}} and r.headers["lof-request-id"].startswith("lofreq_")
        r = c.post("/api/x", json={"a": "1 UNION SELECT x FROM y"})
        assert r.status_code == 403 and r.json()["error"]["code"] == "waf"

    def test_fastapi_dependency_assess_decisions(self):
        api = FakeApi(assess={"decision": "deny"})
        c = self.build(new_guard([], api=api), middleware=False)
        r = c.post("/pay")
        assert r.status_code == 403 and r.json()["detail"]["error"]["code"] == "assess_deny" and "lof-request-id" in r.headers
        api._assess = {"decision": "allow"}
        assert c.post("/pay").json() == {"paid": True}
        api._assess = {"decision": "review"}
        assert c.post("/review").json() == {"review": True}

    def test_fastapi_dependency_behind_middleware_runs_only_assess(self):
        api = FakeApi(assess={"decision": "step_up"})
        c = self.build(new_guard([], api=api))
        r = c.post("/pay")
        assert r.status_code == 401 and r.headers["lof-challenge"] == "required"
        assert [x[0] for x in api.calls] == ["assess"]
