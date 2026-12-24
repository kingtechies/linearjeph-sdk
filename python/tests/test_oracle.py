"""Oracle tools: generic call, helpers, errors, dates, CLI. Uses the same kind of local stand-in server as test_prophecy."""
import io
import json
import threading
import time
import urllib.request
from datetime import date, datetime, timedelta, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from linearjeph import prophecy
from linearjeph.prophecy import __main__ as cli
from linearjeph.prophecy._oracle import TOOL_GROUPS

KEY = "ljp_sk_" + "o" * 32
RESULT = {"tool": "decide.choice", "title": "Choice", "basis": "framework", "note": "A method.", "version": "1.9.0", "summary": "Pick A.",
          "sections": [], "actions": [], "sources": [], "confidence": "low", "limits": [], "data": {},
          "plain": {"what": "A comparison.", "means": "A scores higher.", "next": "Try A.", "trust": "A guide only.",
                    "words": [{"term": "score", "meaning": "points out of 100", "extra": 1}], "new_plain_field": "x"},
          "saved": None, "a_field_from_the_future": {"x": 1}}
CATALOGUE = {"version": "1.0.0", "groups": [], "tools": [
    {"key": "sky.forecast", "title": "Forecast", "basis": "tradition", "params": [
        {"name": "born", "kind": "date"}, {"name": "moment", "kind": "datetime"},
        {"name": "people", "kind": "list", "fields": [{"name": "born", "kind": "date"}]}]}]}


class _H(BaseHTTPRequestHandler):
    got, script, delay = [], [], 0.0

    def _send(self, code, body, headers=None):
        data = json.dumps(body).encode()
        self.send_response(code)
        for k, v in (headers or {}).items():
            self.send_header(k, v)
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _handle(self):
        n = int(self.headers.get("Content-Length") or 0)
        body = json.loads(self.rfile.read(n)) if n else None
        _H.got.append({"method": self.command, "path": self.path, "headers": {k.lower(): v for k, v in self.headers.items()}, "body": body})
        time.sleep(_H.delay)
        try:
            if _H.script:
                code, out, headers = _H.script.pop(0)
                return self._send(code, out, headers)
            self._send(200, CATALOGUE if self.path.endswith("/oracle/tools") else dict(RESULT, tool=(body or {}).get("tool")))
        except OSError:  # the client gave up
            pass

    do_POST = do_GET = do_PATCH = _handle

    def log_message(self, *a):
        pass


@pytest.fixture
def server(monkeypatch):
    _H.got, _H.script, _H.delay = [], [], 0.0
    monkeypatch.delenv("LINEARJEPH_SECRET_KEY", raising=False)
    monkeypatch.delenv("LINEARJEPH_INGEST_KEY", raising=False)
    srv = ThreadingHTTPServer(("127.0.0.1", 0), _H)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    url = "http://127.0.0.1:%d" % srv.server_port
    monkeypatch.setenv("LINEARJEPH_ENDPOINT", url)
    prophecy.init(secret_key=KEY, endpoint=url, backoff=0.005, retries=2, hooks=False)
    yield url
    srv.shutdown()
    srv.server_close()


def err(code, message, headers=None):
    return (code, {"error": {"code": "c%d" % code, "message": message}}, headers or {})


def test_generic_call_and_unknown_future_tool(server):
    r = prophecy.oracle("future.tool_added_later", {"anything": [1, {"b": True}]})
    assert r["tool"] == "future.tool_added_later" and r["a_field_from_the_future"] == {"x": 1} and r["plain"]["next"] == "Try A."
    g = _H.got[0]
    assert g["method"] == "POST" and g["path"] == "/api/v1/prophecy/sdk/oracle"
    assert g["headers"]["authorization"] == "Bearer " + KEY
    assert g["body"] == {"tool": "future.tool_added_later", "input": {"anything": [1, {"b": True}]}}
    prophecy.oracle("decide.choice", save=True)
    assert _H.got[1]["body"] == {"tool": "decide.choice", "input": {}, "save": True}


def test_every_helper_and_ask(server):
    keys = ["%s.%s" % (g, n) for g, names in TOOL_GROUPS.items() for n in names.split()]
    assert len(keys) == len(set(keys)) == 134
    for k in keys:
        g, n = k.split(".")
        getattr(getattr(prophecy, g), "yield_" if n == "yield" else n)({"a": 1})
    assert [x["body"]["tool"] for x in _H.got] == keys
    prophecy.ask("why are people leaving?")
    assert _H.got[-1]["body"] == {"tool": "start.ask", "input": {"question": "why are people leaving?"}}
    prophecy.ask(topic="runway")
    assert _H.got[-1]["body"] == {"tool": "start.ask", "input": {"topic": "runway"}}
    prophecy.quantum.choose({})
    prophecy.physics.flow({})
    assert [x["body"]["tool"] for x in _H.got[-2:]] == ["quantum.choose", "physics.flow"]


def test_catalogue_needs_no_key(server):
    prophecy.init(ingest_key="lj_app_k", endpoint=server, hooks=False)
    try:
        assert prophecy.oracle_tools()["tools"][0]["key"] == "sky.forecast"
        g = _H.got[0]
        assert g["method"] == "GET" and g["path"] == "/api/v1/prophecy/oracle/tools" and "authorization" not in g["headers"]
        with pytest.raises(prophecy.ProphecyError, match="secret_key missing"):
            prophecy.oracle("decide.choice", {})
    finally:
        prophecy.close(1)


@pytest.mark.parametrize("status", [400, 401, 402, 413])
def test_client_errors_are_not_retried(server, status):
    _H.script = [err(status, "Options: needs at least 2 items.")]
    with pytest.raises(prophecy.ProphecyError) as e:
        prophecy.oracle("decide.choice", {"secret_detail": "1990-05-04"})
    assert e.value.status == status and e.value.code == "c%d" % status and "needs at least 2 items" in str(e.value)
    assert "1990-05-04" not in str(e.value) and KEY not in str(e.value) and len(_H.got) == 1


def test_429_retries_then_succeeds_or_raises(server):
    _H.script = [err(429, "Too many requests.", {"Retry-After": "0"})]
    assert prophecy.oracle("decide.choice")["summary"] == "Pick A." and len(_H.got) == 2
    _H.got, _H.script = [], [err(429, "Too many requests.", {"Retry-After": "0"}) for _ in range(3)]
    with pytest.raises(prophecy.ProphecyError) as e:
        prophecy.oracle("decide.choice")
    assert e.value.status == 429 and "Too many requests" in str(e.value) and len(_H.got) == 3


def test_timeout_is_retried_then_raised(server, monkeypatch):
    real = urllib.request.urlopen
    monkeypatch.setattr(urllib.request, "urlopen", lambda req, timeout: real(req, timeout=0.05))  # siblings wait at least 30 s
    _H.delay = 0.3
    with pytest.raises(prophecy.ProphecyError, match="request failed") as e:
        prophecy.oracle("decide.choice", {"private": "Lagos"})
    assert "Lagos" not in str(e.value) and len(_H.got) == 3


def test_dates(server):
    plus1 = timezone(timedelta(hours=1))
    prophecy.sky.forecast({"born": date(1990, 5, 4), "moment": datetime(2027, 1, 31, 14, 30, tzinfo=plus1),
                           "people": [{"born": date(2000, 1, 2)}]})
    assert _H.got[0]["body"]["input"] == {"born": "1990-05-04", "moment": "2027-01-31T14:30:00+01:00", "people": [{"born": "2000-01-02"}]}
    assert len(_H.got) == 1
    with pytest.raises(prophecy.ProphecyError, match="'moment' is a datetime without a time zone") as e:
        prophecy.sky.forecast({"moment": datetime(1990, 5, 4, 3, 2)})
    assert "1990" not in str(e.value)
    for bad in (float("nan"), object()):
        with pytest.raises(prophecy.ProphecyError, match="'x'"):
            prophecy.oracle("a.b", {"x": bad})
    assert len(_H.got) == 1


def test_bad_key_is_not_printed(server):
    prophecy.init(secret_key="ljp_sk_abc\ndef", endpoint=server, hooks=False)
    with pytest.raises(prophecy.ProphecyError) as e:
        prophecy.oracle("decide.choice")
    assert "abc" not in str(e.value) and not _H.got


def test_cli_plain_json_file_stdin_and_list(server, tmp_path, capsys, monkeypatch):
    monkeypatch.setenv("LINEARJEPH_SECRET_KEY", KEY)
    f = tmp_path / "i.json"
    f.write_text('{"options": ["A", "B"]}', encoding="utf-8")
    assert cli.main(["oracle", "decide.choice", "--input", str(f)]) == 0
    out = capsys.readouterr().out
    assert "What this is\n  A comparison." in out and "How far to trust it\n  A guide only." in out and "score: points out of 100" in out
    assert "future" not in out and "new_plain_field" not in out and "{" not in out
    assert _H.got[0]["body"] == {"tool": "decide.choice", "input": {"options": ["A", "B"]}}
    monkeypatch.setattr("sys.stdin", io.StringIO('{"question": "what next?"}'))
    assert cli.main(["oracle", "start.ask", "--input", "-", "--json"]) == 0
    assert json.loads(capsys.readouterr().out)["a_field_from_the_future"] == {"x": 1}
    assert _H.got[1]["body"]["input"] == {"question": "what next?"}
    assert cli.main(["oracle", "tools"]) == 0
    assert "sky.forecast" in capsys.readouterr().out
    _H.script = [err(400, "Unknown field: x.")]
    assert cli.main(["oracle", "decide.choice"]) == 1
    assert "Unknown field: x." in capsys.readouterr().err
    monkeypatch.setattr("sys.stdin", io.StringIO('{"born": "1990-05-04",'))
    assert cli.main(["oracle", "sky.forecast", "--input=-"]) == 1
    e = capsys.readouterr().err
    assert "not valid JSON" in e and "1990" not in e
    assert cli.main(["oracle"]) == 2
    assert cli.main(["oracle", "a.b", '{"born":"1990-05-04"}']) == 2
    assert "1990-05-04" not in capsys.readouterr().err


def test_decision_log(server):
    prophecy.decisions()
    prophecy.decisions("due")
    prophecy.create_decision("Raise the price", "mrr", 1000, 1200, 1500, review_on=date(2027, 3, 1), probability=0.6)
    prophecy.update_decision(7, actual=1300, status="reviewed")
    seen = [(g["method"], g["path"]) for g in _H.got]
    base = "/api/v1/prophecy/sdk/decisions"
    assert seen == [("GET", base), ("GET", base + "?status=due"), ("POST", base), ("PATCH", base + "/7")]
    assert _H.got[2]["body"] == {"title": "Raise the price", "metric": "mrr", "low": 1000, "likely": 1200, "high": 1500,
                                 "review_on": "2027-03-01", "probability": 0.6}
    assert _H.got[3]["body"] == {"actual": 1300, "status": "reviewed"} and _H.got[3]["headers"]["authorization"] == "Bearer " + KEY
    for bad in (0, "7", "../x", True):
        with pytest.raises(prophecy.ProphecyError, match="decision id"):
            prophecy.update_decision(bad, note="x")
    _H.script = [err(409, "A project keeps 500 decisions.")]
    with pytest.raises(prophecy.ProphecyError) as e:
        prophecy.create_decision("x", "mrr", 1, 2, 3)
    assert e.value.status == 409 and len(_H.got) == 5


@pytest.mark.parametrize("write", [lambda **kw: prophecy.decide.choice({}, save=True, **kw),
                                   lambda **kw: prophecy.create_decision("x", "mrr", 1, 2, 3, **kw)])
def test_idempotency_key(server, write):
    _H.script = [err(503, "Busy.")]
    write()
    write()
    write(idempotency_key="my-key-1")
    keys = [g["headers"]["idempotency-key"] for g in _H.got]
    assert keys[0] == keys[1] and len(keys[0]) >= 32 and keys[2] != keys[0] and keys[3] == "my-key-1"
    assert "idempotency_key" not in json.dumps([g["body"] for g in _H.got])
    for bad in ("", "a b", "a\nb", "k" * 201, 5):
        with pytest.raises(prophecy.ProphecyError, match="idempotency_key"):
            write(idempotency_key=bad)
    assert len(_H.got) == 4


def test_no_idempotency_key_without_a_write(server):
    prophecy.decide.choice({})
    prophecy.decisions()
    assert not any("idempotency-key" in g["headers"] for g in _H.got)
