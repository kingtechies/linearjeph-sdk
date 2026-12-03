import base64
import json

import pytest

from linearjeph import ApiError, cli, products
from test_products import KEY, fake, lj, run_cli  # noqa: F401  (fixtures)


def test_send_body_and_idempotency_header(fake, lj, tmp_path):
    fake.on("POST", "/api/v1/email/send", (200, {"id": "m1", "status": "queued"}))
    f = tmp_path / "report.txt"
    f.write_bytes(b"hello")
    res = lj.email.send("Acme <hi@acme.com>", ["a@x.com", "b@x.com"], "Hi", html="<p>x</p>", text="x", cc="c@x.com",
                        reply_to="r@acme.com", headers={"X-A": "1"}, tags=[{"name": "k", "value": "v"}],
                        attachments=[str(f), {"filename": "raw.bin", "content": b"\x00\x01"},
                                     {"filename": "done.txt", "content": "ZG9uZQ=="}], idempotency_key="order-42")
    assert res == {"id": "m1", "status": "queued"}
    call = fake.calls[0]
    assert call["headers"]["Idempotency-Key"] == "order-42" and call["auth"] == "Bearer " + KEY
    b = call["body"]
    assert b["from"] == "Acme <hi@acme.com>" and b["to"] == ["a@x.com", "b@x.com"] and b["cc"] == "c@x.com"
    assert b["reply_to"] == "r@acme.com" and b["tags"] == [{"name": "k", "value": "v"}] and b["headers"] == {"X-A": "1"}
    att = b["attachments"]
    assert att[0]["filename"] == "report.txt" and base64.b64decode(att[0]["content"]) == b"hello"
    assert base64.b64decode(att[1]["content"]) == b"\x00\x01" and att[2]["content"] == "ZG9uZQ=="
    assert "bcc" not in b


def test_send_without_idempotency_key_sends_no_header(fake, lj):
    fake.on("POST", "/api/v1/email/send", (200, {"id": "m", "status": "queued"}))
    lj.email.send("a@acme.com", "b@x.com", "s", text="t")
    assert "Idempotency-Key" not in fake.calls[0]["headers"]


def test_send_error_shape(fake, lj):
    fake.on("POST", "/api/v1/email/send", (422, {"error": {"code": "domain_not_verified", "message": "Verify acme.com first."}}))
    with pytest.raises(ApiError) as ei:
        lj.email.send("a@acme.com", "b@x.com", "s", text="t")
    assert ei.value.status == 422 and ei.value.code == "domain_not_verified"


def test_domains_messages_usage(fake, lj):
    base = "/api/v1/email/"
    fake.on("GET", base + "domains", (200, {"results": [{"id": 1, "name": "acme.com"}]}))
    fake.on("POST", base + "domains", (200, {"id": 2, "name": "x.com", "records": []}))
    fake.on("GET", base + "domains/2", (200, {"id": 2}))
    fake.on("POST", base + "domains/2/verify", (200, {"id": 2, "status": "verified"}))
    fake.on("POST", base + "domains/2/auto-dns", (200, {"id": 2}))
    fake.on("DELETE", base + "domains/2", (200, {"ok": True}))
    fake.on("GET", base + "messages", (200, {"results": []}))
    fake.on("GET", base + "messages/m1", (200, {"id": "m1"}))
    fake.on("GET", base + "usage", (200, {"plan": "starter"}))
    assert lj.email.domains.list()["results"][0]["name"] == "acme.com"
    assert lj.email.domains.create("x.com")["id"] == 2
    lj.email.domains.get(2)
    assert lj.email.domains.verify(2)["status"] == "verified"
    lj.email.domains.auto_dns(2)
    lj.email.domains.delete(2)
    lj.email.messages.list(status="bounced", limit=5, offset=10)
    lj.email.messages.get("m1")
    assert lj.email.usage()["plan"] == "starter"
    assert fake.calls[1]["body"] == {"name": "x.com"}
    assert fake.calls[6]["path"] == base + "messages?status=bounced&limit=5&offset=10"
    with pytest.raises(ValueError):
        lj.email.domains.get("../x")


def test_cli_send_ok_and_args(fake, tmp_path):
    fake.on("POST", "/api/v1/email/send", (200, {"id": "m1", "status": "queued"}))
    page = tmp_path / "p.html"
    page.write_text("<b>hi</b>")
    att = tmp_path / "a.txt"
    att.write_text("x")
    code, out, err = run_cli(fake, "email", "send", "--from", "a@acme.com", "--to", "b@x.com", "--to", "c@x.com,d@x.com",
                             "--cc", "e@x.com", "--bcc", "f@x.com", "--subject", "Hi", "--html-file", str(page),
                             "--reply-to", "r@acme.com", "--attach", str(att), "--idempotency-key", "k1", "--json")
    assert code == 0, err
    assert json.loads(out)["id"] == "m1"
    c = fake.calls[0]
    assert c["headers"]["Idempotency-Key"] == "k1"
    assert c["body"]["to"] == ["b@x.com", "c@x.com", "d@x.com"] and c["body"]["html"] == "<b>hi</b>"
    assert c["body"]["cc"] == ["e@x.com"] and c["body"]["bcc"] == ["f@x.com"] and c["body"]["attachments"][0]["filename"] == "a.txt"


def test_cli_send_exit_codes(fake, tmp_path):
    base = ["email", "send", "--from", "a@acme.com", "--to", "b@x.com", "--subject", "s"]
    fake.on("POST", "/api/v1/email/send", (402, {"error": {"code": "limit_reached", "message": "Monthly limit reached."}}))
    code, out, err = run_cli(fake, *base, "--text", "t")
    assert code == 1 and "limit_reached" in err
    fake.on("POST", "/api/v1/email/send", (502, {"error": {"code": "upstream_error", "message": "Try again."}}))
    assert run_cli(fake, *base, "--text", "t")[0] == 2
    fake.on("POST", "/api/v1/email/send", (401, {"error": {"code": "unauthorized", "message": "Bad key."}}))
    assert run_cli(fake, *base, "--text", "t")[0] == 2
    assert run_cli(fake, *base)[0] == 2  # no body
    assert run_cli(fake, *base, "--html-file", str(tmp_path / "missing.html"))[0] == 2
    assert run_cli(fake, *base, "--text", "t", "--attach", str(tmp_path / "nope"))[0] == 2


def test_cli_domains_messages_usage(fake):
    base = "/api/v1/email/"
    fake.on("GET", base + "domains", (200, {"results": [{"id": 1, "name": "acme.com", "status": "verified"}]}))
    fake.on("POST", base + "domains", (200, {"id": 2, "name": "x.com", "status": "pending",
                                            "records": [{"type": "TXT", "name": "x", "value": "v", "status": "pending"}]}))
    fake.on("POST", base + "domains/2/verify", (200, {"id": 2, "name": "x.com", "status": "verified"}))
    fake.on("POST", base + "domains/2/auto-dns", (200, {"id": 2, "name": "x.com", "status": "pending"}))
    fake.on("DELETE", base + "domains/2", (200, {"ok": True}))
    fake.on("GET", base + "messages", (200, {"results": [{"id": "m1", "status": "sent", "subject": "Hi"}]}))
    fake.on("GET", base + "usage", (200, {"plan": "starter", "emails": {"used": 3, "limit": 25000, "period_end": "2026-12-31"},
                                         "domains": {"used": 1, "limit": 2}, "suspended": False, "reason": ""}))
    code, out, _ = run_cli(fake, "email", "domains")
    assert code == 0 and "acme.com" in out
    code, out, _ = run_cli(fake, "email", "domains", "add", "x.com")
    assert code == 0 and "TXT" in out
    assert run_cli(fake, "email", "domains", "verify", "2")[0] == 0
    assert run_cli(fake, "email", "domains", "dns", "2")[0] == 0
    code, out, _ = run_cli(fake, "email", "domains", "rm", "2")
    assert code == 0 and "deleted" in out
    assert run_cli(fake, "email", "domains", "verify")[0] == 2
    code, out, _ = run_cli(fake, "email", "messages", "--status", "sent", "--limit", "5")
    assert code == 0 and "Hi" in out and fake.calls[-1]["path"] == base + "messages?status=sent&limit=5"
    code, out, _ = run_cli(fake, "email", "usage")
    assert code == 0 and "25000" in out and "starter" in out


def test_version_is_1_4_0():
    assert products.SDK_VERSION == "1.4.0"
    assert products.attachment(b"x", "a.txt")["content"] == "eA=="
