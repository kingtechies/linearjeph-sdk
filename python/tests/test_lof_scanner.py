import io
import json
import os

import pytest

from linearjeph import cli, lof
from linearjeph.lof import scanner
from test_products import KEY, fake, run_cli  # noqa: F401  (fixtures)

FILES = {
    "pyproject.toml": '[project]\nname = "payapp"\ndependencies = ["django>=5", "sqlalchemy"]\n',
    "app/models.py": '''from django.db import models
from sqlalchemy import Column, Float, Integer
from dataclasses import dataclass


class Wallet(models.Model):
    balance = models.FloatField(default=0)
    nickname = models.CharField(max_length=20)
    amount_kobo = models.BigIntegerField()


class Ledger(Base):
    __tablename__ = "ledger_rows"
    id = Column(Integer, primary_key=True)
    total_amount = Column(Float, nullable=False)
    ratio = Column(Float)


@dataclass
class Fee:
    fee: float
    name: str
''',
    "app/migrations/0001_initial.py": "balance = models.FloatField()\n",
    "app/views.py": '''import hashlib, bcrypt
from django_ratelimit.decorators import ratelimit
import pyotp
DEBUG = True
def login(request, pin):
    h = bcrypt.hashpw(pin.encode(), bcrypt.gensalt())  # pin hash
    p = hashlib.md5(request.POST["password"].encode()).hexdigest()
    logger.info("login bvn=%s", request.bvn)
    cursor.execute(f"SELECT * FROM users WHERE id = {request.GET['id']}")
    cursor.execute("SELECT * FROM users WHERE id = %s", [uid])
    key = "Idempotency-Key"
''',
    "app/settings.py": '''SESSION_COOKIE_SECURE = True
SESSION_COOKIE_HTTPONLY = True
SESSION_COOKIE_SAMESITE = 'Lax'
CORS_ALLOW_ALL_ORIGINS = True
SECURE_HSTS_SECONDS = 31536000
''',
    "web/models.js": '''const mongoose = require("mongoose");
const s = new mongoose.Schema({ price: Number, label: String });
const amt = parseFloat(req.body.amount);
res.cookie("sid", sid, { secure: false, httpOnly: true });
const q = `SELECT * FROM orders WHERE id = ${id}`;
''',
    "web/entity.ts": '''@Column('float')
payoutAmount: number;
''',
    "svc/wallet.go": '''package svc

type Account struct {
	ID      int64
	Balance float64
	Name    string
}
''',
    "app/Migration.php": '''<?php
Schema::create('payments', function (Blueprint $table) {
    $table->float('amount');
    $table->string('ref');
});
''',
    "db/schema.rb": '''create_table :invoices do |t|
  t.float :total
  t.decimal :vat
end
''',
    "src/Loan.java": '''public class Loan {
    private double principal;
    private long limitKobo;
}
''',
    "db/schema.sql": '''CREATE TABLE transfers (
  id BIGINT,
  amount DOUBLE PRECISION NOT NULL,
  note TEXT
);
ALTER TABLE wallets ADD COLUMN cashback REAL;
''',
    "conf/nginx.conf": "ssl_protocols TLSv1.2 TLSv1.3;\nadd_header Strict-Transport-Security \"max-age=63072000\";\n",
    "config/keys.env": "STRIPE=" + "sk_live_" + "A" * 24 + "\n",
    "lof.declared.json": json.dumps({"dpo_appointed": True, "bogus": True, "fraud_desk": "yes"}),
    "tests/test_money.py": "balance: float = 0.0\n",
    "node_modules/x/index.js": "const amount = parseFloat(1);\n",
}


@pytest.fixture
def project(tmp_path):
    for rel, text in FILES.items():
        p = tmp_path / rel
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text(text)
    return tmp_path


def fields_of(m):
    return {(f["file"], f["field"], f["type"]) for f in m["findings"]["money_float_fields"]}


def test_manifest_shape_and_money_fields(project):
    m = lof.scan(str(project))
    assert m["schema"] == "lof.manifest/1"
    assert m["project"]["name"] == "payapp"
    assert {"python", "javascript", "typescript", "go", "php", "ruby", "java", "sql"} <= set(m["project"]["languages"])
    assert {"django", "sqlalchemy"} <= set(m["project"]["frameworks"])
    got = fields_of(m)
    assert ("app/models.py", "balance", "FloatField") in got
    assert ("app/models.py", "total_amount", "Float") in got
    assert ("app/models.py", "fee", "float") in got
    assert ("web/models.js", "price", "Number") in got
    assert ("web/models.js", "amt", "parseFloat") in got
    assert ("web/entity.ts", "payoutAmount", "float") in got
    assert ("svc/wallet.go", "Balance", "float64") in got
    assert ("app/Migration.php", "amount", "float") in got
    assert ("db/schema.rb", "total", "float") in got
    assert ("src/Loan.java", "principal", "double") in got
    assert ("db/schema.sql", "amount", "DOUBLE PRECISION") in got
    assert ("db/schema.sql", "cashback", "REAL") in got
    names = {f[1] for f in got}
    assert "nickname" not in names and "amount_kobo" not in names and "ratio" not in names and "limitKobo" not in names
    assert not any(f[0].startswith(("tests/", "node_modules/", "app/migrations/")) for f in got)
    for f in m["findings"]["money_float_fields"]:
        assert set(f) == {"file", "line", "field", "type"} and f["line"] >= 1


def test_security_signals(project):
    f = lof.scan(str(project))["findings"]
    assert f["password_hashing"] == ["bcrypt"] and f["pin_hashing"] == ["bcrypt"]
    assert f["weak_hashes"] == ["md5"]
    assert f["secrets_in_repo"] == 1
    assert f["cookies"] == {"secure": False, "httponly": True, "samesite": "lax"}  # the js cookie is insecure: weakest wins
    assert f["cors_wildcard"] is True and f["rate_limiting"] is True and f["idempotency_keys"] is True
    assert f["mfa"] is True and f["hsts"] is True and f["debug_enabled"] is True and f["logs_pii"] is True
    assert f["sql_string_concat"] == 2  # the python f-string and the js template literal, not the parameterised query
    assert f["tls_min"] == "1.2"
    assert f["csp"] is False and f["field_encryption"] is False and f["audit_log"] is False
    assert "dependency_vulns" not in f  # never guessed


def test_declared_only_known_booleans(project):
    m = lof.scan(str(project))
    assert m["declared"] == {"dpo_appointed": True}


def test_manifest_never_contains_source_or_secrets(project):
    raw = json.dumps(lof.scan(str(project)))
    assert "sk_live_" not in raw and "SELECT" not in raw and "hashpw" not in raw and "request.bvn" not in raw
    assert str(project) not in raw


def test_clean_project_has_no_findings(tmp_path):
    (tmp_path / "main.py").write_text("def add(a: int, b: int) -> int:\n    return a + b\n")
    m = lof.scan(str(tmp_path))
    assert m["findings"]["money_float_fields"] == [] and m["findings"]["secrets_in_repo"] == 0
    assert m["findings"]["debug_enabled"] is False and "declared" not in m and "cookies" not in m["findings"]


def test_scan_rejects_missing_dir(tmp_path):
    with pytest.raises(ValueError):
        lof.scan(str(tmp_path / "nope"))


def test_symlinks_are_not_followed(tmp_path):
    outside = tmp_path / "outside"
    outside.mkdir()
    (outside / "secret.py").write_text("balance: float = 0.0\n")
    proj = tmp_path / "proj"
    proj.mkdir()
    (proj / "link.py").symlink_to(outside / "secret.py")
    (proj / "linkdir").symlink_to(outside, target_is_directory=True)
    assert lof.scan(str(proj))["findings"]["money_float_fields"] == []


# ------------------------------------------------------------------------------------------------ kobo-plan
def test_kobo_plan_postgres(project):
    plan = lof.kobo_plan(str(project), "postgres")
    assert 'ALTER TABLE "wallet" ADD COLUMN "balance_kobo" BIGINT;' in plan
    assert 'UPDATE "wallet" SET "balance_kobo" = ROUND("balance"::numeric * 100)::bigint WHERE "balance" IS NOT NULL AND "balance_kobo" IS NULL;' in plan
    assert 'SELECT COALESCE(SUM("balance_kobo"), 0) = COALESCE(SUM(ROUND("balance"::numeric * 100)), 0) AS sums_match FROM "wallet";' in plan
    assert 'IS DISTINCT FROM ROUND("balance"::numeric * 100)::bigint' in plan
    assert 'ALTER TABLE "ledger_rows" ADD COLUMN "total_amount_kobo" BIGINT;' in plan  # __tablename__
    assert 'ALTER TABLE "transfers" ADD COLUMN "amount_kobo" BIGINT;' in plan  # CREATE TABLE
    assert 'ALTER TABLE "wallets" ADD COLUMN "cashback_kobo" BIGINT;' in plan  # ALTER TABLE
    assert 'ALTER TABLE "payments" ADD COLUMN "amount_kobo" BIGINT;' in plan  # Schema::create
    assert 'ALTER TABLE "invoices" ADD COLUMN "total_kobo" BIGINT;' in plan  # create_table
    assert '-- ALTER TABLE "wallet" DROP COLUMN "balance";' in plan  # contract step stays commented out
    for step in ("1. expand", "2. backfill", "3. verify", "4. switch", "5. contract"):
        assert step in plan


def test_kobo_plan_mysql(project):
    plan = lof.kobo_plan(str(project), "mysql")
    assert "ALTER TABLE `wallet` ADD COLUMN `balance_kobo` BIGINT;" in plan
    assert "ROUND(CAST(`balance` AS DECIMAL(30,6)) * 100, 0)" in plan
    assert "::numeric" not in plan and '"balance"' not in plan
    assert "-- ALTER TABLE `wallet` MODIFY `balance_kobo` BIGINT NOT NULL;" in plan


def test_kobo_plan_skips_unknown_tables_and_bad_dialect():
    plan = lof.render_kobo_plan([{"file": "a.py", "line": 1, "field": "amount", "type": "float", "table": None},
                                 {"file": "b.py", "line": 2, "field": 'x"; DROP TABLE y;--', "type": "float", "table": "t"}], "postgres")
    assert "skipped amount (a.py:1)" in plan and "skipped ? (b.py:2)" in plan and "DROP TABLE" not in plan
    assert "ADD COLUMN" not in plan
    with pytest.raises(ValueError):
        lof.render_kobo_plan([], "oracle")


# ------------------------------------------------------------------------------------------------ cli
def run_local(*argv):
    out, err = io.StringIO(), io.StringIO()
    real = cli.Out

    class O(real):
        def __init__(self, j):
            real.__init__(self, j, out, err)
    cli.Out = O
    try:
        code = cli.main(list(argv))
    finally:
        cli.Out = real
    return code, out.getvalue(), err.getvalue()


@pytest.fixture(autouse=True)
def _env(tmp_path_factory, monkeypatch):
    monkeypatch.delenv("LJ_API_KEY", raising=False)
    monkeypatch.setenv("XDG_CONFIG_HOME", str(tmp_path_factory.mktemp("cfg")))


def test_cli_scan_needs_no_key_and_prints_json(project):
    code, out, err = run_local("lof", "scan", str(project), "--json")
    assert code == 0, err
    m = json.loads(out)
    assert m["schema"] == "lof.manifest/1" and m["findings"]["money_float_fields"]
    code, out, err = run_local("lof", "scan", str(project))
    assert code == 0 and "float money" in out and "never source code" in out


def test_cli_kobo_plan(project):
    code, out, err = run_local("lof", "kobo-plan", str(project), "--dialect", "mysql")
    assert code == 0 and "ADD COLUMN `balance_kobo` BIGINT" in out
    code, out, err = run_local("lof", "kobo-plan", str(project))
    assert code == 0 and 'ADD COLUMN "balance_kobo" BIGINT' in out
    with pytest.raises(SystemExit) as ei:  # argparse rejects an unknown dialect with usage exit 2
        run_local("lof", "kobo-plan", str(project), "--dialect", "oracle")
    assert ei.value.code == 2
    code, out, err = run_local("lof", "scan", str(project / "missing"))
    assert code == 2 and "not a directory" in err


def test_cli_scan_send_posts_manifest_only(project, fake):
    fake.on("POST", "/api/v1/lof/posture", (200, {"run_id": 1, "score": 62, "frameworks": [
        {"id": "MONEY", "name": "Money", "score": 40, "red": 2, "amber": 0, "green": 1}],
        "results": [{"rule_id": "MON-001", "title": "Float money", "status": "red"}]}))
    code, out, err = run_cli(fake, "lof", "scan", str(project), "--send")
    assert code == 0, err
    assert "posture score  62" in out and "RED  MON-001" in out
    call = fake.calls[0]
    assert call["body"]["schema"] == "lof.manifest/1" and call["headers"]["Idempotency-Key"]
    raw = json.dumps(call["body"])
    assert "sk_live_" not in raw and "hashpw" not in raw and "SELECT" not in raw
    assert KEY not in raw


def test_cli_scan_send_without_key_is_usage_error(project):
    code, out, err = run_local("lof", "scan", str(project), "--send")
    assert code == 2 and "no API key" in err


def test_module_entry_point(project, capsys):
    from linearjeph.lof import __main__  # noqa: F401  (importable; main guard keeps it inert)
    assert cli.main(["lof", "kobo-plan", str(project)]) == 0
    assert "kobo" in capsys.readouterr().out
