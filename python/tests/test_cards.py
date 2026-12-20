import json

import pytest

from linearjeph import ApiError, ApprovalPending, approval_pending
from test_products import KEY, fake, lj, run_cli  # noqa: F401  (fixtures)

CARD = {"id": 7, "label": "Team", "number_masked": "LJ •••• •••• •••• 6610", "last4": "6610",
        "exp": "05/31", "status": "active", "balance": "42.00", "currency": "USD", "monthly_spent": "5.00", "monthly_limit": None}


def test_list_accepts_both_shapes(fake, lj):
    fake.on("GET", "/api/v1/cards", (200, [CARD]))
    assert lj.cards.list() == {"results": [CARD]}
    fake.on("GET", "/api/v1/cards", (200, {"results": [CARD]}))
    assert lj.cards.list()["results"][0]["id"] == 7
    assert fake.calls[0]["auth"] == "Bearer " + KEY


def test_get_and_transactions_query(fake, lj):
    fake.on("GET", "/api/v1/cards/7", (200, CARD))
    fake.on("GET", "/api/v1/cards/7/transactions", (200, {"results": [{"id": 1, "amount": "-3.00"}]}))
    assert lj.cards.get(7)["last4"] == "6610"
    assert lj.cards.transactions(7, limit=5, offset=10)["results"][0]["id"] == 1
    assert fake.calls[1]["path"] == "/api/v1/cards/7/transactions?limit=5&offset=10"
    with pytest.raises(ValueError):
        lj.cards.get("../x")


def test_no_write_methods():
    from linearjeph.products import _Cards
    for name in ("create", "fund", "close", "reveal", "topup", "regenerate_ljv", "freeze", "claim", "members"):
        assert not hasattr(_Cards, name)


def test_error_shape(fake, lj):
    fake.on("GET", "/api/v1/cards", (403, {"error": {"code": "scope_denied", "message": "Key lacks scope cards."}}))
    with pytest.raises(ApiError) as ei:
        lj.cards.list()
    assert ei.value.status == 403 and ei.value.code == "scope_denied"


def test_pay_sends_ljcard_fields(fake, lj):
    fake.on("POST", "/api/v1/market/order", (201, {"id": 9, "status": "paid"}))
    res = lj.cards.pay("market/order", {"sku": "x"}, card_id=7)
    assert res == {"id": 9, "status": "paid"}
    assert fake.calls[0]["body"] == {"sku": "x", "pay_with": "ljcard", "ljcard_id": 7}


def test_pay_202_is_approval_pending(fake, lj):
    fake.on("POST", "/api/v1/market/order", (202, {"status": "approval_pending", "approval": 31}))
    res = lj.cards.pay("market/order", {"sku": "x"}, card_id=7)
    assert isinstance(res, ApprovalPending) and res.approval == 31 and res.status == "approval_pending"
    assert approval_pending({"status": "paid"}) is None and approval_pending(res) is res


def test_cli_list_show_transactions(fake):
    fake.on("GET", "/api/v1/cards", (200, {"results": [CARD]}))
    fake.on("GET", "/api/v1/cards/7", (200, CARD))
    fake.on("GET", "/api/v1/cards/7/transactions", (200, {"results": [{"id": 1, "created_at": "t", "kind": "charge", "amount": "-3.00"}]}))
    code, out, _ = run_cli(fake, "card", "list")
    assert code == 0 and "6610" in out and "42.00 USD" in out
    code, out, _ = run_cli(fake, "card", "show", "7")
    assert code == 0 and "balance" in out and "42.00" in out
    code, out, _ = run_cli(fake, "--json", "card", "transactions", "7", "--limit", "2")
    assert code == 0 and json.loads(out)["results"][0]["kind"] == "charge"
    assert fake.calls[-1]["path"].endswith("transactions?limit=2")


def test_cli_bad_id_and_scope_error(fake):
    code, _, err = run_cli(fake, "card", "show", "a/b")
    assert code == 2 and "card id" in err
    fake.on("GET", "/api/v1/cards", (403, {"error": {"code": "scope_denied", "message": "no"}}))
    code, _, err = run_cli(fake, "card", "list")
    assert code == 2 and "scope_denied" in err
