from datetime import datetime, time, timedelta
from decimal import Decimal
from uuid import uuid4

import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, inspect
from sqlalchemy.orm import Session

from app.crypto import create_jwt
from app.database import Base, get_db
from app.engine.accounting import issue_relay_key
from app.main import app
from app.migrations import downgrade, upgrade
from app.models import RelayChannel, RelayTopupOrder, RelayUsageLog, utcnow


PATH = "/api/v1/admin/relay/analytics"


@pytest.fixture
def analytics_db(tmp_path):
    engine = create_engine(f"sqlite:///{(tmp_path / 'analytics.sqlite').as_posix()}")
    Base.metadata.create_all(engine)
    yield engine
    engine.dispose()


@pytest.fixture
def client(analytics_db, monkeypatch):
    def override_db():
        with Session(analytics_db) as db:
            yield db

    monkeypatch.setitem(app.dependency_overrides, get_db, override_db)
    yield TestClient(app)


def _auth(role="admin"):
    token, _ = create_jwt("analytics-test", role=role, ttl_seconds=3600)
    return {"Authorization": f"Bearer {token}"}


def _expense(**overrides):
    return {
        "expense_date": utcnow().date().isoformat(),
        "category": "hosting",
        "description": "July hosting",
        "amount_usd": "3.010001",
        "request_id": str(uuid4()),
        **overrides,
    }


def test_requires_admin_for_analytics_and_expense_writes(client):
    assert client.get(PATH).status_code == 401
    assert client.get(PATH, headers=_auth("user")).status_code == 401
    assert client.post(f"{PATH}/expenses", json=_expense()).status_code == 401
    assert client.post(f"{PATH}/expenses/1/void", headers=_auth("user")).status_code == 401


def test_empty_period_fills_calendar_days_and_leaves_rates_and_net_unknown(client):
    today = utcnow().date()
    for days in (7, 30, 90):
        result = client.get(PATH, headers=_auth(), params={"days": days})
        assert result.status_code == 200, result.text
        assert result.headers["cache-control"] == "private, no-store"
        data = result.json()
        dates = [(today - timedelta(days=offset)).isoformat() for offset in reversed(range(days))]
        assert data["period"] == {"start_date": dates[0], "end_date": dates[-1], "days": days, "timezone": "UTC"}
        assert [row["date"] for row in data["series"]] == dates
        assert data["series"][0] == {
            "date": dates[0], "requests": 0, "usage_charged_usd": 0, "upstream_estimated_usd": 0,
            "gross_profit_estimated_usd": 0, "expense_usd": 0, "topup_cash_in_usd": 0,
        }
        assert data["totals"]["success_rate_pct"] is None
        assert data["totals"]["gross_margin_estimated_pct"] is None
        assert data["totals"]["net_profit_estimated_usd"] is None
        assert data["expenses"] == data["models"] == data["channels"] == []
    assert client.get(PATH, headers=_auth(), params={"days": 8}).status_code == 422


def test_usage_profit_status_and_paid_cash_follow_utc_dates(client, analytics_db):
    today = utcnow().date()
    start = datetime.combine(today - timedelta(days=6), time.min)
    yesterday = datetime.combine(today - timedelta(days=1), time.min)
    day_after = datetime.combine(today + timedelta(days=1), time.min)
    before_start = start - timedelta(microseconds=1)
    with Session(analytics_db) as db:
        key, _ = issue_relay_key(db, credit_limit_usd=Decimal("100"))
        channel = RelayChannel(name="Pool A", protocol="openai", base_url="https://example.invalid")
        db.add(channel)
        db.flush()
        channel_id = channel.id
        for model, date, status, error, charged, upstream, cid in (
            ("retail", start, 200, "", "10.000001", "3.000001", channel_id),
            ("loss", yesterday, 200, "stream_incomplete", "2.000001", "4.000001", channel_id),
            ("loss", yesterday, 200, "client_disconnected", "0.150001", "0.250002", channel_id),
            ("unrouted", yesterday, 503, "upstream_error", "0", "0", None),
            ("older-loss", before_start, 200, "", "0", "12", channel_id),
            ("outside", day_after, 200, "", "100", "0", channel_id),
        ):
            db.add(RelayUsageLog(
                api_key_id=key.id, channel_id=cid, model=model, protocol="openai", status_code=status,
                error_code=error, cost_usd=Decimal(charged), upstream_cost_usd=Decimal(upstream), created_at=date,
            ))
        for order, method, gateway, status, paid, created, amount in (
            ("paid", "stripe_card", "stripe", "PAID", yesterday, before_start, "25.149999"),
            ("redeemed", "redeem_code", "redeem", "PAID", yesterday, yesterday, "90"),
            ("pending", "stripe_card", "stripe", "PENDING", None, yesterday, "70"),
            ("old", "usdt", "manual", "PAID", before_start, before_start, "50"),
        ):
            db.add(RelayTopupOrder(
                order_no=order, user_email="analytics@example.invalid", payment_method=method, gateway_mode=gateway,
                status=status, paid_at=paid, created_at=created, amount_usd=Decimal(amount),
            ))
        db.commit()

    response = client.get(PATH, headers=_auth(), params={"days": 7})
    assert response.status_code == 200, response.text
    data = response.json()
    assert data["totals"] == {
        "requests": 4, "successful_requests": 1, "failed_requests": 2, "success_rate_pct": 33.33,
        "usage_charged_usd": 12.150003, "upstream_estimated_usd": 7.250004,
        "gross_profit_estimated_usd": 4.899999, "gross_margin_estimated_pct": 40.33,
        "topup_cash_in_usd": 25.149999, "paid_orders": 1, "recorded_expenses_usd": 0,
        "expense_count": 0, "net_profit_estimated_usd": None,
    }
    assert data["series"][-2] == {
        "date": yesterday.date().isoformat(), "requests": 3, "usage_charged_usd": 2.150002,
        "upstream_estimated_usd": 4.250003, "gross_profit_estimated_usd": -2.100001,
        "expense_usd": 0, "topup_cash_in_usd": 25.149999,
    }
    assert data["models"][1] == {
        "model": "loss", "requests": 2, "usage_charged_usd": 2.150002,
        "upstream_estimated_usd": 4.250003, "gross_profit_estimated_usd": -2.100001,
    }
    assert data["channels"][0] == {
        "channel_id": channel_id, "name": "Pool A", "requests": 3, "usage_charged_usd": 12.150003,
        "upstream_estimated_usd": 7.250004, "gross_profit_estimated_usd": 4.899999,
    }
    assert data["channels"][1]["channel_id"] is None

    assert client.post(f"{PATH}/expenses", headers=_auth(), json=_expense()).status_code == 201
    data = client.get(PATH, headers=_auth(), params={"days": 7}).json()
    assert data["totals"]["net_profit_estimated_usd"] == 1.889998
    wide_data = client.get(PATH, headers=_auth(), params={"days": 30}).json()
    assert wide_data["totals"]["gross_margin_estimated_pct"] == -58.44
    assert wide_data["totals"]["net_profit_estimated_usd"] == -10.110002


def test_expense_retry_conflict_and_idempotent_void(client):
    headers = _auth()
    expense_payload = _expense()
    create_path = f"{PATH}/expenses"
    created = client.post(create_path, json=expense_payload, headers=headers)
    assert created.status_code == 201, created.text
    expense = created.json()["expense"]
    assert expense == {
        "id": expense["id"], "expense_date": expense_payload["expense_date"], "category": "hosting",
        "description": "July hosting", "amount_usd": 3.010001,
    }
    assert client.post(create_path, json=expense_payload, headers=headers).json()["expense"] == expense
    conflict = client.post(create_path, json={**expense_payload, "amount_usd": "8"}, headers=headers)
    assert conflict.status_code == 409

    other_date = (utcnow().date() - timedelta(days=8)).isoformat()
    assert client.post(create_path, json=_expense(expense_date=other_date), headers=headers).status_code == 201
    data = client.get(PATH, params={"days": 7}, headers=headers).json()
    assert data["totals"]["expense_count"] == 1
    assert data["totals"]["recorded_expenses_usd"] == 3.010001
    assert data["totals"]["net_profit_estimated_usd"] == -3.010001
    assert data["series"][-1]["expense_usd"] == 3.010001
    assert data["expenses"] == [expense]

    void_path = f"{create_path}/{expense['id']}/void"
    assert client.post(void_path, headers=headers).json()["expense"] == expense
    assert client.post(void_path, headers=headers).status_code == 200
    assert client.post(create_path, json=expense_payload, headers=headers).json()["expense"] == expense
    data = client.get(PATH, params={"days": 7}, headers=headers).json()
    assert data["expenses"] == []
    assert data["series"][-1]["expense_usd"] == 0
    assert data["totals"]["net_profit_estimated_usd"] is None


@pytest.mark.parametrize("overrides", [
    {"amount_usd": "0"}, {"amount_usd": "99.0010001"}, {"amount_usd": "100000000"},
    {"category": "unknown"}, {"request_id": "missing"}, {"description": "a" * 241},
    {"expense_date": "2026-02-29"}, {"expense_date": "9999-01-01"}, {"expense_date": 0},
])
def test_expense_rejects_invalid_inputs(client, overrides):
    assert client.post(f"{PATH}/expenses", json=_expense(**overrides), headers=_auth()).status_code == 422


def test_expense_migration_upgrades_previous_head(tmp_path):
    engine = create_engine(f"sqlite:///{(tmp_path / 'old.sqlite').as_posix()}")
    try:
        previous = "0008_channel_pool_budgets"
        Base.metadata.create_all(engine, tables=[table for table in Base.metadata.sorted_tables if table.name != "relay_operating_expenses"])
        upgrade(engine, target=previous)
        assert not inspect(engine).has_table("relay_operating_expenses")
        assert upgrade(engine, target="0009_operator_analytics") == ["0009_operator_analytics"]
        assert inspect(engine).has_table("relay_operating_expenses")
        assert upgrade(engine, target="0009_operator_analytics") == []
        assert downgrade(engine, target=previous) == ["0009_operator_analytics"]
        assert not inspect(engine).has_table("relay_operating_expenses")
    finally:
        engine.dispose()
