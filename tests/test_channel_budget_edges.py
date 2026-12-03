from datetime import datetime
from decimal import Decimal

import pytest
from sqlalchemy import create_engine, select, text
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.database import Base
from app.engine import accounting, router
from app.models import RelayApiKey, RelayChannel, RelayUsageLog


@pytest.fixture
def db(monkeypatch):
    now = datetime(2026, 12, 3, 0, 1)
    monkeypatch.setattr(accounting, "utcnow", lambda: now)
    monkeypatch.setattr(router, "utcnow", lambda: now)
    engine = create_engine("sqlite://")
    Base.metadata.create_all(engine)
    try:
        with Session(engine, autoflush=False, expire_on_commit=False) as session:
            yield session
    finally:
        engine.dispose()


def _channel(db, **attrs):
    channel = RelayChannel(
        name="budget test channel", group_slug="budget-test", protocol="openai",
        base_url="https://budget-test.invalid", **attrs,
    )
    db.add(channel)
    db.commit()
    return channel.id


def _settle(db, key_id, channel_id, request_id, upstream_cost, *, protocol="openai"):
    return accounting.settle_credit(
        db, key_id, actual_cost_usd=Decimal("0.25"), req_id=request_id,
        usage_log=RelayUsageLog(
            request_id=request_id, api_key_id=key_id, channel_id=channel_id,
            model="budget-test-model", protocol=protocol,
            upstream_cost_usd=Decimal(upstream_cost),
        ),
    )


def test_settlement_after_midnight_recovers_the_previous_daily_cap(db):
    key, _ = accounting.issue_relay_key(db, credit_limit_usd=Decimal("5"))
    channel_id = _channel(
        db, status="DAILY_CAP_REACHED", daily_budget_date="2026-12-02",
        daily_budget_usd=Decimal("0.5"), daily_used_usd=Decimal("0.6"),
        used_budget_usd=Decimal("0.6"), last_error="daily_budget_reached:2026-12-02",
    )
    assert accounting.reserve_credit(db, key.id, Decimal("0.25"), req_id="midnight")

    assert _settle(db, key.id, channel_id, "midnight", "0.2")

    channel = db.get(RelayChannel, channel_id, populate_existing=True)
    assert channel.status == "ACTIVE"
    assert channel.last_error == ""
    assert channel.daily_budget_date == "2026-12-03"
    assert channel.daily_used_usd == Decimal("0.2")
    assert channel.used_budget_usd == Decimal("0.8")


def test_total_cap_supersedes_daily_cap_when_inflight_usage_settles(db):
    key, _ = accounting.issue_relay_key(db, credit_limit_usd=Decimal("5"))
    channel_id = _channel(db, daily_budget_usd=Decimal("0.1"), budget_limit_usd=Decimal("0.8"))
    for request_id in ("first", "inflight"):
        assert accounting.reserve_credit(db, key.id, Decimal("0.25"), req_id=request_id)

    assert _settle(db, key.id, channel_id, "first", "0.1")
    channel = db.get(RelayChannel, channel_id, populate_existing=True)
    assert channel.status == "DAILY_CAP_REACHED"

    assert _settle(db, key.id, channel_id, "inflight", "0.7")
    db.refresh(channel)
    assert channel.status == "QUOTA_EXHAUSTED"
    assert channel.used_budget_usd == channel.daily_used_usd == Decimal("0.8")


def test_routing_an_active_channel_does_not_leave_a_sqlite_write_transaction(db):
    channel_id = _channel(db)

    picked = router.select_channel_with_slot(
        db, api_key_id=1, protocol="openai", model="budget-test-model",
        group_slug="budget-test", req_id="read-only-route",
    )

    assert picked is not None
    channel, slot, _ = picked
    try:
        assert channel.id == channel_id
        assert not db.connection().connection.driver_connection.in_transaction
    finally:
        router.release_channel_slot(channel.id, slot)


def test_settlement_rolls_back_channel_spend_on_usage_insert_failure(db):
    key, _ = accounting.issue_relay_key(db, credit_limit_usd=Decimal("5"))
    key_id = key.id
    channel_id = _channel(db, budget_limit_usd=Decimal("0.1"))
    request_id = "atomic-channel-usage"
    assert accounting.reserve_credit(db, key_id, Decimal("0.25"), req_id=request_id)

    with pytest.raises(IntegrityError):
        _settle(db, key_id, channel_id, request_id, "0.1", protocol=None)
    db.rollback()

    channel = db.get(RelayChannel, channel_id, populate_existing=True)
    assert channel.used_budget_usd == channel.daily_used_usd == 0
    assert channel.status == "ACTIVE"
    key = db.get(RelayApiKey, key_id, populate_existing=True)
    assert key.used_usd == 0 and key.reserved_usd == Decimal("0.25")

    assert _settle(db, key_id, channel_id, request_id, "0.1")
    assert not _settle(db, key_id, channel_id, request_id, "0.1")
    usage = db.execute(select(RelayUsageLog).where(RelayUsageLog.request_id == request_id)).scalar_one()
    db.refresh(channel)
    db.refresh(key)
    assert channel.status == "QUOTA_EXHAUSTED"
    assert channel.used_budget_usd == channel.daily_used_usd == usage.upstream_cost_usd == Decimal("0.1")
    assert key.used_usd == usage.cost_usd == Decimal("0.25")
    assert key.reserved_usd == 0


def test_settlement_rolls_back_usage_on_channel_budget_write_failure(db):
    key, _ = accounting.issue_relay_key(db, credit_limit_usd=Decimal("5"))
    key_id = key.id
    channel_id = _channel(db)
    request_id = "failed-channel-budget-write"
    assert accounting.reserve_credit(db, key_id, Decimal("0.25"), req_id=request_id)
    db.execute(text(
        "CREATE TRIGGER reject_channel_budget_update BEFORE UPDATE OF used_budget_usd ON relay_channels "
        "BEGIN SELECT RAISE(ABORT, 'budget update failed'); END"
    ))
    db.commit()

    with pytest.raises(IntegrityError, match="budget update failed"):
        _settle(db, key_id, channel_id, request_id, "0.1")
    db.rollback()

    assert db.scalar(select(RelayUsageLog).where(RelayUsageLog.request_id == request_id)) is None
    key = db.get(RelayApiKey, key_id, populate_existing=True)
    assert key.used_usd == 0 and key.reserved_usd == Decimal("0.25")
