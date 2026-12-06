"""Tests for P0/P1 audit hardening: idempotency, duplicate hosting guard, quota header parsing, anti-distillation, margin safety."""

from __future__ import annotations

from decimal import Decimal

from fastapi.testclient import TestClient

from app.crypto import create_jwt, hash_password
from app.database import SessionLocal
from app.engine import account_pool, patrol, risk
from app.main import app
from app.models import RelayModelPrice, RelayPoolAccount, RelayUser


def _user_headers(email: str = "hardening@example.com") -> dict[str, str]:
    with SessionLocal() as db:
        if db.query(RelayUser).filter(RelayUser.email == email).first() is None:
            db.add(RelayUser(email=email, password_hash=hash_password("TestPass123!")))
            db.commit()
    tok, _ = create_jwt(email, role="user")
    return {"Authorization": f"Bearer {tok}"}


def test_duplicate_hosting_guard_and_idempotent_provider_settlement():
    with TestClient(app) as client:
        hdrs = _user_headers("dupguard@example.com")

        # 1. Import token once -> added=1
        r1 = client.post(
            "/api/v1/provider/accounts/import",
            headers=hdrs,
            json={"provider_type": "codex", "lines": ["same@mail.com|sk-dup-1"], "exchange_refresh_token": False},
        )
        assert r1.status_code == 200 and r1.json()["added"] == 1

        # 2. Import same email again -> rejected as duplicate
        r2 = client.post(
            "/api/v1/provider/accounts/import",
            headers=hdrs,
            json={"provider_type": "codex", "lines": ["same@mail.com|sk-dup-2"], "exchange_refresh_token": False},
        )
        assert r2.status_code == 200 and r2.json()["added"] == 0 and len(r2.json()["errors"]) == 1

        # 3. Idempotent provider settlement: calling twice with same request_id credits only once
        with SessionLocal() as db:
            acct = db.query(RelayPoolAccount).filter(RelayPoolAccount.owner_email == "dupguard@example.com").first()
            s1 = account_pool.settle_provider_earning(db, acct.id, request_id="req-idem-1", model="gpt-4o", retail_usd=Decimal("10.00"))
            s2 = account_pool.settle_provider_earning(db, acct.id, request_id="req-idem-1", model="gpt-4o", retail_usd=Decimal("10.00"))
            assert s1 == Decimal("7.000000")
            assert s2 == Decimal("0")

            # 4. Real ratelimit header updates window_5h_remaining_pct dynamically
            account_pool.update_account_window_from_headers(
                db, acct.id, {"anthropic-ratelimit-tokens-remaining": "3000", "anthropic-ratelimit-tokens-limit": "10000"}
            )
            db.refresh(acct)
            assert acct.window_5h_remaining_pct == 30


def test_zero_retention_anti_distillation_guard_and_margin_safety():
    payload = b'{"model":"gpt-4o","messages":[{"role":"user","content":"distill template"}]}'
    for _ in range(3):
        res = risk.check_in_memory_distillation_guard(
            key_id=999, owner_email="bot@example.com", raw_body=payload, model="gpt-4o", threshold_per_min=3,
        )
        assert res.allowed is True
    blocked = risk.check_in_memory_distillation_guard(
        key_id=999, owner_email="bot@example.com", raw_body=payload, model="gpt-4o", threshold_per_min=3,
    )
    assert blocked.allowed is False and blocked.status_code == 429

    with SessionLocal() as db:
        db.merge(RelayModelPrice(
            model_pattern="test-inverted-model",
            protocol="openai",
            input_per_1m=Decimal("1.0"),
            output_per_1m=Decimal("2.0"),
            retail_multiplier=Decimal("0.5000"),
            active=True,
        ))
        db.commit()
        flagged = patrol.check_pricing_margin_safety(db, notify=False)
        assert any(f["model"] == "test-inverted-model" for f in flagged)
