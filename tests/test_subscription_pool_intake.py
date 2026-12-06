"""Intake into the subscription pool: egress claiming, idempotent re-import."""

from __future__ import annotations

import json
from datetime import timedelta

import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.crypto import create_jwt, encrypt_text
from app.database import SessionLocal, init_db
from app.engine import subscription_pool as sp
from app.main import app
from app.models import RelayChannel, RelayGroup, RelayPoolProxy, RelaySubscriptionAccount, utcnow


def _admin() -> dict[str, str]:
    tok, _ = create_jwt("test-admin", role="admin")
    return {"Authorization": f"Bearer {tok}"}


@pytest.fixture(autouse=True)
def _setup(monkeypatch):
    monkeypatch.setitem(settings.__dict__, "subscription_pool_enabled", True)
    monkeypatch.setitem(settings.__dict__, "chromium_placeholder", None) if False else None
    monkeypatch.setitem(settings.__dict__, "chatgpt_subscription_client_id", "oaiapp_intake")
    monkeypatch.setitem(settings.__dict__, "chatgpt_subscription_group_slug", "intake-group")
    monkeypatch.setitem(settings.__dict__, "patrol_enabled", False)
    init_db()
    with SessionLocal() as db:
        db.query(RelaySubscriptionAccount).delete()
        db.query(RelayPoolProxy).delete()
        db.query(RelayChannel).filter_by(group_slug="intake-group").delete()
        db.query(RelayGroup).filter_by(slug="intake-group").delete()
        db.add(RelayGroup(slug="intake-group", name="Intake"))
        db.commit()
    yield
    with SessionLocal() as db:
        db.query(RelaySubscriptionAccount).delete()
        db.query(RelayPoolProxy).delete()
        db.query(RelayChannel).filter_by(group_slug="intake-group").delete()
        db.query(RelayGroup).filter_by(slug="intake-group").delete()
        db.commit()


def _token_response(monkeypatch, subject: str = "codex-subject"):
    async def refresh(*_a, **_kw):
        return {"access_token": "access", "refresh_token": "rotated", "expires_in": 3600}

    async def identity(_provider, _row):
        from app.subscription_routes import _ManualGrant

        return _ManualGrant("access", "rotated", 3600, "", subject)

    monkeypatch.setattr("app.engine.credentials._refresh_chatgpt_subscription", refresh)
    monkeypatch.setattr("app.subscription_routes._import_one", identity)


def test_import_creates_one_pool_channel_and_claims_an_egress(monkeypatch):
    _token_response(monkeypatch)
    with SessionLocal() as db:
        db.add(RelayPoolProxy(name="px-a", proxy_url_enc=encrypt_text("http://127.0.0.1:1"), provider="openai", max_accounts=1))
        db.commit()

    with TestClient(app) as client:
        r = client.post(
            "/api/v1/admin/relay/subscription-pool/openai/import",
            headers=_admin(), json={"lines": ["refresh-1"]},
        )

    assert r.status_code == 200, r.text
    assert r.json()["created_count"] == 1
    with SessionLocal() as db:
        channels = db.query(RelayChannel).filter_by(group_slug="intake-group").all()
        assert len(channels) == 1
        assert channels[0].auth_type == sp.SUBSCRIPTION_POOL_AUTH
        acct = db.query(RelaySubscriptionAccount).one()
        assert acct.proxy_id is not None and acct.channel_id == channels[0].id
        node = db.query(RelayPoolProxy).one()
        assert node.used == 1


def test_import_is_refused_when_the_egress_tier_is_full(monkeypatch):
    _token_response(monkeypatch)
    with TestClient(app) as client:
        r = client.post(
            "/api/v1/admin/relay/subscription-pool/openai/import",
            headers=_admin(), json={"lines": ["refresh-1"]},
        )
    assert r.status_code == 200
    body = r.json()
    assert body["created_count"] == 0
    assert body["failed"][0]["code"].startswith("egress_tier_full")
    assert body["egress_gap"] >= 1


def test_reimporting_the_same_account_does_not_take_a_second_slot(monkeypatch):
    _token_response(monkeypatch, subject="stable-subject")
    with SessionLocal() as db:
        db.add(RelayPoolProxy(name="px-b", proxy_url_enc=encrypt_text("http://127.0.0.1:1"), provider="openai", max_accounts=1))
        db.commit()

    with TestClient(app) as client:
        first = client.post(
            "/api/v1/admin/relay/subscription-pool/openai/import",
            headers=_admin(), json={"lines": ["refresh-1"]},
        )
        second = client.post(
            "/api/v1/admin/relay/subscription-pool/openai/import",
            headers=_admin(), json={"lines": ["refresh-1"]},
        )

    assert first.json()["created_count"] == 1
    assert second.json()["created_count"] == 1
    with SessionLocal() as db:
        assert db.query(RelaySubscriptionAccount).count() == 1
        assert db.query(RelayPoolProxy).one().used == 1
        # The pool channel itself is reused, never duplicated.
        assert db.query(RelayChannel).filter_by(group_slug="intake-group").count() == 1


def test_inline_proxy_becomes_its_own_static_node(monkeypatch):
    _token_response(monkeypatch)
    with TestClient(app) as client:
        r = client.post(
            "/api/v1/admin/relay/subscription-pool/openai/import",
            headers=_admin(), json={"lines": ["refresh-1||socks5://127.0.0.1:1080"]},
        )
    assert r.status_code == 200 and r.json()["created_count"] == 1
    with SessionLocal() as db:
        node = db.query(RelayPoolProxy).one()
        assert node.mode == "static_sticky" and node.used == 1


def test_admin_can_page_inspect_and_retire_an_account():
    with SessionLocal() as db:
        ch = RelayChannel(
            name="pool ch", protocol="openai", auth_type=sp.SUBSCRIPTION_POOL_AUTH,
            group_slug="intake-group", base_url="https://api.openai.com/v1", status="ACTIVE",
        )
        db.add(ch)
        db.commit()
        acct = RelaySubscriptionAccount(
            provider="openai", channel_id=ch.id, subject="s", access_token_enc=encrypt_text("t"),
            token_expires_at=utcnow() + timedelta(hours=1),
        )
        db.add(acct)
        db.commit()
        ch_id, acct_id = ch.id, acct.id

    with TestClient(app) as client:
        listing = client.get(
            f"/api/v1/admin/relay/subscription-pool/{ch_id}/accounts", headers=_admin(),
        )
        assert listing.status_code == 200
        assert listing.json()["accounts"][0]["id"] == acct_id
        assert listing.json()["egress_tier"]["tier"] == "B"

        patched = client.patch(
            f"/api/v1/admin/relay/subscription-pool/accounts/{acct_id}",
            headers=_admin(), json={"window_limit": 12, "status": "ACTIVE"},
        )
        assert patched.status_code == 200 and patched.json()["window_limit"] == 12

        deleted = client.delete(
            f"/api/v1/admin/relay/subscription-pool/accounts/{acct_id}", headers=_admin(),
        )
        assert deleted.status_code == 200


def test_bulk_proxy_intake_reports_per_line_failures():
    with TestClient(app) as client:
        r = client.post(
            "/api/v1/admin/relay/proxy-pool/bulk", headers=_admin(),
            json={
                "provider": "openai",
                "lines": ["http://127.0.0.1:9001|px-1|jp", "not-a-url"],
            },
        )
    body = r.json()
    assert r.status_code == 201
    assert body["created"] == 1
    assert body["failed"] == [{"line": 2, "code": "invalid_url"}]
    with SessionLocal() as db:
        node = db.query(RelayPoolProxy).one()
        assert node.region == "jp"


def test_variant_prefix_is_parsed_and_selects_the_client(monkeypatch):
    from app.engine import subscription_accounts as sa

    provider = sa.PROVIDERS["gemini"]
    row = __import__("app.subscription_routes", fromlist=["x"])._parse_import_line(
        "antigravity@refresh-1|my-project", provider,
    )
    assert row is not None and row.variant == "antigravity" and row.project == "my-project"
    cli = __import__("app.subscription_routes", fromlist=["x"])._parse_import_line("refresh-1", provider)
    assert cli is not None and cli.variant == ""


def test_email_style_token_is_not_mistaken_for_a_variant(monkeypatch):
    from app.engine import subscription_accounts as sa
    from app.subscription_routes import _parse_import_line

    row = _parse_import_line("someone@example.com", sa.PROVIDERS["openai"])
    assert row is not None and row.variant == "" and row.refresh_token == "someone@example.com"


def test_antigravity_import_uses_its_own_client_id_and_tier(monkeypatch):
    _token_response(monkeypatch, subject="ag-subject")
    monkeypatch.setitem(settings.__dict__, "antigravity_subscription_client_id", "antigravity-client")
    monkeypatch.setitem(settings.__dict__, "gemini_subscription_group_slug", "intake-group")

    async def ag_identity(_provider, _row):
        from app.subscription_routes import _ManualGrant

        return _ManualGrant("access", "rotated", 3600, "", "ag-subject", "")

    monkeypatch.setattr("app.subscription_routes._import_one", ag_identity)
    with SessionLocal() as db:
        db.add(RelayPoolProxy(
            name="gem-px", proxy_url_enc=encrypt_text("http://127.0.0.1:3"),
            provider="gemini", max_accounts=3,
        ))
        db.commit()
    with TestClient(app) as client:
        r = client.post(
            "/api/v1/admin/relay/subscription-pool/gemini/import",
            headers=_admin(), json={"lines": ["antigravity@refresh-1"]},
        )
    assert r.status_code == 200, r.text
    with SessionLocal() as db:
        acct = db.query(RelaySubscriptionAccount).one()
        assert acct.variant == "antigravity"
        assert acct.client_id == "antigravity-client"
