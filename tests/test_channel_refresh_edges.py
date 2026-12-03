import asyncio
import json
from datetime import timedelta
from types import SimpleNamespace

import httpx
import pytest

from app.crypto import encrypt_text
from app.database import SessionLocal, init_db
from app.engine import credentials, state_store as state_module
from app.models import RelayChannel, utcnow


@pytest.fixture
def oauth_channel():
    init_db()
    with SessionLocal() as db:
        channel = RelayChannel(
            name="Refresh regression test",
            protocol="openai",
            auth_type="oauth_token",
            base_url="https://upstream.invalid",
            credentials_enc=encrypt_text(json.dumps({
                "access_token": "cached-token",
                "refresh_token": "refresh-token",
                "token_url": "https://token.invalid/oauth",
            })),
            token_expires_at=utcnow() + timedelta(hours=1),
            status="ACTIVE",
        )
        db.add(channel)
        db.commit()
        channel_id = channel.id
        try:
            yield db, channel
        finally:
            db.rollback()
            db.query(RelayChannel).filter_by(id=channel_id).delete(synchronize_session=False)
            db.commit()


@pytest.fixture
def token_endpoint(monkeypatch):
    calls = []

    async def post(_client, url, data):
        calls.append((url, data))
        return httpx.Response(200, json={"access_token": "new-token", "expires_in": 3600})

    monkeypatch.setattr(httpx.AsyncClient, "post", post)
    return calls


def _redis_down(*_args, **_kwargs):
    raise OSError("mocked Redis failure")


@pytest.mark.parametrize("client", [None, SimpleNamespace(set=_redis_down)], ids=["connect", "set"])
def test_configured_redis_cannot_fall_back_to_local_refresh_lock(monkeypatch, client):
    store = state_module.StateStore()
    monkeypatch.setattr(state_module.settings, "redis_url", "redis://configured.invalid")
    monkeypatch.setattr(store, "_client", lambda: client)

    with pytest.raises(RuntimeError, match="Redis"):
        store.try_acquire_lock("oauth_refresh:1", "owner")


def test_held_peer_lease_prevents_refresh(monkeypatch, oauth_channel, token_endpoint):
    db, channel = oauth_channel
    channel.token_expires_at = utcnow() - timedelta(seconds=1)
    db.commit()
    store = state_module.StateStore()
    assert store.try_acquire_lock(f"oauth_refresh:{channel.id}", "peer")
    monkeypatch.setattr(credentials, "state_store", store)

    async def immediate_sleep(_delay):
        return None

    monkeypatch.setattr(credentials.asyncio, "sleep", immediate_sleep)

    with pytest.raises(credentials.CredentialError, match="refresh.*progress"):
        asyncio.run(credentials.resolve_channel_credential(db, channel))
    assert not token_endpoint
    db.refresh(channel)
    assert channel.status == "ACTIVE"


def test_forced_refresh_replaces_rejected_unexpired_token(oauth_channel, token_endpoint):
    db, channel = oauth_channel
    result = asyncio.run(credentials.resolve_channel_credential(db, channel, force_refresh=True))

    assert result.secret == "new-token"
    assert len(token_endpoint) == 1


def test_forced_refresh_reuses_token_already_replaced_by_peer(oauth_channel, token_endpoint):
    db, channel = oauth_channel
    result = asyncio.run(credentials.resolve_channel_credential(
        db, channel, force_refresh=True, rejected_token="previously-rejected-token",
    ))

    assert result.secret == "cached-token"
    assert not token_endpoint


def test_expired_refresh_owner_cannot_write_tokens(monkeypatch, oauth_channel):
    db, channel = oauth_channel
    channel.token_expires_at = utcnow() - timedelta(seconds=1)
    db.commit()
    store = state_module.StateStore()
    ticks = 10.0
    monkeypatch.setattr(credentials, "state_store", store)
    monkeypatch.setattr(state_module, "time", SimpleNamespace(monotonic=lambda: ticks))

    async def expire_lease(_client, _url, data):
        nonlocal ticks
        ticks += 30
        assert store.try_acquire_lock(f"oauth_refresh:{channel.id}", "peer")
        return httpx.Response(200, json={"access_token": "stale-response", "expires_in": 3600})

    monkeypatch.setattr(httpx.AsyncClient, "post", expire_lease)
    with pytest.raises(credentials.CredentialError, match="refresh.*lease"):
        asyncio.run(credentials.resolve_channel_credential(db, channel))
    db.refresh(channel)
    assert channel.token_expires_at < utcnow()
    assert channel.status == "ACTIVE"
    assert not store.try_acquire_lock(f"oauth_refresh:{channel.id}", "third-worker")


def test_workers_share_one_rotating_refresh_exchange(monkeypatch, oauth_channel):
    db, channel = oauth_channel
    channel_id = channel.id
    calls = 0
    monkeypatch.setattr(credentials, "state_store", state_module.StateStore())
    monkeypatch.setattr(credentials, "_lock_for_channel", lambda _: asyncio.Lock())

    async def run_concurrent_workers():
        exchange_started = asyncio.Event()
        finish_exchange = asyncio.Event()

        async def exchange(_client, _url, data):
            nonlocal calls
            calls += 1
            assert data["refresh_token"] == "refresh-token"
            exchange_started.set()
            await finish_exchange.wait()
            return httpx.Response(200, json={
                "access_token": "new-token", "refresh_token": "rotated-refresh-token", "expires_in": 60,
            })

        async def worker():
            with SessionLocal() as worker_db:
                return await credentials.resolve_channel_credential(
                    worker_db, worker_db.get(RelayChannel, channel_id),
                    force_refresh=True, rejected_token="cached-token",
                )

        monkeypatch.setattr(httpx.AsyncClient, "post", exchange)
        first = asyncio.create_task(worker())
        await asyncio.wait_for(exchange_started.wait(), timeout=2)
        second = asyncio.create_task(worker())
        await asyncio.sleep(0)
        finish_exchange.set()
        return await asyncio.gather(first, second)

    resolved = asyncio.run(run_concurrent_workers())
    assert [credential.secret for credential in resolved] == ["new-token", "new-token"]
    assert calls == 1
    db.refresh(channel)
    assert credentials._decrypt_json(channel.credentials_enc)["refresh_token"] == "rotated-refresh-token"


def test_refresh_does_not_reenable_operator_disabled_channel(monkeypatch, oauth_channel):
    db, channel = oauth_channel

    async def disable_during_exchange(_client, _url, data):
        with SessionLocal() as operator_db:
            edited = operator_db.get(RelayChannel, channel.id)
            edited.status = "DISABLED"
            edited.last_error = "disabled by operator"
            operator_db.commit()
        return httpx.Response(200, json={"access_token": "new-token", "expires_in": 3600})

    monkeypatch.setattr(httpx.AsyncClient, "post", disable_during_exchange)
    result = asyncio.run(credentials.resolve_channel_credential(db, channel, force_refresh=True))
    assert result.secret == "new-token"
    db.refresh(channel)
    assert channel.status == "DISABLED"
    assert channel.last_error == "disabled by operator"


def test_deleted_channel_during_refresh_returns_temporary_error(oauth_channel):
    db, channel = oauth_channel
    with SessionLocal() as operator_db:
        operator_db.query(RelayChannel).filter_by(id=channel.id).delete()
        operator_db.commit()

    with pytest.raises(credentials.CredentialRefreshUnavailable):
        asyncio.run(credentials.resolve_channel_credential(db, channel, force_refresh=True))
