from __future__ import annotations

from collections.abc import Iterator
from decimal import Decimal
from types import SimpleNamespace

import pytest
from fastapi.testclient import TestClient
from redis.exceptions import ConnectionError as RedisConnectionError
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.orm import Session

from app.config import settings
from app.database import Base, get_db
from app.engine import accounting, pricing, status_api
from app.engine.state_store import state_store
from app.main import app
from app.migrations import upgrade
from app.models import RelayChannel, RelayGroup, RelayModelPrice, RelayUsageLog


@pytest.fixture
def status_db(tmp_path) -> Iterator[Session]:
    engine = create_engine(f"sqlite:///{tmp_path / 'status.sqlite3'}")
    Base.metadata.create_all(engine)
    status_api.invalidate_status_cache()
    pricing.invalidate_price_cache()
    with Session(engine) as db:
        yield db
    status_api.invalidate_status_cache()
    pricing.invalidate_price_cache()
    engine.dispose()


@pytest.fixture
def status_client(status_db) -> Iterator[TestClient]:
    def override_db() -> Iterator[Session]:
        with Session(status_db.get_bind()) as db:
            yield db

    app.dependency_overrides[get_db] = override_db
    try:
        yield TestClient(app)
    finally:
        app.dependency_overrides.pop(get_db)


def test_status_requires_a_public_model_and_generation_path(status_client, status_db) -> None:
    status_db.add_all([
        RelayChannel(name="private", protocol="openai", group_slug="enterprise", models_json=["grok-*"], base_url="https://private.example"),
        RelayChannel(name="unrelated", protocol="openai", models_json=["gpt-6.2-*"], base_url="https://unrelated.example"),
        RelayChannel(name="wrong-path", protocol="openai", models_json=["deepseek-*"], request_paths_json=["/v1/embeddings"], base_url="https://embeddings.example"),
    ])
    status_db.commit()

    response = status_client.get("/v1/status")
    assert response.status_code == 200
    result = response.json()
    models = {m["model"]: m for m in result["models"]}
    assert models["grok-4.7"]["status"] == "unconfigured"
    assert models["deepseek-v4-pro"]["status"] == "unconfigured"
    assert models["gpt-6.2-astra"]["status"] == "no_data"
    assert models["gpt-6.2-astra"]["availability_24h_pct"] is None
    assert result["overall_status"] == "no_data"
    assert result["uptime_24h_pct"] is None
    assert result["protocols"] == {"anthropic": "unconfigured", "openai": "no_data", "gemini": "unconfigured"}


def test_status_includes_default_fallback_and_public_custom_model(status_client, status_db) -> None:
    status_db.add_all([
        RelayGroup(slug="default", name="Default", fallback_group="pool"),
        RelayModelPrice(model_pattern="published-custom-model", protocol="gemini"),
        RelayChannel(name="fallback-pool", protocol="gemini", group_slug="pool", models_json=["published-custom-model", "internal-only-model"], request_paths_json=["/v1beta/models/published-custom-model:streamGenerateContent"], base_url="https://internal.example"),
    ])
    status_db.commit()

    response = status_client.get("/api/v1/public/status")
    assert response.status_code == 200
    models = {m["model"]: m for m in response.json()["models"]}
    assert models["published-custom-model"]["status"] == "no_data"
    assert "internal-only-model" not in models
    assert "fallback-pool" not in response.text
    assert "internal.example" not in response.text


def test_status_uses_public_pool_outcomes_and_success_latency(status_client, status_db) -> None:
    channel = RelayChannel(name="public-pool", protocol="openai", models_json=["gpt-6.2-astra"], base_url="https://public.example")
    wrong_path = RelayChannel(
        name="unrelated-endpoint", protocol="openai", models_json=["gpt-6.2-astra"],
        request_paths_json=["/v1/embeddings"], base_url="https://embeddings.example",
    )
    status_db.add_all([channel, wrong_path])
    key, _ = accounting.issue_relay_key(status_db, credit_limit_usd=Decimal("10"))
    status_db.flush()
    outcomes = [
        {"status_code": 200, "ttft_ms": 320},
        {"status_code": 400, "ttft_ms": 10},
        {"status_code": 429},
        {"status_code": 503, "channel_id": None, "error_code": "upstream_error"},
        {"status_code": 200, "is_stream": True, "error_code": "stream_error", "ttft_ms": 20},
        {"status_code": 200, "is_stream": True, "billing_source": "stream_abort_estimated", "ttft_ms": 30},
        {"status_code": 200, "group_slug": "tenant-private"},
        {"status_code": 200, "channel_id": None, "billing_source": "user_byok"},
        {"status_code": 200, "channel_id": wrong_path.id},
        {"status_code": 200, "protocol": "anthropic"},
    ]
    for overrides in outcomes:
        values = {"api_key_id": key.id, "channel_id": channel.id, "model": "gpt-6.2-astra", "protocol": "openai"}
        status_db.add(RelayUsageLog(**(values | overrides)))
    status_db.commit()

    response = status_client.get("/v1/status")
    assert response.status_code == 200
    result = response.json()
    model = next(m for m in result["models"] if m["model"] == "gpt-6.2-astra")
    assert model["requests_24h"] == 6
    assert model["availability_24h_pct"] == 16.67
    assert model["avg_ttft_ms"] == model["p95_ttft_ms"] == 320
    assert model["status"] == result["protocols"]["openai"] == result["overall_status"] == "outage"


def test_liveness_is_independent_of_readiness_and_migrations(status_client, status_db, monkeypatch) -> None:
    monkeypatch.setattr(settings, "redis_url", "")
    assert status_client.get("/healthz").status_code == 200
    assert status_client.get("/readyz").status_code == 503
    assert not inspect(status_db.get_bind()).has_table("relay_schema_migrations")

    upgrade(status_db.get_bind())
    response = status_client.get("/readyz")
    assert response.status_code == 200
    assert response.json()["ok"] is True

    status_db.execute(text("DELETE FROM relay_schema_migrations WHERE version = '0001_groups_and_isolation'"))
    status_db.commit()
    assert status_client.get("/readyz").status_code == 503
    assert status_client.get("/healthz").status_code == 200


def test_liveness_survives_database_connection_failure(status_client, tmp_path, monkeypatch) -> None:
    engine = create_engine(f"sqlite:///{tmp_path / 'missing' / 'status.sqlite3'}")

    def unavailable_db() -> Iterator[Session]:
        with Session(engine) as db:
            yield db

    monkeypatch.setitem(app.dependency_overrides, get_db, unavailable_db)
    assert status_client.get("/healthz").status_code == 200
    response = status_client.get("/readyz")
    assert response.status_code == 503
    assert response.json()["checks"]["database"] == "unavailable"
    engine.dispose()


def test_readiness_pings_configured_redis(status_client, status_db, monkeypatch) -> None:
    upgrade(status_db.get_bind())
    monkeypatch.setattr(settings, "redis_url", "redis://health-token@redis.invalid/0")
    monkeypatch.setattr(state_store, "_client", lambda: SimpleNamespace(ping=lambda: True))
    assert status_client.get("/readyz").status_code == 200

    def unavailable() -> bool:
        raise RedisConnectionError("redis://health-token@redis.invalid/0")

    monkeypatch.setattr(state_store, "_client", lambda: SimpleNamespace(ping=unavailable))
    response = status_client.get("/readyz")
    assert response.status_code == 503
    assert "health-token" not in response.text
