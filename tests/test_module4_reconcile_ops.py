"""Module 4 Unit & Integration Tests:
- Daily automated financial reconciliation (detecting negative-margin `ALERT_LOSS` & ledger drift `WARN_DRIFT`)
- Sanitized public read-only health status API (`/v1/status` & `/api/v1/public/status` — zero leaked secrets/URLs)
- Online SQLite hot backup (`backup_to_s3.py`), SHA-256 verification, `PRAGMA integrity_check` restore test, & S3 SigV4 upload
"""

from __future__ import annotations

from decimal import Decimal
import json
from unittest.mock import patch

import httpx
import pytest
from fastapi.testclient import TestClient

from app.config import settings
from app.crypto import encrypt_text
from app.database import SessionLocal, create_engine, init_db
from app.engine import accounting, reconcile, status_api
from app.main import app
from app.migrations import upgrade
from app.models import Base, RelayApiKey, RelayChannel, RelayUsageLog
from scripts import backup_to_s3


@pytest.fixture
def reconciliation_activity() -> None:
    init_db()
    with SessionLocal() as db:
        db.query(RelayUsageLog).delete()
        db.query(RelayApiKey).delete()
        db.query(RelayChannel).delete()

        # Misconfigured channel where upstream cost multiplier (2.0x) exceeds downstream retail (0.5x) -> dark loss!
        ch = RelayChannel(
            name="m4-loss-channel",
            protocol="anthropic",
            auth_type="api_key",
            base_url="https://secret-upstream-do-not-leak.internal/v1",
            api_key_enc=encrypt_text("sk-secret-key-999"),
            cost_multiplier=Decimal("2.0000"),
            status="ACTIVE",
        )
        db.add(ch)
        k_row, _ = accounting.issue_relay_key(db, credit_limit_usd=Decimal("50.0"))
        db.flush()

        # Log billed $0.50 downstream, but upstream cost was $2.00 -> $1.50 loss!
        # Also set key.used_usd = $0.30 (40% drift vs $0.50 log sum!)
        k_row.used_usd = Decimal("0.300000")
        db.add(
            RelayUsageLog(
                request_id="rec-1",
                api_key_id=k_row.id,
                channel_id=ch.id,
                protocol="anthropic",
                model="claude-sonnet-5-5",
                status_code=200,
                input_tokens=50_000,
                output_tokens=10_000,
                cost_usd=Decimal("0.500000"),
                upstream_cost_usd=Decimal("2.000000"),
                ttft_ms=320,
                total_ms=1200,
            )
        )
        db.commit()


def test_reconciliation_detects_negative_margin_and_ledger_drift(reconciliation_activity) -> None:
    with SessionLocal() as db:
        rep = reconcile.run_reconciliation(db, window_hours=24, report_date="2026-12-01", notify_on_anomaly=False)
        assert rep["status"] == "ALERT_LOSS"
        assert rep["gross_profit_usd"] == -1.5
        anomaly_types = {a["type"] for a in rep["anomalies"]}
        assert "NEGATIVE_MARGIN_CHANNEL" in anomaly_types
        assert "LEDGER_USAGE_DRIFT" in anomaly_types


def test_sanitized_public_status_api_exposes_ttft_without_leaking_secrets(reconciliation_activity) -> None:
    status_api.invalidate_status_cache()
    with TestClient(app) as client:
        resp = client.get("/v1/status")
        assert resp.status_code == 200
        body = resp.json()
        assert body["overall_status"] == "operational"
        assert "uptime_24h_pct" in body
        models = {m["model"]: m for m in body["models"]}
        assert "claude-sonnet-5-5" in models
        assert models["claude-sonnet-5-5"]["avg_ttft_ms"] == 320
        assert models["gpt-6.2-astra"]["status"] == "unconfigured"

        # Ensure internal channel names, URLs, keys, and dollar figures NEVER appear in public status
        raw_str = json.dumps(body)
        assert "secret-upstream-do-not-leak" not in raw_str
        assert "m4-loss-channel" not in raw_str
        assert "sk-secret" not in raw_str
        assert "gross_profit" not in raw_str

        # Alias `/api/v1/public/status` returns identical cached structure
        assert client.get("/api/v1/public/status").json() == body


def test_online_sqlite_backup_integrity_restore_and_s3_sigv4_upload(tmp_path, monkeypatch) -> None:
    src_db = tmp_path / "live_prod.sqlite3"
    eng = create_engine(f"sqlite:///{src_db}", future=True)
    Base.metadata.create_all(bind=eng)
    upgrade(eng)
    eng.dispose()

    backup_dir = tmp_path / "backups"
    arch, sha = backup_to_s3.create_online_snapshot(f"sqlite:///{src_db}", backup_dir, tag="20261201T200000Z")
    assert arch.exists() and arch.stat().st_size > 100
    assert sha.exists()

    # Verify restore decompression + SHA-256 + SQLite `PRAGMA integrity_check`
    ver = backup_to_s3.verify_sqlite_restore(arch)
    assert ver["verified"] is True
    assert ver["integrity_check"] == "ok"
    assert "relay_channels" in ver["tables"]

    # Verify S3 / Cloudflare R2 AWS Signature V4 PUT upload
    uploaded_puts: list[tuple[str, dict]] = []

    def mock_put(self, url, content=b"", headers=None, **kwargs):
        uploaded_puts.append((url, dict(headers or {})))
        return httpx.Response(200)

    monkeypatch.setattr(settings, "backup_s3_endpoint", "https://acct123.r2.cloudflarestorage.com")
    monkeypatch.setattr(settings, "backup_s3_bucket", "moliply-dr")
    monkeypatch.setattr(settings, "backup_s3_access_key", "AKIA_TEST")
    monkeypatch.setattr(settings, "backup_s3_secret_key", "SECRET_TEST")

    with patch.object(httpx.Client, "put", new=mock_put):
        s3_uri = backup_to_s3.upload_to_s3(arch)
    assert s3_uri == "s3://moliply-dr/moliply-relay-backups/moliply_relay_20261201T200000Z.sqlite3.gz"
    assert len(uploaded_puts) == 1
    assert "AWS4-HMAC-SHA256 Credential=AKIA_TEST/" in uploaded_puts[0][1]["Authorization"]
