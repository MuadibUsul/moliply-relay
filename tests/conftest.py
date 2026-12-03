"""Isolate pytest runs into an ephemeral temporary SQLite database so running
tests NEVER mutates or wipes `./data/moliply_relay.sqlite3`."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

_TMP_DIR = tempfile.mkdtemp(prefix="moliply_relay_test_")
_TEST_DB_PATH = Path(_TMP_DIR) / "test_relay.sqlite3"
os.environ["APP_ENV"] = "test"
os.environ["DATABASE_URL"] = f"sqlite:///{_TEST_DB_PATH.as_posix()}"
os.environ["REDIS_URL"] = ""
os.environ["SECRET_KEY"] = "test-gateway-signing-key-local-only"
os.environ["MASTER_AES_KEY"] = ""
os.environ["RELAY_INTERNAL_SECRET"] = "test-gateway-bridge-secret-local-only"
os.environ["ADMIN_USERNAME"] = "test-admin"
os.environ["ADMIN_PASSWORD"] = "test-gateway-admin-local-only"
for _alert_var in (
    "ALERT_WECOM_WEBHOOK_URL",
    "ALERT_FEISHU_WEBHOOK_URL",
    "ALERT_SLACK_WEBHOOK_URL",
    "ALERT_WEBHOOK_URL",
    "ALERT_TELEGRAM_BOT_TOKEN",
):
    os.environ[_alert_var] = ""
os.environ["EMAIL_VERIFY_REQUIRED"] = "false"

import pytest  # noqa: E402


@pytest.fixture(autouse=True)
def _reset_in_memory_rate_limits():
    from app.engine import accounting

    accounting.reset_runtime_state()
    yield
    accounting.reset_runtime_state()
