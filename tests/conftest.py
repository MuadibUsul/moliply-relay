"""Isolate pytest runs into an ephemeral temporary SQLite database so running
tests NEVER mutates or wipes `./data/moliply_relay.sqlite3`."""

from __future__ import annotations

import os
import tempfile
from pathlib import Path

_TMP_DIR = tempfile.mkdtemp(prefix="moliply_relay_test_")
_TEST_DB_PATH = Path(_TMP_DIR) / "test_relay.sqlite3"
os.environ["DATABASE_URL"] = f"sqlite:///{_TEST_DB_PATH.as_posix()}"
os.environ.setdefault("REDIS_URL", "")
