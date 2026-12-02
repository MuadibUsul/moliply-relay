#!/usr/bin/env python3
"""Daily automated financial reconciliation CLI for MOLIPLY.COM AI Relay.

Usage:
    python scripts/reconcile_daily.py --hours 24
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.database import SessionLocal, init_db
from app.engine.reconcile import run_reconciliation


def main() -> int:
    parser = argparse.ArgumentParser(description="Run MOLIPLY daily financial reconciliation.")
    parser.add_argument("--hours", type=int, default=24, help="Lookback window in hours (default: 24)")
    parser.add_argument("--date", type=str, default="", help="Override report_date (YYYY-MM-DD)")
    parser.add_argument("--threshold", type=float, default=None, help="Override drift threshold pct (default: 5.0)")
    args = parser.parse_args()

    init_db()
    with SessionLocal() as db:
        report = run_reconciliation(
            db,
            window_hours=args.hours,
            report_date=args.date.strip() or None,
            drift_threshold_pct=args.threshold,
            notify_on_anomaly=True,
        )

    print(json.dumps(report, ensure_ascii=False, indent=2))
    return 2 if report["status"] == "ALERT_LOSS" else 0


if __name__ == "__main__":
    raise SystemExit(main())
