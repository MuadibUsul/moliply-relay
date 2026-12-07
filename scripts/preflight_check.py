#!/usr/bin/env python3
"""Production pre-flight audit & 1-click `.env` cryptographic secret initializer.

Usage:
  1. Auto-create `.env` with strong cryptographic keys (safe: never overwrites existing `.env`):
     python scripts/preflight_check.py --init-env

  2. Print fresh cryptographic secrets to stdout:
     python scripts/preflight_check.py --generate-secrets

  3. Run production readiness audit:
     python scripts/preflight_check.py
"""

from __future__ import annotations

import argparse
import base64
import os
from pathlib import Path
import secrets
import sys

ROOT = Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))


def generate_secrets_bundle() -> dict[str, str]:
    return {
        "SECRET_KEY": secrets.token_urlsafe(48),
        "MASTER_AES_KEY": base64.b64encode(os.urandom(32)).decode("ascii"),
        "ADMIN_PASSWORD": "Moli!" + secrets.token_urlsafe(14),
        "RELAY_INTERNAL_SECRET": secrets.token_urlsafe(36),
    }


def init_env_file(env_path: Path, example_path: Path) -> int:
    if env_path.exists():
        print(f"[SKIP] {env_path} already exists; refusing to overwrite.")
        return 0
    if not example_path.exists():
        print(f"[ERROR] Missing template: {example_path}", file=sys.stderr)
        return 1

    bundle = generate_secrets_bundle()
    raw = example_path.read_text(encoding="utf-8")
    raw = raw.replace("SECRET_KEY=change-me-to-random-64-char-secret", f"SECRET_KEY={bundle['SECRET_KEY']}")
    raw = raw.replace("MASTER_AES_KEY=", f"MASTER_AES_KEY={bundle['MASTER_AES_KEY']}")
    raw = raw.replace("ADMIN_PASSWORD=change-me-strong-password", f"ADMIN_PASSWORD={bundle['ADMIN_PASSWORD']}")
    raw = raw.replace(
        "RELAY_INTERNAL_SECRET=change-me-shared-secret-with-moliply-shop",
        f"RELAY_INTERNAL_SECRET={bundle['RELAY_INTERNAL_SECRET']}",
    )
    try:
        fd = os.open(env_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except FileExistsError:
        print(f"[SKIP] {env_path} already exists")
        return 0
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(raw)
    print(f"[OK] Generated production-hardened {env_path}")
    print("     The administrator credentials are stored in the generated file.")
    return 0


def run_audit() -> int:
    from app.config import get_production_security_warnings, production_secret_errors, settings
    from app.database import SessionLocal, init_db
    from app.models import RelayChannel, RelayGroup, RelayRedeemCode

    errors = production_secret_errors()
    if settings.app_env.strip().lower() == "production" and errors:
        for error in errors:
            print(f"[ERROR] {error}", file=sys.stderr)
        return 1
    init_db()
    warnings = get_production_security_warnings()

    with SessionLocal() as db:
        groups_cnt = db.query(RelayGroup).count()
        active_ch = db.query(RelayChannel).filter(RelayChannel.status == "ACTIVE").count()
        total_ch = db.query(RelayChannel).count()
        active_codes = db.query(RelayRedeemCode).filter(RelayRedeemCode.status == "ACTIVE").count()

    print("=== MOLIPLY.COM Production Pre-Flight Report ===")
    print(f"Environment      : {settings.app_env}")
    print(f"Public Base URL  : {settings.public_base_url}")
    print(f"Database         : {'PostgreSQL' if settings.database_url.startswith('postgres') else 'SQLite WAL'} ({groups_cnt} isolation groups ready)")
    print(f"Upstream Channels: {active_ch} ACTIVE / {total_ch} total")
    print(f"Redeem Codes     : {active_codes} active batches/codes")

    epay_ok = bool(settings.epay_url.strip() and settings.epay_pid.strip() and settings.epay_key.strip())
    stripe_ok = bool(settings.stripe_secret_key.strip() and settings.stripe_webhook_secret.strip())
    usdt_ok = bool(settings.usdt_trc20_address.strip() or settings.usdt_erc20_address.strip())
    print(f"Payment Rails    : Epay(WeChat/Alipay)={'LIVE' if epay_ok else 'OFF'} | Stripe={'LIVE' if stripe_ok else 'OFF'} | USDT={'LIVE' if usdt_ok else 'OFF'} | RedeemCodes=LIVE")

    if warnings:
        print("\n[ACTION NEEDED — Security Secrets]:")
        for w in warnings:
            print(f"  - {w}")
    else:
        print("\n[PASS] All cryptographic security secrets meet production standards.")

    if active_ch == 0:
        print("\n[NEXT STEP]: Log into /admin -> '上游渠道池' and add at least 1 upstream provider API key.")
    return 0


def main() -> int:
    parser = argparse.ArgumentParser(description="MOLIPLY Production Pre-Flight & Secret Generator")
    parser.add_argument("--generate-secrets", action="store_true", help="Print fresh cryptographic secrets")
    parser.add_argument("--init-env", action="store_true", help="Initialize .env from .env.example with strong secrets")
    args = parser.parse_args()

    if args.generate_secrets:
        for k, v in generate_secrets_bundle().items():
            print(f"{k}={v}")
        return 0
    if args.init_env:
        return init_env_file(ROOT / ".env", ROOT / ".env.example")
    return run_audit()


if __name__ == "__main__":
    raise SystemExit(main())
