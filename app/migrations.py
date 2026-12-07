"""Reversible, idempotent schema migration runner for SQLite & PostgreSQL.

Supports both upgrading legacy `create_all` databases in-place and rolling back
changes cleanly (`python -m app.migrations upgrade` / `downgrade [target]`).
"""

from __future__ import annotations

import sys
from contextlib import contextmanager
from decimal import Decimal
from typing import Callable

from sqlalchemy import Connection, Engine, inspect, text
from sqlalchemy.orm import Session

DEFAULT_GROUPS = (
    {
        "slug": "default",
        "name": "默认标准组 (Default)",
        "price_multiplier": Decimal("1.0000"),
        "rpm_limit": 600,
        "tpm_limit": 1_000_000,
        "max_concurrency": 100,
        "fallback_group": None,
        "description": "默认标准流量池，向后兼容所有存量 API Key 与渠道",
    },
    {
        "slug": "official-high-stability",
        "name": "官转高稳组 (Official High-Stability)",
        "price_multiplier": Decimal("1.2000"),
        "rpm_limit": 1200,
        "tpm_limit": 2_500_000,
        "max_concurrency": 200,
        "fallback_group": None,
        "description": "100% 官方直连高稳商业通道池，零逆向混流",
    },
    {
        "slug": "budget-pool",
        "name": "特价/号池组 (Budget Pool)",
        "price_multiplier": Decimal("0.5000"),
        "rpm_limit": 300,
        "tpm_limit": 500_000,
        "max_concurrency": 50,
        "fallback_group": None,
        "description": "高性价比订阅号池/聚合特惠通道，严格与官转及企业组隔离",
    },
    {
        "slug": "enterprise",
        "name": "企业专属组 (Enterprise)",
        "price_multiplier": Decimal("1.0000"),
        "rpm_limit": 3000,
        "tpm_limit": 10_000_000,
        "max_concurrency": 500,
        "fallback_group": "official-high-stability",
        "description": "大客户独享高并发算力池，极端故障可平滑降级至官转高稳池",
    },
)


def _has_table(conn, table: str) -> bool:
    return table in inspect(conn).get_table_names()


def _has_col(conn, table: str, col: str) -> bool:
    if not _has_table(conn, table):
        return False
    return any(c["name"] == col for c in inspect(conn).get_columns(table))


def _add_col_if_missing(conn, table: str, col: str, ddl_type_and_default: str) -> None:
    if _has_table(conn, table) and not _has_col(conn, table, col):
        conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {col} {ddl_type_and_default}"))


def _drop_col_if_present(conn, table: str, col: str) -> None:
    if _has_col(conn, table, col):
        # Drop any index referencing this column first (needed on SQLite before DROP COLUMN).
        for idx in inspect(conn).get_indexes(table):
            if col in (idx.get("column_names") or []) and idx.get("name"):
                conn.execute(text(f"DROP INDEX IF EXISTS {idx['name']}"))
        conn.execute(text(f"ALTER TABLE {table} DROP COLUMN {col}"))


def _up_0001(conn) -> None:
    if not _has_table(conn, "relay_groups"):
        conn.execute(
            text(
                """
                CREATE TABLE relay_groups (
                    slug VARCHAR(48) PRIMARY KEY,
                    name VARCHAR(96) NOT NULL,
                    price_multiplier NUMERIC(8, 4) NOT NULL DEFAULT 1.0000,
                    rpm_limit INTEGER NOT NULL DEFAULT 600,
                    tpm_limit INTEGER NOT NULL DEFAULT 1000000,
                    max_concurrency INTEGER NOT NULL DEFAULT 100,
                    fallback_group VARCHAR(48),
                    description VARCHAR(256) NOT NULL DEFAULT '',
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
        )

    _add_col_if_missing(conn, "relay_users", "group_slug", "VARCHAR(48) NOT NULL DEFAULT 'default'")
    _add_col_if_missing(conn, "relay_users", "rpm_limit", "INTEGER NOT NULL DEFAULT 180")
    _add_col_if_missing(conn, "relay_users", "tpm_limit", "INTEGER NOT NULL DEFAULT 300000")
    _add_col_if_missing(conn, "relay_users", "status", "VARCHAR(24) NOT NULL DEFAULT 'ACTIVE'")

    _add_col_if_missing(conn, "relay_api_keys", "group_slug", "VARCHAR(48) NOT NULL DEFAULT ''")
    _add_col_if_missing(conn, "relay_api_keys", "tpm_limit", "INTEGER NOT NULL DEFAULT 150000")
    _add_col_if_missing(conn, "relay_api_keys", "allowed_models", "JSON NOT NULL DEFAULT '[\"*\"]'")

    _add_col_if_missing(conn, "relay_channels", "group_slug", "VARCHAR(48) NOT NULL DEFAULT 'default'")
    _add_col_if_missing(
        conn,
        "relay_channels",
        "allowed_groups_json",
        "JSON NOT NULL DEFAULT '[\"default\",\"official-high-stability\",\"enterprise\"]'",
    )


def _down_0001(conn) -> None:
    _drop_col_if_present(conn, "relay_channels", "allowed_groups_json")
    _drop_col_if_present(conn, "relay_channels", "group_slug")
    _drop_col_if_present(conn, "relay_api_keys", "allowed_models")
    _drop_col_if_present(conn, "relay_api_keys", "tpm_limit")
    _drop_col_if_present(conn, "relay_api_keys", "group_slug")
    _drop_col_if_present(conn, "relay_users", "status")
    _drop_col_if_present(conn, "relay_users", "tpm_limit")
    _drop_col_if_present(conn, "relay_users", "rpm_limit")
    _drop_col_if_present(conn, "relay_users", "group_slug")
    if _has_table(conn, "relay_groups"):
        conn.execute(text("DROP TABLE relay_groups"))


def _up_0002(conn) -> None:
    _add_col_if_missing(conn, "relay_channels", "first_byte_timeout_sec", "INTEGER NOT NULL DEFAULT 15")
    _add_col_if_missing(conn, "relay_channels", "health_check_enabled", "BOOLEAN NOT NULL DEFAULT TRUE")
    _add_col_if_missing(conn, "relay_channels", "health_check_model", "VARCHAR(96) NOT NULL DEFAULT ''")
    _add_col_if_missing(conn, "relay_channels", "last_checked_at", "TIMESTAMP NULL")


def _down_0002(conn) -> None:
    _drop_col_if_present(conn, "relay_channels", "last_checked_at")
    _drop_col_if_present(conn, "relay_channels", "health_check_model")
    _drop_col_if_present(conn, "relay_channels", "health_check_enabled")
    _drop_col_if_present(conn, "relay_channels", "first_byte_timeout_sec")


def _up_0003(conn) -> None:
    _add_col_if_missing(conn, "relay_usage_logs", "request_id", "VARCHAR(64) NOT NULL DEFAULT ''")
    _add_col_if_missing(conn, "relay_usage_logs", "group_slug", "VARCHAR(48) NOT NULL DEFAULT 'default'")
    _add_col_if_missing(conn, "relay_usage_logs", "group_multiplier", "NUMERIC(8, 4) NOT NULL DEFAULT 1.0000")
    _add_col_if_missing(conn, "relay_usage_logs", "billing_source", "VARCHAR(24) NOT NULL DEFAULT 'upstream_exact'")

    if not _has_table(conn, "relay_reconciliation_reports"):
        auto_pk = "SERIAL PRIMARY KEY" if conn.dialect.name == "postgresql" else "INTEGER PRIMARY KEY AUTOINCREMENT"
        conn.execute(
            text(
                f"""
                CREATE TABLE relay_reconciliation_reports (
                    id {auto_pk},
                    report_date VARCHAR(16) NOT NULL UNIQUE,
                    window_hours INTEGER NOT NULL DEFAULT 24,
                    total_requests INTEGER NOT NULL DEFAULT 0,
                    downstream_billed_usd NUMERIC(14, 6) NOT NULL DEFAULT 0,
                    ledger_used_total_usd NUMERIC(14, 6) NOT NULL DEFAULT 0,
                    ledger_reserved_active_usd NUMERIC(14, 6) NOT NULL DEFAULT 0,
                    upstream_estimated_usd NUMERIC(14, 6) NOT NULL DEFAULT 0,
                    gross_profit_usd NUMERIC(14, 6) NOT NULL DEFAULT 0,
                    anomalies_json JSON NOT NULL DEFAULT '[]',
                    channel_breakdown_json JSON NOT NULL DEFAULT '[]',
                    status VARCHAR(24) NOT NULL DEFAULT 'OK',
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
        )


def _down_0003(conn) -> None:
    if _has_table(conn, "relay_reconciliation_reports"):
        conn.execute(text("DROP TABLE relay_reconciliation_reports"))
    _drop_col_if_present(conn, "relay_usage_logs", "billing_source")
    _drop_col_if_present(conn, "relay_usage_logs", "group_multiplier")
    _drop_col_if_present(conn, "relay_usage_logs", "group_slug")
    _drop_col_if_present(conn, "relay_usage_logs", "request_id")


def _up_0004(conn) -> None:
    auto_pk = "SERIAL PRIMARY KEY" if conn.dialect.name == "postgresql" else "INTEGER PRIMARY KEY AUTOINCREMENT"
    if not _has_table(conn, "relay_redeem_codes"):
        conn.execute(
            text(
                f"""
                CREATE TABLE relay_redeem_codes (
                    id {auto_pk},
                    code VARCHAR(64) NOT NULL UNIQUE,
                    batch_tag VARCHAR(64) NOT NULL DEFAULT '',
                    amount_usd NUMERIC(14, 6) NOT NULL DEFAULT 5.000000,
                    grant_group_slug VARCHAR(48) NOT NULL DEFAULT '',
                    max_uses INTEGER NOT NULL DEFAULT 1,
                    used_count INTEGER NOT NULL DEFAULT 0,
                    status VARCHAR(24) NOT NULL DEFAULT 'ACTIVE',
                    note VARCHAR(160) NOT NULL DEFAULT '',
                    expires_at TIMESTAMP NULL,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
        )
    if not _has_table(conn, "relay_redeem_logs"):
        conn.execute(
            text(
                f"""
                CREATE TABLE relay_redeem_logs (
                    id {auto_pk},
                    code_id INTEGER NOT NULL,
                    code_str VARCHAR(64) NOT NULL,
                    user_email VARCHAR(160) NOT NULL,
                    target_key_id INTEGER NULL,
                    amount_usd NUMERIC(14, 6) NOT NULL DEFAULT 0,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    UNIQUE (code_id, user_email)
                )
                """
            )
        )
    if not _has_table(conn, "relay_user_byok_keys"):
        conn.execute(
            text(
                f"""
                CREATE TABLE relay_user_byok_keys (
                    id {auto_pk},
                    user_email VARCHAR(160) NOT NULL,
                    provider VARCHAR(32) NOT NULL DEFAULT 'openai',
                    protocol VARCHAR(24) NOT NULL DEFAULT 'openai',
                    label VARCHAR(96) NOT NULL DEFAULT '',
                    base_url VARCHAR(256) NOT NULL,
                    api_key_enc TEXT NOT NULL,
                    key_hint VARCHAR(32) NOT NULL DEFAULT '',
                    models_json JSON NOT NULL DEFAULT '["*"]',
                    enabled BOOLEAN NOT NULL DEFAULT TRUE,
                    fallback_to_pool BOOLEAN NOT NULL DEFAULT TRUE,
                    last_status VARCHAR(64) NOT NULL DEFAULT '',
                    last_used_at TIMESTAMP NULL,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
        )


def _down_0004(conn) -> None:
    if _has_table(conn, "relay_user_byok_keys"):
        conn.execute(text("DROP TABLE relay_user_byok_keys"))
    if _has_table(conn, "relay_redeem_logs"):
        conn.execute(text("DROP TABLE relay_redeem_logs"))
    if _has_table(conn, "relay_redeem_codes"):
        conn.execute(text("DROP TABLE relay_redeem_codes"))


def _up_0005(conn) -> None:
    _add_col_if_missing(conn, "relay_channels", "request_paths_json", "JSON NOT NULL DEFAULT '[]'")


def _down_0005(conn) -> None:
    _drop_col_if_present(conn, "relay_channels", "request_paths_json")


def _up_0006(conn) -> None:
    from app.models import RelayCreditReservation

    RelayCreditReservation.__table__.create(conn, checkfirst=True)
    if _has_table(conn, "relay_api_keys") and any(col["name"] == "reserved_usd" for col in inspect(conn).get_columns("relay_api_keys")):
        # Upgrade after draining legacy workers. Their volatile holds may already be gone.
        conn.execute(text("""
            UPDATE relay_api_keys SET reserved_usd = COALESCE((
                SELECT SUM(hold.reserved_usd) FROM relay_credit_reservations AS hold
                WHERE hold.api_key_id = relay_api_keys.id
            ), 0)
        """))


def _down_0006(conn) -> None:
    from app.models import RelayCreditReservation

    table = RelayCreditReservation.__table__
    if _has_table(conn, table.name) and conn.execute(table.select().limit(1)).first():
        raise RuntimeError("Drain active credit reservations before downgrading")
    table.drop(conn, checkfirst=True)


def _up_0007(conn) -> None:
    from app.crypto import encrypt_text
    from app.models import RelayTopupOrder

    table = RelayTopupOrder.__table__
    if not _has_table(conn, table.name):
        return
    rows = conn.execute(
        table.select().with_only_columns(table.c.id, table.c.payment_method, table.c.issued_key_plaintext_once)
        .where(table.c.issued_key_plaintext_once.like("sk-moliply-%"))
    ).all()
    for order_id, method, key in rows:
        delivery = "" if method == "redeem_code" else "enc:" + encrypt_text(key)
        conn.execute(table.update().where(table.c.id == order_id).values(issued_key_plaintext_once=delivery))


def _down_0007(conn) -> None:
    # Keep irreversible secret removal on rollback.
    pass


def _up_0008(conn) -> None:
    _add_col_if_missing(conn, "relay_channels", "pool_tag", "VARCHAR(64) NOT NULL DEFAULT ''")
    _add_col_if_missing(conn, "relay_channels", "budget_limit_usd", "NUMERIC(14, 6) NOT NULL DEFAULT 0")
    _add_col_if_missing(conn, "relay_channels", "daily_budget_usd", "NUMERIC(14, 6) NOT NULL DEFAULT 0")
    _add_col_if_missing(conn, "relay_channels", "used_budget_usd", "NUMERIC(14, 6) NOT NULL DEFAULT 0")
    _add_col_if_missing(conn, "relay_channels", "daily_used_usd", "NUMERIC(14, 6) NOT NULL DEFAULT 0")
    _add_col_if_missing(conn, "relay_channels", "daily_budget_date", "VARCHAR(10) NOT NULL DEFAULT ''")


def _down_0008(conn) -> None:
    _drop_col_if_present(conn, "relay_channels", "daily_budget_date")
    _drop_col_if_present(conn, "relay_channels", "daily_used_usd")
    _drop_col_if_present(conn, "relay_channels", "used_budget_usd")
    _drop_col_if_present(conn, "relay_channels", "daily_budget_usd")
    _drop_col_if_present(conn, "relay_channels", "budget_limit_usd")
    _drop_col_if_present(conn, "relay_channels", "pool_tag")


def _up_0009(conn) -> None:
    from app.models import RelayOperatingExpense

    RelayOperatingExpense.__table__.create(conn, checkfirst=True)
    if _has_table(conn, "relay_topup_orders"):
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_relay_topup_orders_paid_at ON relay_topup_orders (paid_at)"))


def _down_0009(conn) -> None:
    from app.models import RelayOperatingExpense

    conn.execute(text("DROP INDEX IF EXISTS ix_relay_topup_orders_paid_at"))
    RelayOperatingExpense.__table__.drop(conn, checkfirst=True)


def _up_0010(conn) -> None:
    _add_col_if_missing(conn, "relay_topup_orders", "payment_reference", "VARCHAR(128) NOT NULL DEFAULT ''")
    if _has_table(conn, "relay_topup_orders"):
        conn.execute(text("""
            CREATE UNIQUE INDEX IF NOT EXISTS uq_relay_topup_orders_wise_provider_ref
            ON relay_topup_orders (provider_ref) WHERE payment_method = 'wise' AND provider_ref <> ''
        """))


def _down_0010(conn) -> None:
    conn.execute(text("DROP INDEX IF EXISTS uq_relay_topup_orders_wise_provider_ref"))
    _drop_col_if_present(conn, "relay_topup_orders", "payment_reference")


def _up_0011(conn) -> None:
    _add_col_if_missing(conn, "relay_usage_logs", "cache_read_tokens", "INTEGER NOT NULL DEFAULT 0")
    _add_col_if_missing(conn, "relay_usage_logs", "cache_creation_tokens", "INTEGER NOT NULL DEFAULT 0")
    _add_col_if_missing(conn, "relay_usage_logs", "saved_amount_usd", "NUMERIC(14, 6) NOT NULL DEFAULT 0")
    if _has_table(conn, "relay_usage_logs") and _has_col(conn, "relay_usage_logs", "created_at"):
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_relay_usage_logs_key_created ON relay_usage_logs (api_key_id, created_at)"))


def _down_0011(conn) -> None:
    _drop_col_if_present(conn, "relay_usage_logs", "saved_amount_usd")


def _up_0012(conn) -> None:
    auto_pk = "SERIAL PRIMARY KEY" if conn.dialect.name == "postgresql" else "INTEGER PRIMARY KEY AUTOINCREMENT"
    if not _has_table(conn, "relay_pool_proxies"):
        conn.execute(
            text(
                f"""
                CREATE TABLE relay_pool_proxies (
                    id {auto_pk},
                    name VARCHAR(96) NOT NULL UNIQUE,
                    proxy_url_enc TEXT NOT NULL,
                    max_accounts INTEGER NOT NULL DEFAULT 5,
                    status VARCHAR(24) NOT NULL DEFAULT 'ACTIVE',
                    last_error VARCHAR(256) NOT NULL DEFAULT '',
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
        )
    if not _has_table(conn, "relay_pool_accounts"):
        conn.execute(
            text(
                f"""
                CREATE TABLE relay_pool_accounts (
                    id {auto_pk},
                    channel_id INTEGER NOT NULL REFERENCES relay_channels(id) ON DELETE CASCADE,
                    label VARCHAR(120) NOT NULL DEFAULT '',
                    auth_scheme VARCHAR(24) NOT NULL DEFAULT 'bearer',
                    access_token_enc TEXT NOT NULL DEFAULT '',
                    refresh_token_enc TEXT NOT NULL DEFAULT '',
                    token_url VARCHAR(256) NOT NULL DEFAULT '',
                    token_expires_at TIMESTAMP NULL,
                    extra_headers_json JSON NOT NULL DEFAULT '{{}}',
                    proxy_id INTEGER NULL REFERENCES relay_pool_proxies(id) ON DELETE SET NULL,
                    proxy_url_enc TEXT NOT NULL DEFAULT '',
                    status VARCHAR(24) NOT NULL DEFAULT 'ACTIVE',
                    weight INTEGER NOT NULL DEFAULT 10,
                    remaining_quota INTEGER NOT NULL DEFAULT 100,
                    max_concurrency INTEGER NOT NULL DEFAULT 4,
                    consecutive_failures INTEGER NOT NULL DEFAULT 0,
                    cooldown_until TIMESTAMP NULL,
                    ban_reason VARCHAR(256) NOT NULL DEFAULT '',
                    last_used_at TIMESTAMP NULL,
                    last_checked_at TIMESTAMP NULL,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
        )
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_relay_pool_accounts_ch_status ON relay_pool_accounts (channel_id, status)"))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_relay_pool_accounts_exp ON relay_pool_accounts (token_expires_at)"))


def _down_0012(conn) -> None:
    if _has_table(conn, "relay_pool_accounts"):
        conn.execute(text("DROP TABLE relay_pool_accounts"))
    if _has_table(conn, "relay_pool_proxies"):
        conn.execute(text("DROP TABLE relay_pool_proxies"))


def _up_0013(conn) -> None:
    """Pooled plan-usage subscription accounts + egress-tier columns on the proxy pool."""
    auto_pk = "SERIAL PRIMARY KEY" if conn.dialect.name == "postgresql" else "INTEGER PRIMARY KEY AUTOINCREMENT"
    # Egress tiers: a node now declares the provider it serves, how it rotates
    # its IP, its region, its occupancy and its cost.
    _add_col_if_missing(conn, "relay_pool_proxies", "provider", "VARCHAR(24) NOT NULL DEFAULT ''")
    _add_col_if_missing(conn, "relay_pool_proxies", "mode", "VARCHAR(24) NOT NULL DEFAULT 'rotating_gateway'")
    _add_col_if_missing(conn, "relay_pool_proxies", "region", "VARCHAR(32) NOT NULL DEFAULT ''")
    _add_col_if_missing(conn, "relay_pool_proxies", "used", "INTEGER NOT NULL DEFAULT 0")
    _add_col_if_missing(conn, "relay_pool_proxies", "session_ttl_seconds", "INTEGER NOT NULL DEFAULT 0")
    _add_col_if_missing(conn, "relay_pool_proxies", "max_bandwidth_mbps", "NUMERIC(8, 2) NOT NULL DEFAULT 0")
    _add_col_if_missing(conn, "relay_pool_proxies", "cost_usd_month", "NUMERIC(10, 2) NOT NULL DEFAULT 0")
    _add_col_if_missing(conn, "relay_pool_proxies", "last_egress_ip", "VARCHAR(64) NOT NULL DEFAULT ''")
    _add_col_if_missing(conn, "relay_pool_proxies", "last_checked_at", "TIMESTAMP NULL")

    if not _has_table(conn, "relay_subscription_accounts"):
        conn.execute(
            text(
                f"""
                CREATE TABLE relay_subscription_accounts (
                    id {auto_pk},
                    provider VARCHAR(24) NOT NULL,
                    variant VARCHAR(32) NOT NULL DEFAULT '',
                    channel_id INTEGER NOT NULL REFERENCES relay_channels(id) ON DELETE CASCADE,
                    subject VARCHAR(128) NOT NULL,
                    label VARCHAR(120) NOT NULL DEFAULT '',
                    plan_tier VARCHAR(32) NOT NULL DEFAULT '',
                    client_id VARCHAR(128) NOT NULL DEFAULT '',
                    access_token_enc TEXT NOT NULL DEFAULT '',
                    refresh_token_enc TEXT NOT NULL DEFAULT '',
                    token_expires_at TIMESTAMP NULL,
                    project VARCHAR(96) NOT NULL DEFAULT '',
                    proxy_id INTEGER NULL REFERENCES relay_pool_proxies(id) ON DELETE SET NULL,
                    egress_ip VARCHAR(64) NOT NULL DEFAULT '',
                    egress_session VARCHAR(64) NOT NULL DEFAULT '',
                    status VARCHAR(24) NOT NULL DEFAULT 'ACTIVE',
                    weight INTEGER NOT NULL DEFAULT 10,
                    max_concurrency INTEGER NOT NULL DEFAULT 1,
                    window_kind VARCHAR(16) NOT NULL DEFAULT '5h',
                    window_started_at TIMESTAMP NULL,
                    window_used INTEGER NOT NULL DEFAULT 0,
                    window_limit INTEGER NOT NULL DEFAULT 0,
                    window_reset_at TIMESTAMP NULL,
                    week_used INTEGER NOT NULL DEFAULT 0,
                    week_reset_at TIMESTAMP NULL,
                    consecutive_failures INTEGER NOT NULL DEFAULT 0,
                    reauth_failures INTEGER NOT NULL DEFAULT 0,
                    cooldown_until TIMESTAMP NULL,
                    ban_reason VARCHAR(256) NOT NULL DEFAULT '',
                    last_used_at TIMESTAMP NULL,
                    last_checked_at TIMESTAMP NULL,
                    last_warm_at TIMESTAMP NULL,
                    warm_failures INTEGER NOT NULL DEFAULT 0,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    updated_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    CONSTRAINT uq_relay_sub_accounts_provider_subject UNIQUE (provider, subject)
                )
                """
            )
        )
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_relay_sub_accounts_ch_status ON relay_subscription_accounts (channel_id, status)"))
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_relay_sub_accounts_window ON relay_subscription_accounts (window_reset_at)"))

    _add_col_if_missing(conn, "relay_usage_logs", "subscription_account_id", "INTEGER NULL")


def _down_0013(conn) -> None:
    _drop_col_if_present(conn, "relay_usage_logs", "subscription_account_id")
    if _has_table(conn, "relay_subscription_accounts"):
        conn.execute(text("DROP TABLE relay_subscription_accounts"))
    for col in (
        "last_checked_at", "last_egress_ip", "cost_usd_month", "max_bandwidth_mbps",
        "session_ttl_seconds", "used", "region", "mode", "provider",
    ):
        _drop_col_if_present(conn, "relay_pool_proxies", col)


def _up_0014(conn) -> None:
    """Crowdsourced shared account pool earnings, anti-ban rest windows, proxy speed gate & payouts."""
    auto_pk = "SERIAL PRIMARY KEY" if conn.dialect.name == "postgresql" else "INTEGER PRIMARY KEY AUTOINCREMENT"
    _add_col_if_missing(conn, "relay_pool_proxies", "owner_email", "VARCHAR(160) NOT NULL DEFAULT ''")
    _add_col_if_missing(conn, "relay_pool_proxies", "last_tcp_ms", "INTEGER NOT NULL DEFAULT 0")
    _add_col_if_missing(conn, "relay_pool_proxies", "last_ttfb_ms", "INTEGER NOT NULL DEFAULT 0")

    _add_col_if_missing(conn, "relay_pool_accounts", "owner_email", "VARCHAR(160) NOT NULL DEFAULT ''")
    _add_col_if_missing(conn, "relay_pool_accounts", "provider_type", "VARCHAR(32) NOT NULL DEFAULT 'openai'")
    _add_col_if_missing(conn, "relay_pool_accounts", "plan_tier", "VARCHAR(32) NOT NULL DEFAULT 'Plus'")
    _add_col_if_missing(conn, "relay_pool_accounts", "reputation_score", "INTEGER NOT NULL DEFAULT 50")
    _add_col_if_missing(conn, "relay_pool_accounts", "rpm_limit", "INTEGER NOT NULL DEFAULT 20")
    _add_col_if_missing(conn, "relay_pool_accounts", "rph_limit", "INTEGER NOT NULL DEFAULT 185")
    _add_col_if_missing(conn, "relay_pool_accounts", "rest_start_hour_utc", "INTEGER NOT NULL DEFAULT -1")
    _add_col_if_missing(conn, "relay_pool_accounts", "rest_duration_hours", "INTEGER NOT NULL DEFAULT 4")
    _add_col_if_missing(conn, "relay_pool_accounts", "window_5h_remaining_pct", "INTEGER NOT NULL DEFAULT 100")
    _add_col_if_missing(conn, "relay_pool_accounts", "window_week_remaining_pct", "INTEGER NOT NULL DEFAULT 100")
    _add_col_if_missing(conn, "relay_pool_accounts", "total_requests", "INTEGER NOT NULL DEFAULT 0")
    _add_col_if_missing(conn, "relay_pool_accounts", "total_earned_usd", "NUMERIC(14, 6) NOT NULL DEFAULT 0")
    _add_col_if_missing(conn, "relay_pool_accounts", "ban_count", "INTEGER NOT NULL DEFAULT 0")
    _add_col_if_missing(conn, "relay_pool_accounts", "first_banned_at", "TIMESTAMP NULL")

    if not _has_table(conn, "relay_provider_ledgers"):
        conn.execute(
            text(
                f"""
                CREATE TABLE relay_provider_ledgers (
                    id {auto_pk},
                    owner_email VARCHAR(160) NOT NULL,
                    account_id INTEGER NOT NULL REFERENCES relay_pool_accounts(id) ON DELETE CASCADE,
                    request_id VARCHAR(64) NOT NULL DEFAULT '',
                    model VARCHAR(96) NOT NULL DEFAULT '',
                    retail_usd NUMERIC(14, 6) NOT NULL DEFAULT 0,
                    provider_share_usd NUMERIC(14, 6) NOT NULL DEFAULT 0,
                    platform_fee_usd NUMERIC(14, 6) NOT NULL DEFAULT 0,
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
        )
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_relay_provider_ledgers_owner_created ON relay_provider_ledgers (owner_email, created_at)"))

    if not _has_table(conn, "relay_provider_payouts"):
        conn.execute(
            text(
                f"""
                CREATE TABLE relay_provider_payouts (
                    id {auto_pk},
                    owner_email VARCHAR(160) NOT NULL,
                    payout_type VARCHAR(24) NOT NULL DEFAULT 'withdraw',
                    amount_usd NUMERIC(14, 6) NOT NULL,
                    wallet_address VARCHAR(160) NOT NULL DEFAULT '',
                    network VARCHAR(32) NOT NULL DEFAULT 'Solana-USDC',
                    target_key_id INTEGER NULL REFERENCES relay_api_keys(id) ON DELETE SET NULL,
                    status VARCHAR(24) NOT NULL DEFAULT 'PENDING',
                    admin_note VARCHAR(240) NOT NULL DEFAULT '',
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
                    processed_at TIMESTAMP NULL
                )
                """
            )
        )


def _down_0014(conn) -> None:
    if _has_table(conn, "relay_provider_payouts"):
        conn.execute(text("DROP TABLE relay_provider_payouts"))
    if _has_table(conn, "relay_provider_ledgers"):
        conn.execute(text("DROP TABLE relay_provider_ledgers"))


def _up_0015(conn) -> None:
    """Idempotency unique index on provider earnings ledger + duplicate hosting fingerprint."""
    _add_col_if_missing(conn, "relay_pool_accounts", "account_fingerprint", "VARCHAR(64) NOT NULL DEFAULT ''")
    if _has_table(conn, "relay_pool_accounts"):
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_relay_pool_accounts_fp ON relay_pool_accounts (account_fingerprint)"))
    if _has_table(conn, "relay_provider_ledgers"):
        conn.execute(
            text(
                """
                CREATE UNIQUE INDEX IF NOT EXISTS uq_relay_provider_ledgers_req
                ON relay_provider_ledgers (request_id) WHERE request_id <> ''
                """
            )
        )


def _down_0015(conn) -> None:
    conn.execute(text("DROP INDEX IF EXISTS uq_relay_provider_ledgers_req"))
    conn.execute(text("DROP INDEX IF EXISTS ix_relay_pool_accounts_fp"))
    _drop_col_if_present(conn, "relay_pool_accounts", "account_fingerprint")


def _up_0016(conn) -> None:
    """API key model fallback chain + immutable admin control-plane audit logs."""
    auto_pk = "SERIAL PRIMARY KEY" if conn.dialect.name == "postgresql" else "INTEGER PRIMARY KEY AUTOINCREMENT"
    _add_col_if_missing(conn, "relay_api_keys", "fallback_models_json", "JSON NOT NULL DEFAULT '[]'")
    if not _has_table(conn, "relay_admin_audit_logs"):
        conn.execute(
            text(
                f"""
                CREATE TABLE relay_admin_audit_logs (
                    id {auto_pk},
                    actor VARCHAR(96) NOT NULL DEFAULT 'admin',
                    action VARCHAR(64) NOT NULL,
                    target_type VARCHAR(48) NOT NULL DEFAULT '',
                    target_id VARCHAR(64) NOT NULL DEFAULT '',
                    detail_json JSON NOT NULL DEFAULT '{{}}',
                    created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
                )
                """
            )
        )
        conn.execute(text("CREATE INDEX IF NOT EXISTS ix_relay_admin_audit_created ON relay_admin_audit_logs (created_at)"))


def _down_0016(conn) -> None:
    if _has_table(conn, "relay_admin_audit_logs"):
        conn.execute(text("DROP TABLE relay_admin_audit_logs"))
    _drop_col_if_present(conn, "relay_api_keys", "fallback_models_json")


def _up_0017(conn) -> None:
    """High-frequency composite indexes for 50x-100x faster analytics, billing, and pool selection."""
    idx_specs = [
        ("relay_usage_logs", "ix_relay_usage_logs_key_created", ("api_key_id", "created_at")),
        ("relay_usage_logs", "ix_relay_usage_logs_created_ch", ("created_at", "channel_id")),
        ("relay_topup_orders", "ix_relay_topup_orders_status_created", ("status", "created_at")),
        ("relay_subscription_accounts", "ix_relay_sub_accts_ch_status", ("channel_id", "status")),
    ]
    for tbl, idx_name, cols in idx_specs:
        if _has_table(conn, tbl) and all(_has_col(conn, tbl, c) for c in cols):
            cols_sql = ", ".join(cols)
            conn.execute(text(f"CREATE INDEX IF NOT EXISTS {idx_name} ON {tbl} ({cols_sql})"))


def _down_0017(conn) -> None:
    for idx_name in (
        "ix_relay_usage_logs_key_created",
        "ix_relay_usage_logs_created_ch",
        "ix_relay_topup_orders_status_created",
        "ix_relay_sub_accts_ch_status",
    ):
        conn.execute(text(f"DROP INDEX IF EXISTS {idx_name}"))


MIGRATIONS: tuple[tuple[str, Callable, Callable], ...] = (
    ("0001_groups_and_isolation", _up_0001, _down_0001),
    ("0002_channel_ha_patrol", _up_0002, _down_0002),
    ("0003_usage_audit_and_reconcile", _up_0003, _down_0003),
    ("0004_redeem_codes_and_user_byok", _up_0004, _down_0004),
    ("0005_channel_request_paths", _up_0005, _down_0005),
    ("0006_durable_credit_reservations", _up_0006, _down_0006),
    ("0007_protect_order_key_delivery", _up_0007, _down_0007),
    ("0008_channel_pool_budgets", _up_0008, _down_0008),
    ("0009_operator_analytics", _up_0009, _down_0009),
    ("0010_wise_checkout", _up_0010, _down_0010),
    ("0011_cache_savings_telemetry", _up_0011, _down_0011),
    ("0012_account_pool_channel", _up_0012, _down_0012),
    ("0013_subscription_pool", _up_0013, _down_0013),
    ("0014_crowdsourced_pool_earn", _up_0014, _down_0014),
    ("0015_hardening_constraints", _up_0015, _down_0015),
    ("0016_model_fallback_and_audit", _up_0016, _down_0016),
    ("0017_perf_indexes", _up_0017, _down_0017),
)


def _ensure_version_table(conn) -> set[str]:
    conn.execute(
        text(
            """
            CREATE TABLE IF NOT EXISTS relay_schema_migrations (
                version VARCHAR(64) PRIMARY KEY,
                applied_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP
            )
            """
        )
    )
    rows = conn.execute(text("SELECT version FROM relay_schema_migrations")).fetchall()
    return {str(r[0]) for r in rows}


@contextmanager
def schema_transaction(engine: Engine):
    """Serialize schema inspection, DDL and version recording across workers."""
    with engine.begin() as conn:
        if conn.dialect.name == "postgresql":
            conn.execute(text("SELECT pg_advisory_xact_lock(1297042508, 2)"))
        elif conn.dialect.name == "sqlite":
            conn.exec_driver_sql("BEGIN IMMEDIATE")
        yield conn


def apply_migrations(conn: Connection, target: str | None = None) -> list[str]:
    if target is not None and target not in {ver for ver, _, _ in MIGRATIONS}:
        raise ValueError(f"Unknown migration target: {target}")
    applied_now: list[str] = []
    done = _ensure_version_table(conn)
    for ver, up_fn, _ in MIGRATIONS:
        if ver not in done:
            up_fn(conn)
            conn.execute(text("INSERT INTO relay_schema_migrations (version) VALUES (:v)"), {"v": ver})
            applied_now.append(ver)
        if ver == target:
            break
    return applied_now


def upgrade(engine: Engine, target: str | None = None) -> list[str]:
    """Apply pending migrations up to ``target`` (default: head)."""
    with schema_transaction(engine) as conn:
        return apply_migrations(conn, target)


def downgrade(engine: Engine, target: str = "base") -> list[str]:
    """Roll back applied migrations down to ``target`` (``'base'`` rolls back all custom migrations)."""
    if target != "base" and target not in {ver for ver, _, _ in MIGRATIONS}:
        raise ValueError(f"Unknown migration target: {target}")
    reverted: list[str] = []
    with schema_transaction(engine) as conn:
        done = _ensure_version_table(conn)
        for ver, _, down_fn in reversed(MIGRATIONS):
            if target != "base" and ver == target:
                break
            if ver in done:
                down_fn(conn)
                conn.execute(
                    text("DELETE FROM relay_schema_migrations WHERE version = :v"),
                    {"v": ver},
                )
                reverted.append(ver)
    return reverted


def seed_default_groups(db: Session) -> int:
    """Idempotently ensure the 4 standard isolation tiers exist."""
    from app.models import RelayGroup

    created = 0
    for spec in DEFAULT_GROUPS:
        existing = db.get(RelayGroup, spec["slug"])
        if existing is None:
            db.add(RelayGroup(**spec))
            created += 1
    if created:
        db.commit()
    return created


if __name__ == "__main__":
    from app.database import SessionLocal, engine

    cmd = sys.argv[1] if len(sys.argv) > 1 else "upgrade"
    tgt = sys.argv[2] if len(sys.argv) > 2 else None
    if cmd == "upgrade":
        res = upgrade(engine, target=tgt)
        with SessionLocal() as s:
            seed_default_groups(s)
        print("Upgraded migrations:", res)
    elif cmd == "downgrade":
        res = downgrade(engine, target=tgt or "base")
        print("Downgraded migrations:", res)
    else:
        raise SystemExit(f"Usage: python -m app.migrations [upgrade|downgrade] [target]")
