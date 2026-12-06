"""SQLAlchemy models for MOLIPLY.COM standalone AI Relay."""

from __future__ import annotations

from datetime import date, datetime, timezone
from decimal import Decimal

from sqlalchemy import JSON, Boolean, Date, DateTime, ForeignKey, Index, Integer, Numeric, String, Text, UniqueConstraint, text
from sqlalchemy.orm import Mapped, mapped_column

from app.database import Base


def utcnow() -> datetime:
    return datetime.now(timezone.utc).replace(tzinfo=None)


class RelayGroup(Base):
    """Channel & customer isolation tier (e.g. default, official-high-stability, budget-pool, enterprise)."""

    __tablename__ = "relay_groups"

    slug: Mapped[str] = mapped_column(String(48), primary_key=True)
    name: Mapped[str] = mapped_column(String(96), nullable=False)
    price_multiplier: Mapped[Decimal] = mapped_column(Numeric(8, 4), nullable=False, default=Decimal("1.0000"))
    rpm_limit: Mapped[int] = mapped_column(Integer, nullable=False, default=600)
    tpm_limit: Mapped[int] = mapped_column(Integer, nullable=False, default=1_000_000)
    max_concurrency: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    fallback_group: Mapped[str | None] = mapped_column(String(48), nullable=True, default=None)
    description: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class RelayUser(Base):
    __tablename__ = "relay_users"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    email: Mapped[str] = mapped_column(String(160), nullable=False, unique=True, index=True)
    password_hash: Mapped[str] = mapped_column(String(256), nullable=False)
    oauth_provider: Mapped[str] = mapped_column(String(24), nullable=False, default="")
    group_slug: Mapped[str] = mapped_column(String(48), nullable=False, default="default", index=True)
    rpm_limit: Mapped[int] = mapped_column(Integer, nullable=False, default=180)
    tpm_limit: Mapped[int] = mapped_column(Integer, nullable=False, default=300_000)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="ACTIVE")
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class RelayChannel(Base):
    __tablename__ = "relay_channels"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(96), nullable=False, unique=True)
    protocol: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    auth_type: Mapped[str] = mapped_column(String(24), nullable=False, default="api_key")
    base_url: Mapped[str] = mapped_column(String(256), nullable=False)
    api_key_enc: Mapped[str] = mapped_column(Text, nullable=False, default="")
    credentials_enc: Mapped[str] = mapped_column(Text, nullable=False, default="")
    proxy_url_enc: Mapped[str] = mapped_column(Text, nullable=False, default="")
    models_json: Mapped[list] = mapped_column(JSON, nullable=False, default=lambda: ["*"])
    model_map_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    request_paths_json: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    group_slug: Mapped[str] = mapped_column(String(48), nullable=False, default="default", index=True)
    allowed_groups_json: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    weight: Mapped[int] = mapped_column(Integer, nullable=False, default=10)
    priority: Mapped[int] = mapped_column(Integer, nullable=False, default=10)
    max_concurrency: Mapped[int] = mapped_column(Integer, nullable=False, default=10)
    rpm_limit: Mapped[int] = mapped_column(Integer, nullable=False, default=120)
    sticky_ttl_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=300)
    first_byte_timeout_sec: Mapped[int] = mapped_column(Integer, nullable=False, default=15)
    cost_multiplier: Mapped[Decimal] = mapped_column(Numeric(8, 4), nullable=False, default=Decimal("1.0000"))
    pool_tag: Mapped[str] = mapped_column(String(64), nullable=False, default="", index=True)
    budget_limit_usd: Mapped[Decimal] = mapped_column(Numeric(14, 6), nullable=False, default=Decimal("0"))
    daily_budget_usd: Mapped[Decimal] = mapped_column(Numeric(14, 6), nullable=False, default=Decimal("0"))
    used_budget_usd: Mapped[Decimal] = mapped_column(Numeric(14, 6), nullable=False, default=Decimal("0"))
    daily_used_usd: Mapped[Decimal] = mapped_column(Numeric(14, 6), nullable=False, default=Decimal("0"))
    daily_budget_date: Mapped[str] = mapped_column(String(10), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="ACTIVE", index=True)
    consecutive_failures: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    cooldown_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    token_expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    health_check_enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    health_check_model: Mapped[str] = mapped_column(String(96), nullable=False, default="")
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_error: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, onupdate=utcnow)


class RelayApiKey(Base):
    __tablename__ = "relay_api_keys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    key_prefix: Mapped[str] = mapped_column(String(32), nullable=False)
    key_hash: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    label: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    owner_email: Mapped[str] = mapped_column(String(160), nullable=False, default="", index=True)
    order_no: Mapped[str] = mapped_column(String(64), nullable=False, default="", index=True)
    group_slug: Mapped[str] = mapped_column(String(48), nullable=False, default="", index=True)
    credit_limit_usd: Mapped[Decimal] = mapped_column(Numeric(14, 6), nullable=False, default=Decimal("0"))
    used_usd: Mapped[Decimal] = mapped_column(Numeric(14, 6), nullable=False, default=Decimal("0"))
    reserved_usd: Mapped[Decimal] = mapped_column(Numeric(14, 6), nullable=False, default=Decimal("0"))
    rpm_limit: Mapped[int] = mapped_column(Integer, nullable=False, default=60)
    tpm_limit: Mapped[int] = mapped_column(Integer, nullable=False, default=150_000)
    allowed_protocols: Mapped[list] = mapped_column(JSON, nullable=False, default=lambda: ["anthropic", "openai", "gemini"])
    allowed_models: Mapped[list] = mapped_column(JSON, nullable=False, default=lambda: ["*"])
    fallback_models_json: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="ACTIVE", index=True)
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class RelayModelPrice(Base):
    __tablename__ = "relay_model_prices"

    model_pattern: Mapped[str] = mapped_column(String(96), primary_key=True)
    protocol: Mapped[str] = mapped_column(String(24), nullable=False, default="anthropic")
    input_per_1m: Mapped[Decimal] = mapped_column(Numeric(10, 4), nullable=False, default=Decimal("3.0000"))
    output_per_1m: Mapped[Decimal] = mapped_column(Numeric(10, 4), nullable=False, default=Decimal("15.0000"))
    cache_write_per_1m: Mapped[Decimal] = mapped_column(Numeric(10, 4), nullable=False, default=Decimal("3.7500"))
    cache_read_per_1m: Mapped[Decimal] = mapped_column(Numeric(10, 4), nullable=False, default=Decimal("0.3000"))
    retail_multiplier: Mapped[Decimal] = mapped_column(Numeric(8, 4), nullable=False, default=Decimal("1.0000"))
    active: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)


class RelayCreditReservation(Base):
    __tablename__ = "relay_credit_reservations"

    request_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    api_key_id: Mapped[int] = mapped_column(Integer, ForeignKey("relay_api_keys.id"), nullable=False)
    reserved_usd: Mapped[Decimal] = mapped_column(Numeric(14, 6), nullable=False)
    expires_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, index=True)


class RelayUsageLog(Base):
    __tablename__ = "relay_usage_logs"
    __table_args__ = (Index("ix_relay_usage_logs_key_created", "api_key_id", "created_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    request_id: Mapped[str] = mapped_column(String(64), nullable=False, default="", index=True)
    api_key_id: Mapped[int] = mapped_column(Integer, ForeignKey("relay_api_keys.id"), nullable=False, index=True)
    channel_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("relay_channels.id"), nullable=True, index=True)
    # Plain integer (no FK): usage logs are append-only and SQLite cannot drop
    # a column that an inline foreign key still references.
    subscription_account_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)
    group_slug: Mapped[str] = mapped_column(String(48), nullable=False, default="default", index=True)
    protocol: Mapped[str] = mapped_column(String(24), nullable=False)
    model: Mapped[str] = mapped_column(String(96), nullable=False, index=True)
    is_stream: Mapped[bool] = mapped_column(Boolean, nullable=False, default=False)
    status_code: Mapped[int] = mapped_column(Integer, nullable=False, default=200)
    input_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    output_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    cache_creation_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    cache_read_tokens: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    cost_usd: Mapped[Decimal] = mapped_column(Numeric(14, 6), nullable=False, default=Decimal("0"))
    upstream_cost_usd: Mapped[Decimal] = mapped_column(Numeric(14, 6), nullable=False, default=Decimal("0"))
    saved_amount_usd: Mapped[Decimal] = mapped_column(Numeric(14, 6), nullable=False, default=Decimal("0"))
    group_multiplier: Mapped[Decimal] = mapped_column(Numeric(8, 4), nullable=False, default=Decimal("1.0000"))
    billing_source: Mapped[str] = mapped_column(String(24), nullable=False, default="upstream_exact")
    ttft_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    error_code: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, index=True)


class RelayReconciliationReport(Base):
    """Daily automated financial reconciliation snapshot."""

    __tablename__ = "relay_reconciliation_reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    report_date: Mapped[str] = mapped_column(String(16), nullable=False, unique=True, index=True)
    window_hours: Mapped[int] = mapped_column(Integer, nullable=False, default=24)
    total_requests: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    downstream_billed_usd: Mapped[Decimal] = mapped_column(Numeric(14, 6), nullable=False, default=Decimal("0"))
    ledger_used_total_usd: Mapped[Decimal] = mapped_column(Numeric(14, 6), nullable=False, default=Decimal("0"))
    ledger_reserved_active_usd: Mapped[Decimal] = mapped_column(Numeric(14, 6), nullable=False, default=Decimal("0"))
    upstream_estimated_usd: Mapped[Decimal] = mapped_column(Numeric(14, 6), nullable=False, default=Decimal("0"))
    gross_profit_usd: Mapped[Decimal] = mapped_column(Numeric(14, 6), nullable=False, default=Decimal("0"))
    anomalies_json: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    channel_breakdown_json: Mapped[list] = mapped_column(JSON, nullable=False, default=list)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="OK")
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class RelaySetting(Base):
    __tablename__ = "relay_settings"

    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value_enc: Mapped[str] = mapped_column(Text, nullable=False, default="")
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, onupdate=utcnow)


class RelayTopupOrder(Base):
    __tablename__ = "relay_topup_orders"
    __table_args__ = (
        Index(
            "uq_relay_topup_orders_wise_provider_ref", "provider_ref", unique=True,
            sqlite_where=text("payment_method = 'wise' AND provider_ref <> ''"),
            postgresql_where=text("payment_method = 'wise' AND provider_ref <> ''"),
        ),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    order_no: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    user_email: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    target_key_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("relay_api_keys.id"), nullable=True)
    amount_usd: Mapped[Decimal] = mapped_column(Numeric(14, 6), nullable=False)
    amount_cny: Mapped[Decimal] = mapped_column(Numeric(14, 2), nullable=False, default=Decimal("0.00"))
    currency: Mapped[str] = mapped_column(String(12), nullable=False, default="USD")
    payment_method: Mapped[str] = mapped_column(String(32), nullable=False, index=True)
    gateway_mode: Mapped[str] = mapped_column(String(24), nullable=False, default="manual")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="PENDING", index=True)
    provider_ref: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    payment_reference: Mapped[str] = mapped_column(String(128), nullable=False, default="", server_default="")
    checkout_url: Mapped[str] = mapped_column(Text, nullable=False, default="")
    qr_data: Mapped[str] = mapped_column(Text, nullable=False, default="")
    issued_key_prefix: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    issued_key_plaintext_once: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    paid_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, index=True)


class RelayOperatingExpense(Base):
    __tablename__ = "relay_operating_expenses"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    request_id: Mapped[str] = mapped_column(String(36), nullable=False, unique=True)
    expense_date: Mapped[date] = mapped_column(Date, nullable=False, index=True)
    amount_usd: Mapped[Decimal] = mapped_column(Numeric(14, 6), nullable=False)
    category: Mapped[str] = mapped_column(String(16), nullable=False)
    description: Mapped[str] = mapped_column(String(240), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    voided_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class RelayRedeemCode(Base):
    """Prepaid gift cards & multi-use promotional campaign codes (1 redemption per user)."""

    __tablename__ = "relay_redeem_codes"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    code: Mapped[str] = mapped_column(String(64), nullable=False, unique=True, index=True)
    batch_tag: Mapped[str] = mapped_column(String(64), nullable=False, default="", index=True)
    amount_usd: Mapped[Decimal] = mapped_column(Numeric(14, 6), nullable=False, default=Decimal("5.000000"))
    grant_group_slug: Mapped[str] = mapped_column(String(48), nullable=False, default="")
    max_uses: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    used_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="ACTIVE", index=True)
    note: Mapped[str] = mapped_column(String(160), nullable=False, default="")
    expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class RelayRedeemLog(Base):
    """Audit trail preventing duplicate per-user redemptions on campaign codes."""

    __tablename__ = "relay_redeem_logs"
    __table_args__ = (UniqueConstraint("code_id", "user_email", name="uq_redeem_code_user"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    code_id: Mapped[int] = mapped_column(Integer, ForeignKey("relay_redeem_codes.id"), nullable=False, index=True)
    code_str: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    user_email: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    target_key_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("relay_api_keys.id"), nullable=True)
    amount_usd: Mapped[Decimal] = mapped_column(Numeric(14, 6), nullable=False)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class RelayUserByokKey(Base):
    """Customer-owned encrypted upstream API keys (Bring Your Own Key)."""

    __tablename__ = "relay_user_byok_keys"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    user_email: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    provider: Mapped[str] = mapped_column(String(32), nullable=False, default="openai")
    protocol: Mapped[str] = mapped_column(String(24), nullable=False, default="openai", index=True)
    label: Mapped[str] = mapped_column(String(96), nullable=False, default="")
    base_url: Mapped[str] = mapped_column(String(256), nullable=False)
    api_key_enc: Mapped[str] = mapped_column(Text, nullable=False)
    key_hint: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    models_json: Mapped[list] = mapped_column(JSON, nullable=False, default=lambda: ["*"])
    enabled: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    fallback_to_pool: Mapped[bool] = mapped_column(Boolean, nullable=False, default=True)
    last_status: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)


class RelayPoolProxy(Base):
    """Isolated egress proxy node (HTTP/HTTPS/SOCKS5) shared at a fixed 1:N ratio by pool accounts."""

    __tablename__ = "relay_pool_proxies"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    name: Mapped[str] = mapped_column(String(96), nullable=False, unique=True)
    owner_email: Mapped[str] = mapped_column(String(160), nullable=False, default="", index=True)
    proxy_url_enc: Mapped[str] = mapped_column(Text, nullable=False)
    max_accounts: Mapped[int] = mapped_column(Integer, nullable=False, default=5)
    last_tcp_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    last_ttfb_ms: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="ACTIVE", index=True)
    last_error: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    # Subscription egress tiers: provider the node serves, how it rotates its IP,
    # its region, how many accounts currently hold it, and what it costs.
    provider: Mapped[str] = mapped_column(String(24), nullable=False, default="", index=True)
    mode: Mapped[str] = mapped_column(String(24), nullable=False, default="rotating_gateway")
    region: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    used: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    session_ttl_seconds: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    max_bandwidth_mbps: Mapped[Decimal] = mapped_column(Numeric(8, 2), nullable=False, default=Decimal("0"))
    cost_usd_month: Mapped[Decimal] = mapped_column(Numeric(10, 2), nullable=False, default=Decimal("0"))
    last_egress_ip: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, onupdate=utcnow)


class RelayPoolAccount(Base):
    """Upstream account/token mounted inside an `account_pool` RelayChannel.

    State machine: ACTIVE -> COOLDOWN (429/timeout) / REFRESHING (token expiry) / BANNED (401/403) / DISABLED.
    """

    __tablename__ = "relay_pool_accounts"
    __table_args__ = (Index("ix_relay_pool_accounts_ch_status", "channel_id", "status"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    channel_id: Mapped[int] = mapped_column(Integer, ForeignKey("relay_channels.id", ondelete="CASCADE"), nullable=False, index=True)
    owner_email: Mapped[str] = mapped_column(String(160), nullable=False, default="", index=True)
    provider_type: Mapped[str] = mapped_column(String(32), nullable=False, default="openai", index=True)
    plan_tier: Mapped[str] = mapped_column(String(32), nullable=False, default="Plus")
    account_fingerprint: Mapped[str] = mapped_column(String(64), nullable=False, default="", index=True)
    label: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    auth_scheme: Mapped[str] = mapped_column(String(24), nullable=False, default="bearer")
    access_token_enc: Mapped[str] = mapped_column(Text, nullable=False, default="")
    refresh_token_enc: Mapped[str] = mapped_column(Text, nullable=False, default="")
    token_url: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    token_expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    extra_headers_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    proxy_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("relay_pool_proxies.id", ondelete="SET NULL"), nullable=True, index=True)
    proxy_url_enc: Mapped[str] = mapped_column(Text, nullable=False, default="")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="ACTIVE", index=True)
    weight: Mapped[int] = mapped_column(Integer, nullable=False, default=10)
    remaining_quota: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    max_concurrency: Mapped[int] = mapped_column(Integer, nullable=False, default=4)
    reputation_score: Mapped[int] = mapped_column(Integer, nullable=False, default=50)
    rpm_limit: Mapped[int] = mapped_column(Integer, nullable=False, default=20)
    rph_limit: Mapped[int] = mapped_column(Integer, nullable=False, default=185)
    rest_start_hour_utc: Mapped[int] = mapped_column(Integer, nullable=False, default=-1)
    rest_duration_hours: Mapped[int] = mapped_column(Integer, nullable=False, default=4)
    window_5h_remaining_pct: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    window_week_remaining_pct: Mapped[int] = mapped_column(Integer, nullable=False, default=100)
    total_requests: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    total_earned_usd: Mapped[Decimal] = mapped_column(Numeric(14, 6), nullable=False, default=Decimal("0"))
    ban_count: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    first_banned_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    consecutive_failures: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    cooldown_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    ban_reason: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, onupdate=utcnow)


class RelayProviderLedger(Base):
    """Immutable per-request revenue split ledger for user-hosted shared pool accounts."""

    __tablename__ = "relay_provider_ledgers"
    __table_args__ = (Index("ix_relay_provider_ledgers_owner_created", "owner_email", "created_at"),)

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    owner_email: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    account_id: Mapped[int] = mapped_column(Integer, ForeignKey("relay_pool_accounts.id", ondelete="CASCADE"), nullable=False, index=True)
    request_id: Mapped[str] = mapped_column(String(64), nullable=False, default="", index=True)
    model: Mapped[str] = mapped_column(String(96), nullable=False, default="")
    retail_usd: Mapped[Decimal] = mapped_column(Numeric(14, 6), nullable=False, default=Decimal("0"))
    provider_share_usd: Mapped[Decimal] = mapped_column(Numeric(14, 6), nullable=False, default=Decimal("0"))
    platform_fee_usd: Mapped[Decimal] = mapped_column(Numeric(14, 6), nullable=False, default=Decimal("0"))
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, index=True)


class RelayProviderPayout(Base):
    """Provider earnings credit-transfer or external withdrawal request."""

    __tablename__ = "relay_provider_payouts"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    owner_email: Mapped[str] = mapped_column(String(160), nullable=False, index=True)
    payout_type: Mapped[str] = mapped_column(String(24), nullable=False, default="withdraw")
    amount_usd: Mapped[Decimal] = mapped_column(Numeric(14, 6), nullable=False)
    wallet_address: Mapped[str] = mapped_column(String(160), nullable=False, default="")
    network: Mapped[str] = mapped_column(String(32), nullable=False, default="Solana-USDC")
    target_key_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("relay_api_keys.id", ondelete="SET NULL"), nullable=True)
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="PENDING", index=True)
    admin_note: Mapped[str] = mapped_column(String(240), nullable=False, default="")
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, index=True)
    processed_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)


class RelayAdminAuditLog(Base):
    """Immutable audit trail for sensitive admin control-plane actions."""

    __tablename__ = "relay_admin_audit_logs"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    actor: Mapped[str] = mapped_column(String(96), nullable=False, default="admin", index=True)
    action: Mapped[str] = mapped_column(String(64), nullable=False, index=True)
    target_type: Mapped[str] = mapped_column(String(48), nullable=False, default="")
    target_id: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    detail_json: Mapped[dict] = mapped_column(JSON, nullable=False, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, index=True)


class RelaySubscriptionAccount(Base):
    """A pooled plan-usage account (Codex / Claude Code / Antigravity).

    Unlike `RelayPoolAccount` (bare commercial tokens), a plan account carries a
    vendor OAuth grant, an optional Code Assist project, a pinned residential
    egress and a usage window. It is leased by `app.engine.subscription_pool`.

    State machine: ACTIVE -> COOLDOWN (window exhausted / transient) / REAUTH
    (grant rejected) / BANNED (consecutive reauth failures) / DISABLED.
    """

    __tablename__ = "relay_subscription_accounts"
    __table_args__ = (
        Index("ix_relay_sub_accounts_ch_status", "channel_id", "status"),
        UniqueConstraint("provider", "subject", name="uq_relay_sub_accounts_provider_subject"),
    )

    id: Mapped[int] = mapped_column(Integer, primary_key=True, autoincrement=True)
    provider: Mapped[str] = mapped_column(String(24), nullable=False, index=True)
    # cli | antigravity | codex — picks client id, UA and onboarding shape.
    variant: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    channel_id: Mapped[int] = mapped_column(Integer, ForeignKey("relay_channels.id", ondelete="CASCADE"), nullable=False, index=True)
    subject: Mapped[str] = mapped_column(String(128), nullable=False)
    label: Mapped[str] = mapped_column(String(120), nullable=False, default="")
    plan_tier: Mapped[str] = mapped_column(String(32), nullable=False, default="")
    client_id: Mapped[str] = mapped_column(String(128), nullable=False, default="")
    access_token_enc: Mapped[str] = mapped_column(Text, nullable=False, default="")
    refresh_token_enc: Mapped[str] = mapped_column(Text, nullable=False, default="")
    token_expires_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    project: Mapped[str] = mapped_column(String(96), nullable=False, default="")
    proxy_id: Mapped[int | None] = mapped_column(Integer, ForeignKey("relay_pool_proxies.id", ondelete="SET NULL"), nullable=True, index=True)
    egress_ip: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    # Session-sticky gateway identity; empty for a dedicated static address.
    egress_session: Mapped[str] = mapped_column(String(64), nullable=False, default="")
    status: Mapped[str] = mapped_column(String(24), nullable=False, default="ACTIVE", index=True)
    weight: Mapped[int] = mapped_column(Integer, nullable=False, default=10)
    max_concurrency: Mapped[int] = mapped_column(Integer, nullable=False, default=1)
    window_kind: Mapped[str] = mapped_column(String(16), nullable=False, default="5h")
    window_started_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    window_used: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    window_limit: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    window_reset_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    week_used: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    week_reset_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    consecutive_failures: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    reauth_failures: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    cooldown_until: Mapped[datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    ban_reason: Mapped[str] = mapped_column(String(256), nullable=False, default="")
    last_used_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_checked_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    last_warm_at: Mapped[datetime | None] = mapped_column(DateTime, nullable=True)
    warm_failures: Mapped[int] = mapped_column(Integer, nullable=False, default=0)
    created_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow)
    updated_at: Mapped[datetime] = mapped_column(DateTime, nullable=False, default=utcnow, onupdate=utcnow)

