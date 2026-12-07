"""Environment configuration for MOLIPLY.COM standalone AI Relay."""

from __future__ import annotations

import base64
import os
from pathlib import Path

from pydantic import Field
from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore", hide_input_in_errors=True)

    app_env: str = "development"
    public_base_url: str = "https://moliply.com"
    store_url: str = "https://moliply.shop"

    database_url: str = Field(default="sqlite:///./data/moliply_relay.sqlite3", repr=False)
    db_pool_size: int = 40
    db_max_overflow: int = 80
    db_pool_recycle_sec: int = 1800
    redis_url: str = Field(default="", repr=False)
    redis_key_prefix: str = "moli"

    secret_key: str = Field(default="dev-moliply-relay-secret-change-in-production", repr=False)
    master_aes_key: str = Field(default="", repr=False)
    admin_username: str = "admin"
    admin_password: str = Field(default="admin123456", repr=False)
    relay_internal_secret: str = Field(default="dev-internal-bridge-secret", repr=False)

    google_oauth_client_id: str = ""
    google_oauth_client_secret: str = Field(default="", repr=False)
    github_oauth_client_id: str = ""
    github_oauth_client_secret: str = Field(default="", repr=False)

    chatgpt_subscription_client_id: str = ""
    chatgpt_subscription_client_secret: str = Field(default="", repr=False)
    chatgpt_subscription_token_auth_method: str = "none"
    chatgpt_subscription_group_slug: str = "owner-subscriptions"

    # Claude / Gemini plan usage is bound through the vendor CLI OAuth clients.
    # The client ids are public installed-app defaults and can be overridden.
    anthropic_subscription_client_id: str = "9d1c250a-e61b-44d9-88ed-5944d1962f5e"
    anthropic_subscription_group_slug: str = "owner-subscriptions"
    gemini_subscription_client_id: str = (
        "681255809395-oo8ft2oprdrnp9e3aqf6av3hmdib135j"
        ".apps.googleusercontent.com"
    )
    gemini_subscription_client_secret: str = Field(
        default="GOCSPX-" "4uHgMPm-1o7Sk-geV6Cu5clXFsxl", repr=False,
    )
    gemini_subscription_group_slug: str = "owner-subscriptions"

    # Subscription plan-usage pool (pooled Codex / Claude Code / Antigravity accounts).
    # Disabled by default: the single-account `*_subscription` channels keep working.
    subscription_pool_enabled: bool = False
    pool_max_account_tries: int = 3
    pool_account_max_concurrency: int = 1
    pool_window_default_seconds: int = 18_000
    pool_week_window_seconds: int = 604_800
    pool_egress_dedup: bool = True
    proxy_idle_reclaim_days: int = 21
    proxy_pool_max_accounts_default: int = 1
    proxy_pool_egress_verify_url: str = "https://api.ipify.org?format=json"
    warm_enabled: bool = False
    warm_interval_seconds: int = 21_600
    warm_concurrency: int = 5
    antigravity_subscription_client_id: str = ""
    antigravity_subscription_client_secret: str = Field(default="", repr=False)
    antigravity_subscription_group_slug: str = "owner-subscriptions"

    # Email Verification & Password Reset (Gmail SMTP `smtp.gmail.com:587` default)
    smtp_host: str = "smtp.gmail.com"
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = Field(default="", repr=False)
    smtp_from_email: str = ""
    smtp_from_name: str = "MOLIPLY AI Gateway"
    email_verify_required: bool = False

    # Multi-channel Ops Alerts (Telegram / Feishu / WeCom / Slack / Generic Webhook)
    alert_telegram_bot_token: str = Field(default="", repr=False)
    alert_telegram_chat_id: str = ""
    alert_webhook_url: str = Field(default="", repr=False)
    alert_feishu_webhook_url: str = Field(default="", repr=False)
    alert_wecom_webhook_url: str = Field(default="", repr=False)
    alert_slack_webhook_url: str = Field(default="", repr=False)

    # Module 1: HA Routing, Circuit Breaker & Active Patrol
    circuit_failure_threshold: int = 3
    circuit_cooldown_seconds: int = 60
    sticky_session_ttl_seconds: int = 600
    sticky_memory_max_entries: int = 10000
    upstream_connect_timeout: float = 10.0
    upstream_read_idle_timeout: float = 240.0
    upstream_write_timeout: float = 30.0
    upstream_pool_timeout: float = 10.0
    sse_keepalive_interval: float = 15.0
    pre_ttfb_max_retries: int = 2
    default_first_byte_timeout_sec: float = 15.0
    stream_read_timeout_sec: float = 300.0
    patrol_enabled: bool = True
    patrol_interval_seconds: int = 120
    patrol_concurrency: int = 12
    # Every candidate costs a watermark read, so large pools are sampled down to
    # this many (0 = unbounded). The best priority tier and the caller's pinned
    # channel are always retained.
    selection_candidate_limit: int = 200

    # Module 3: Risk Control, Spend Anomaly Thresholds & Anti-Abuse
    anomaly_spend_5m_usd: float = 5.0
    anomaly_spend_1h_usd: float = 20.0
    anomaly_auto_freeze_enabled: bool = False
    auth_ip_rpm_limit: int = 20
    disposable_domains_extra: str = ""
    turnstile_site_key: str = ""
    turnstile_secret_key: str = Field(default="", repr=False)

    # Module 4: Daily Reconciliation & Offsite S3/R2 Backup
    reconcile_enabled: bool = True
    reconcile_drift_threshold_pct: float = 5.0
    backup_s3_endpoint: str = ""
    backup_s3_bucket: str = ""
    backup_s3_access_key: str = Field(default="", repr=False)
    backup_s3_secret_key: str = Field(default="", repr=False)
    backup_s3_region: str = "auto"
    backup_retention_days: int = 14

    # In-site billing and payment methods.
    new_user_trial_usd: float = 0.0
    usd_to_cny_rate: float = 7.25
    stripe_secret_key: str = Field(default="", repr=False)
    stripe_webhook_secret: str = Field(default="", repr=False)
    wise_payment_link: str = ""
    wise_fixed_amount_usd: str = ""
    epay_checkout_enabled: bool = False
    epay_url: str = ""
    epay_pid: str = ""
    epay_key: str = Field(default="", repr=False)
    usdt_trc20_address: str = ""
    usdt_erc20_address: str = ""
    support_contact: str = ""


def production_secret_errors() -> list[str]:
    errors = []
    signing_key = settings.secret_key.strip()
    if signing_key in {"dev-moliply-relay-secret-change-in-production", "change-me-to-random-64-char-secret"} or len(signing_key.encode()) < 32:
        errors.append("SECRET_KEY requires an independent signing key of at least 32 bytes")
    password = settings.admin_password.strip()
    if password in {"admin123456", "change-me-strong-password"} or len(password) < 10:
        errors.append("ADMIN_PASSWORD requires a non-default password of at least 10 characters")
    bridge_secret = settings.relay_internal_secret.strip()
    if bridge_secret and (bridge_secret in {"dev-internal-bridge-secret", "change-me-shared-secret-with-moliply-shop"} or len(bridge_secret) < 24):
        errors.append("RELAY_INTERNAL_SECRET requires at least 24 characters when the bridge is enabled")
    if settings.master_aes_key.strip():
        try:
            valid_key = len(base64.b64decode(settings.master_aes_key.strip(), validate=True)) == 32
        except ValueError:
            valid_key = False
        if not valid_key:
            errors.append("MASTER_AES_KEY must be Base64 encoding of exactly 32 bytes")
    return errors


def get_production_security_warnings() -> list[str]:
    warnings = production_secret_errors()
    if not settings.master_aes_key.strip():
        warnings.append("MASTER_AES_KEY 未独立配置，当前由 SECRET_KEY 派生")
    return warnings


def resolve_database_url(raw_url: str) -> str:
    """Use the mounted data volume for the default SQLite file in containers."""
    if (
        os.name != "nt"
        and raw_url == "sqlite:///./data/moliply_relay.sqlite3"
        and Path("/data").is_dir()
        and os.access("/data", os.W_OK)
    ):
        return "sqlite:////data/moliply_relay.sqlite3"
    return raw_url


settings = Settings(_env_file=None) if os.environ.get("APP_ENV") == "test" else Settings()
