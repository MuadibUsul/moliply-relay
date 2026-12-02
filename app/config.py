"""Environment configuration for MOLIPLY.COM standalone AI Relay."""

from __future__ import annotations

from pydantic_settings import BaseSettings, SettingsConfigDict


class Settings(BaseSettings):
    model_config = SettingsConfigDict(env_file=".env", env_file_encoding="utf-8", extra="ignore")

    app_env: str = "development"
    public_base_url: str = "https://moliply.com"
    store_url: str = "https://moliply.shop"

    database_url: str = "sqlite:///./data/moliply_relay.sqlite3"
    redis_url: str = ""
    redis_key_prefix: str = "moli"

    secret_key: str = "dev-moliply-relay-secret-change-in-production"
    master_aes_key: str = ""
    admin_username: str = "admin"
    admin_password: str = "admin123456"
    relay_internal_secret: str = "dev-internal-bridge-secret"

    google_oauth_client_id: str = ""
    google_oauth_client_secret: str = ""
    github_oauth_client_id: str = ""
    github_oauth_client_secret: str = ""

    # Email Verification & Password Reset (Gmail SMTP `smtp.gmail.com:587` default)
    smtp_host: str = "smtp.gmail.com"
    smtp_port: int = 587
    smtp_user: str = ""
    smtp_password: str = ""
    smtp_from_email: str = ""
    smtp_from_name: str = "MOLIPLY AI Gateway"
    email_verify_required: bool = False

    # Multi-channel Ops Alerts (Telegram / Feishu / WeCom / Slack / Generic Webhook)
    alert_telegram_bot_token: str = ""
    alert_telegram_chat_id: str = ""
    alert_webhook_url: str = ""
    alert_feishu_webhook_url: str = ""
    alert_wecom_webhook_url: str = ""
    alert_slack_webhook_url: str = ""

    # Module 1: HA Routing, Circuit Breaker & Active Patrol
    circuit_failure_threshold: int = 3
    circuit_cooldown_seconds: int = 60
    default_first_byte_timeout_sec: float = 15.0
    stream_read_timeout_sec: float = 300.0
    patrol_enabled: bool = True
    patrol_interval_seconds: int = 120

    # Module 3: Risk Control, Spend Anomaly Thresholds & Anti-Abuse
    anomaly_spend_5m_usd: float = 5.0
    anomaly_spend_1h_usd: float = 20.0
    anomaly_auto_freeze_enabled: bool = False
    auth_ip_rpm_limit: int = 20
    disposable_domains_extra: str = ""
    turnstile_site_key: str = ""
    turnstile_secret_key: str = ""

    # Module 4: Daily Reconciliation & Offsite S3/R2 Backup
    reconcile_enabled: bool = True
    reconcile_drift_threshold_pct: float = 5.0
    backup_s3_endpoint: str = ""
    backup_s3_bucket: str = ""
    backup_s3_access_key: str = ""
    backup_s3_secret_key: str = ""
    backup_s3_region: str = "auto"
    backup_retention_days: int = 14

    # In-site Billing, Growth & Payment Rails (WeChat / Alipay / Stripe Card USD / USDT / Redeem)
    new_user_trial_usd: float = 0.0
    usd_to_cny_rate: float = 7.25
    stripe_secret_key: str = ""
    stripe_webhook_secret: str = ""
    epay_url: str = ""
    epay_pid: str = ""
    epay_key: str = ""
    usdt_trc20_address: str = ""
    usdt_erc20_address: str = ""
    support_contact: str = ""


settings = Settings()
