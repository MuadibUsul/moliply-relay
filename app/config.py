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

    secret_key: str = "dev-moliply-relay-secret-change-in-production"
    master_aes_key: str = ""
    admin_username: str = "admin"
    admin_password: str = "admin123456"
    relay_internal_secret: str = "dev-internal-bridge-secret"

    google_oauth_client_id: str = ""
    google_oauth_client_secret: str = ""
    github_oauth_client_id: str = ""
    github_oauth_client_secret: str = ""

    alert_telegram_bot_token: str = ""
    alert_telegram_chat_id: str = ""
    alert_webhook_url: str = ""


settings = Settings()
