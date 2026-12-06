"""Tests for CCE -> moliply.com `/internal/cce/sync-subscription` bridge and
anti-ban subscription channel defaults (`max_concurrency=1`, `sticky_ttl_seconds=1800`,
residential `proxy_url_enc` binding).
"""

from __future__ import annotations

import json

from fastapi.testclient import TestClient

from app.config import settings
from app.crypto import decrypt_text
from app.database import SessionLocal
from app.main import app
from app.models import RelayChannel


def test_cce_sync_subscription_requires_internal_secret(monkeypatch):
    monkeypatch.setattr(settings, "relay_internal_secret", "super-secret-bridge-key")
    with TestClient(app) as client:
        r = client.post(
            "/internal/cce/sync-subscription",
            json={
                "provider": "claude",
                "profile_id": "prof-unauth",
                "access_token": "at-1",
                "refresh_token": "rt-1",
            },
        )
        assert r.status_code == 401


def test_cce_sync_subscription_binds_proxy_and_antiban_limits_across_all_three_providers(monkeypatch):
    monkeypatch.setattr(settings, "relay_internal_secret", "super-secret-bridge-key")
    headers = {"X-Relay-Internal-Secret": "super-secret-bridge-key"}

    cases = [
        ("claude", "anthropic", "claude_subscription", "alice", "socks5://u:p@73.10.20.1:1080", ""),
        ("openai", "openai", "chatgpt_subscription", "alice-openai", "socks5://u:p@73.10.20.1:1080", ""),
        ("gemini", "gemini", "gemini_subscription", "alice-gemini", "socks5://u:p@73.10.20.1:1080", "gen-lang-client-123"),
    ]

    with TestClient(app) as client:
        for cce_prov, expected_proto, expected_auth, pid, proxy, project in cases:
            resp = client.post(
                "/internal/cce/sync-subscription",
                headers=headers,
                json={
                    "provider": cce_prov,
                    "profile_id": pid,
                    "email": "alice@gmail.com",
                    "access_token": f"at-{cce_prov}-live",
                    "refresh_token": f"rt-{cce_prov}-live",
                    "expires_in": 7200,
                    "scope": "user:inference user:profile",
                    "project": project,
                    "proxy_url": proxy,
                    "group_slug": "owner-subscriptions",
                    "activate": True,
                },
            )
            assert resp.status_code == 200, resp.text
            body = resp.json()
            assert body["ok"] is True
            assert body["proxy_bound"] is True
            assert body["max_concurrency"] == 1
            assert body["sticky_ttl_seconds"] == 1800
            assert body["status"] == "ACTIVE"

            with SessionLocal() as db:
                ch = db.get(RelayChannel, body["channel_id"])
                assert ch is not None
                assert ch.protocol == expected_proto
                assert ch.auth_type == expected_auth
                assert ch.group_slug == "owner-subscriptions"
                assert ch.max_concurrency == 1
                assert ch.rpm_limit == 24
                assert ch.sticky_ttl_seconds == 1800
                assert ch.status == "ACTIVE"
                assert decrypt_text(ch.proxy_url_enc) == proxy
                creds = json.loads(decrypt_text(ch.credentials_enc))
                assert creds["refresh_token"] == f"rt-{cce_prov}-live"
                if project:
                    assert creds["project"] == project

        # Re-syncing the same profile updates in place (idempotent channel_id)
        resp_first = client.post(
            "/internal/cce/sync-subscription",
            headers=headers,
            json={
                "provider": "claude",
                "profile_id": "alice",
                "email": "alice@gmail.com",
                "access_token": "at-rotated-2",
                "refresh_token": "rt-rotated-2",
                "proxy_url": "socks5://u:p@73.10.20.99:1080",
                "group_slug": "owner-subscriptions",
                "activate": True,
            },
        )
        assert resp_first.status_code == 200
        with SessionLocal() as db:
            ch2 = db.get(RelayChannel, resp_first.json()["channel_id"])
            assert ch2 is not None
            assert decrypt_text(ch2.proxy_url_enc) == "socks5://u:p@73.10.20.99:1080"
            assert json.loads(decrypt_text(ch2.credentials_enc))["refresh_token"] == "rt-rotated-2"
