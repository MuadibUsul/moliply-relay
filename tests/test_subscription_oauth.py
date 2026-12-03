from __future__ import annotations

import base64
import hashlib
import json
import time
from decimal import Decimal
from urllib.parse import parse_qs, urlsplit

import httpx
import jwt
import pytest
from cryptography.hazmat.primitives.asymmetric import rsa
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.orm import Session

from app.config import settings
from app.crypto import create_jwt, decrypt_text
from app.database import Base, get_db
from app.models import RelayChannel, RelayGroup, RelaySetting, utcnow
from app import subscription_routes as siwc


START = "/api/v1/admin/relay/subscription-pool/openai/start"
STATUS = "/api/v1/admin/relay/subscription-pool"
CALLBACK = "/api/v1/subscription-oauth/openai/callback"
ISSUER = "https://auth.openai.com"
PUBLIC_URL = "https://relay.test"
CLIENT_ID = "oaiapp_moliply_test"
GROUP = "owner-subscriptions"
PLAN_SCOPES = "openid offline_access resource.invoke chatgpt.tokens.use.direct"


@pytest.fixture
def environment(tmp_path, monkeypatch):
    monkeypatch.setattr(settings, "public_base_url", PUBLIC_URL)
    monkeypatch.setattr(settings, "chatgpt_subscription_client_id", CLIENT_ID)
    monkeypatch.setattr(settings, "chatgpt_subscription_client_secret", "")
    monkeypatch.setattr(settings, "chatgpt_subscription_token_auth_method", "none")
    monkeypatch.setattr(settings, "chatgpt_subscription_group_slug", GROUP)
    engine = create_engine(f"sqlite:///{(tmp_path / 'siwc.sqlite').as_posix()}")
    Base.metadata.create_all(engine)
    with Session(engine) as db:
        db.add(RelayGroup(slug=GROUP, name="Private subscriptions"))
        db.commit()

    api = FastAPI()
    api.include_router(siwc.subscription_admin_router)
    api.include_router(siwc.subscription_callback_router)

    def session():
        with Session(engine) as db:
            yield db

    api.dependency_overrides[get_db] = session
    admin_token, _ = create_jwt("admin", "admin")
    headers = {"Authorization": f"Bearer {admin_token}"}
    with TestClient(api, base_url=PUBLIC_URL, follow_redirects=False) as client:
        yield client, engine, headers
    engine.dispose()


class Provider:
    def __init__(self, monkeypatch):
        self.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
        self.jwk = jwt.algorithms.RSAAlgorithm.to_jwk(self.private_key.public_key(), as_dict=True)
        self.jwk.update(kid="real-test-key", use="sig", alg="RS256")
        self.nonce = ""
        self.token_response = {}
        self.identity_claims = {}
        self.models = [{"slug": "gpt-test", "visibility": "list"}, {"slug": "gpt-hidden", "visibility": "internal"}]
        self.calls = []
        monkeypatch.setattr(httpx.AsyncClient, "request", self.request)

    async def request(self, method, url, **kwargs):
        self.calls.append((method, url, kwargs))
        if url == f"{ISSUER}/api/accounts/oauth/token":
            now = int(time.time())
            at_hash = base64.urlsafe_b64encode(hashlib.sha256(b"fixture-access").digest()[:16]).decode().rstrip("=")
            claims = {
                "iss": ISSUER,
                "aud": CLIENT_ID,
                "sub": "fixture-subject",
                "nonce": self.nonce,
                "exp": now + 300,
                "iat": now,
                "at_hash": at_hash,
                **self.identity_claims,
            }
            identity = jwt.encode(claims, self.private_key, algorithm="RS256", headers={"kid": self.jwk["kid"]})
            return httpx.Response(200, json={
                "access_token": "fixture-access",
                "refresh_token": "fixture-refresh",
                "token_type": "Bearer",
                "expires_in": 1800,
                "scope": PLAN_SCOPES,
                "id_token": identity,
                **self.token_response,
            })
        if url == f"{ISSUER}/.well-known/jwks.json":
            return httpx.Response(200, json={"keys": [self.jwk]})
        if url == "https://api.openai.com/v1/models":
            return httpx.Response(200, json={"models": self.models})
        pytest.fail(f"Unexpected upstream: {method} {url}")


def begin(client, headers, provider):
    start = client.post(START, headers=headers)
    assert start.status_code == 200, start.text
    assert start.headers["cache-control"] == "no-store"
    cookie = start.headers["set-cookie"].lower()
    assert all(attr in cookie for attr in ["httponly", "secure", "samesite=lax"])
    url = urlsplit(start.json()["authorization_url"])
    assert url.scheme == "https"
    assert url.netloc == "auth.openai.com"
    assert url.path == "/api/accounts/authorize"
    params = {key: values[0] for key, values in parse_qs(url.query).items()}
    assert params["code_challenge_method"] == "S256"
    assert params["client_id"] == CLIENT_ID
    assert params["resource"] == "https://api.openai.com/v1"
    assert params["redirect_uri"] == f"{PUBLIC_URL}{CALLBACK}"
    assert set(params["scope"].split()) == set(PLAN_SCOPES.split())
    provider.nonce = params["nonce"]
    return params


def callback(client, state, **params):
    response = client.get(CALLBACK, params={"state": state, **params})
    assert response.status_code == 303, response.text
    assert response.headers["cache-control"] == "no-store"
    assert response.headers["referrer-policy"] == "no-referrer"
    target = urlsplit(response.headers["location"])
    assert target.path == "/admin"
    assert not target.netloc and not target.query
    return {key: values[0] for key, values in parse_qs(target.fragment).items()}


def test_registration_encrypts_credentials_and_confines_channels(environment, monkeypatch):
    client, engine, headers = environment
    provider = Provider(monkeypatch)
    params = begin(client, headers, provider)
    outcome = callback(client, params["state"], code="fixture-code")
    assert outcome["subscription_oauth"] == "connected"
    token_request = provider.calls[0][2]["data"]
    expected_challenge = base64.urlsafe_b64encode(hashlib.sha256(token_request["code_verifier"].encode()).digest())
    assert params["code_challenge"] == expected_challenge.decode().rstrip("=")
    assert token_request["code"] == "fixture-code"
    assert token_request["client_id"] == CLIENT_ID
    assert token_request["redirect_uri"] == f"{PUBLIC_URL}{CALLBACK}"
    assert token_request["resource"] == "https://api.openai.com/v1"
    assert provider.calls[2][2]["headers"]["Authorization"] == "Bearer fixture-access"
    with Session(engine) as db:
        channel = db.get(RelayChannel, int(outcome["subscription_channel_id"]))
        assert channel.auth_type == "chatgpt_subscription"
        assert channel.status == "DISABLED"
        assert channel.base_url == "https://api.openai.com/v1"
        assert channel.group_slug == GROUP
        assert channel.allowed_groups_json == []
        assert channel.request_paths_json == ["/v1/responses"]
        assert channel.models_json == ["gpt-test"]
        assert "fixture" not in channel.credentials_enc
        assert "fixture" not in channel.name
        plaintext = json.loads(decrypt_text(channel.credentials_enc))
        assert plaintext["access_token"] == "fixture-access"
        assert plaintext["refresh_token"] == "fixture-refresh"
        assert plaintext["subscription_subject"] != "fixture-subject"
        assert "client_secret" not in plaintext
        assert "id_token" not in plaintext


def test_browser_binding_replay_expired_and_cancelled_state(environment, monkeypatch):
    client, engine, headers = environment
    provider = Provider(monkeypatch)
    params = begin(client, headers, provider)
    with TestClient(client.app, base_url=PUBLIC_URL, follow_redirects=False) as other_browser:
        assert callback(other_browser, params["state"], code="stolen-code")["subscription_oauth"] == "expired"
    assert not provider.calls
    assert callback(client, params["state"], error="access_denied")["subscription_oauth"] == "denied"
    assert callback(client, params["state"], code="replay")["subscription_oauth"] == "expired"
    params = begin(client, headers, provider)
    with Session(engine) as db:
        attempt = db.scalars(select(RelaySetting)).one()
        attempt.updated_at = utcnow().replace(year=1999)
        db.commit()
    assert callback(client, params["state"], code="expired-code")["subscription_oauth"] == "expired"
    assert not provider.calls


@pytest.mark.parametrize(("kind", "expected"), [
    ("scope", "missing_scope"),
    ("nonce", "invalid_identity"),
    ("signature", "invalid_identity"),
    ("at_hash", "invalid_identity"),
    ("catalog", "upstream_error"),
])
def test_partial_or_invalid_grants_do_not_create_channels(environment, monkeypatch, kind, expected):
    client, engine, headers = environment
    provider = Provider(monkeypatch)
    params = begin(client, headers, provider)
    if kind == "scope":
        provider.token_response["scope"] = "openid offline_access"
    elif kind == "nonce":
        provider.identity_claims["nonce"] = "different"
    elif kind == "signature":
        provider.private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    elif kind == "at_hash":
        provider.identity_claims["at_hash"] = "mismatch"
    else:
        provider.models = [{"slug": "gpt-*", "visibility": "list"}]
    assert callback(client, params["state"], code="sensitive-code") == {"subscription_oauth": expected}
    with Session(engine) as db:
        assert db.scalars(select(RelayChannel)).all() == []
    assert callback(client, params["state"], code="sensitive-code")["subscription_oauth"] == "expired"


def test_reauthorization_keeps_managed_channel_and_budget(environment, monkeypatch):
    client, engine, headers = environment
    provider = Provider(monkeypatch)
    first = callback(client, begin(client, headers, provider)["state"], code="initial")
    channel_id = int(first["subscription_channel_id"])
    with Session(engine) as db:
        channel = db.get(RelayChannel, channel_id)
        channel.status = "ACTIVE"
        channel.daily_budget_usd = Decimal("2")
        db.commit()
    provider.models = [{"slug": "gpt-fresh", "visibility": "list"}]
    second = callback(client, begin(client, headers, provider)["state"], code="reauthorized")
    assert second == first
    with Session(engine) as db:
        row = db.scalars(select(RelayChannel)).one()
        assert row.id == channel_id
        assert row.daily_budget_usd == Decimal("2")
        assert row.status == "ACTIVE"
        assert row.models_json == ["gpt-fresh"]
        row.status = "AUTH_EXPIRED"
        db.commit()
    assert callback(client, begin(client, headers, provider)["state"], code="recovered") == first
    with Session(engine) as db:
        assert db.get(RelayChannel, channel_id).status == "DISABLED"


def test_admin_listing_and_configuration_gate(environment, monkeypatch):
    client, _, headers = environment
    assert client.get(STATUS).status_code == 401
    assert client.post(START).status_code == 401
    status = client.get(STATUS, headers=headers)
    assert status.status_code == 200
    providers = {p["provider"]: p for p in status.json()["providers"]}
    assert providers["openai"]["available"] is True
    assert providers["openai"]["callback_url"] == f"{PUBLIC_URL}{CALLBACK}"
    assert providers["openai"]["group_slug"] == GROUP
    for other in ("anthropic", "gemini"):
        # The CLI client ids ship as defaults, so the manual flows are usable.
        assert providers[other]["available"] is True
        assert providers[other]["flow"] == "manual"
        assert providers[other]["group_slug"] == GROUP
    monkeypatch.setattr(settings, "anthropic_subscription_group_slug", "missing-group")
    unavailable = {p["provider"]: p for p in client.get(STATUS, headers=headers).json()["providers"]}
    assert unavailable["anthropic"]["available"] is False
    assert unavailable["anthropic"]["reason"] == "group_not_found"
    alternate = client.post(START, headers={**headers, "Host": "api.relay.test"})
    assert alternate.status_code == 409
    assert "set-cookie" not in alternate.headers
    monkeypatch.setattr(settings, "chatgpt_subscription_client_id", "")
    assert client.post(START, headers=headers).status_code == 503


def test_confidential_client_uses_http_basic_only(environment, monkeypatch):
    client, _, headers = environment
    provider = Provider(monkeypatch)
    monkeypatch.setattr(settings, "chatgpt_subscription_client_secret", "fixture-client-secret")
    monkeypatch.setattr(settings, "chatgpt_subscription_token_auth_method", "client_secret_basic")
    params = begin(client, headers, provider)
    assert "fixture-client-secret" not in params.values()
    assert callback(client, params["state"], code="confidential-code")["subscription_oauth"] == "connected"
    token_request = provider.calls[0][2]
    assert "client_secret" not in token_request["data"]
    request = httpx.Request("POST", provider.calls[0][1])
    for request in token_request["auth"].auth_flow(request):
        assert request.headers.get("Authorization") == "Basic " + base64.b64encode(
            f"{CLIENT_ID}:fixture-client-secret".encode()
        ).decode()


# --- Manual authorization-code providers -------------------------------------


def test_manual_start_returns_vendor_links_and_rejects_replay(environment, monkeypatch):
    client, engine, headers = environment
    for key in ("anthropic", "gemini"):
        monkeypatch.setattr(settings, f"{key}_subscription_group_slug", GROUP)
    claude = client.post(f"{STATUS}/anthropic/start", headers=headers)
    assert claude.status_code == 200
    assert claude.headers["cache-control"] == "no-store"
    url = urlsplit(claude.json()["authorization_url"])
    assert (url.scheme, url.netloc, url.path) == ("https", "claude.ai", "/oauth/authorize")
    params = {k: v[0] for k, v in parse_qs(url.query).items()}
    assert params["code_challenge_method"] == "S256"
    assert params["redirect_uri"] == "https://platform.claude.com/oauth/code/callback"
    assert set(params["scope"].split()) == {"user:profile", "user:inference", "user:sessions:claude_code"}

    gemini = client.post(f"{STATUS}/gemini/start", headers=headers)
    assert gemini.status_code == 200
    gurl = urlsplit(gemini.json()["authorization_url"])
    assert (gurl.scheme, gurl.netloc, gurl.path) == ("https", "accounts.google.com", "/o/oauth2/v2/auth")
    gparams = {k: v[0] for k, v in parse_qs(gurl.query).items()}
    assert gparams["redirect_uri"] == "https://codeassist.google.com/authcode"
    assert gparams["access_type"] == "offline"
    assert gparams["code_challenge_method"] == "S256"

    unknown = client.post(f"{STATUS}/mistral/start", headers=headers)
    assert unknown.status_code == 404


def test_manual_completion_requires_state_and_expires(environment, monkeypatch):
    client, engine, headers = environment
    monkeypatch.setattr(settings, "anthropic_subscription_group_slug", GROUP)
    # Anthropic requires the pasted `code#state`; Gemini takes a bare code.
    assert client.post(f"{STATUS}/anthropic/complete", headers=headers, json={"code": "abc"}).status_code == 422
    assert client.post(f"{STATUS}/gemini/complete", headers=headers, json={"code": "abc", "state": "x"}).status_code == 422
    # Only the Anthropic attempt below is used, so start just that provider.
    start = client.post(f"{STATUS}/anthropic/start", headers=headers).json()
    state = parse_qs(urlsplit(start["authorization_url"]).query)["state"][0]
    with Session(engine) as db:
        attempts = db.scalars(select(RelaySetting)).all()
        assert len(attempts) == 1
        assert all(a.key.startswith("subscription-manual:") for a in attempts)
        for attempt in attempts:
            attempt.updated_at = utcnow().replace(year=1999)
        db.commit()
    expired = client.post(
        f"{STATUS}/anthropic/complete", headers=headers, json={"code": f"code-only#{state}"},
    )
    assert expired.status_code == 409
    # Reusing the same state after it was consumed is also rejected.
    assert client.post(
        f"{STATUS}/anthropic/complete", headers=headers, json={"code": f"code-only#{state}"},
    ).status_code == 409


def test_import_attaches_accounts_and_reports_bad_lines(environment, monkeypatch):
    client, engine, headers = environment
    monkeypatch.setattr(settings, "anthropic_subscription_group_slug", GROUP)
    token_calls, profile_calls = [], []

    async def post(_client, url, data, auth=None):
        token_calls.append(data["refresh_token"])
        return httpx.Response(200, json={
            "access_token": f"access-{data['refresh_token']}", "refresh_token": f"rot-{data['refresh_token']}",
            "expires_in": 3600, "scope": "user:profile user:inference",
        })

    async def get(_client, url, **_kwargs):
        profile_calls.append(url)
        return httpx.Response(200, json={"account": {"email": f"u{len(profile_calls)}@example.test"}})

    monkeypatch.setattr(httpx.AsyncClient, "post", post)
    monkeypatch.setattr(httpx.AsyncClient, "get", get)

    result = client.post(f"{STATUS}/anthropic/import", headers=headers, json={
        "lines": ["token-one", "  ", "# comment", "token-two", "bad token with space"],
    })
    assert result.status_code == 200, result.text
    body = result.json()
    assert body["created_count"] == 2
    # line 5 is the malformed one; the blank line and comment are skipped quietly
    assert [item["line"] for item in body["failed"]] == [5]
    assert body["failed"][0]["code"] == "invalid_format"

    with Session(engine) as db:
        rows = db.scalars(select(RelayChannel)).all()
        assert len(rows) == 2
        # Imported accounts start paused, exactly like browser-bound ones.
        assert {r.status == "DISABLED" for r in rows} == {True}
        assert all(r.auth_type == "claude_subscription" and r.group_slug == GROUP for r in rows)
        stored = json.loads(decrypt_text(rows[0].credentials_enc))
        assert stored["refresh_token"].startswith("rot-")
        assert stored["provider"] == "anthropic"


def test_import_is_idempotent_per_account(environment, monkeypatch):
    client, engine, headers = environment
    monkeypatch.setattr(settings, "anthropic_subscription_group_slug", GROUP)

    async def post(_client, url, data, auth=None):
        return httpx.Response(200, json={
            "access_token": "a", "refresh_token": "r", "expires_in": 3600,
            "scope": "user:profile user:inference",
        })

    async def get(_client, *_args, **_kwargs):
        return httpx.Response(200, json={"account": {"email": "same@example.test"}})

    monkeypatch.setattr(httpx.AsyncClient, "post", post)
    monkeypatch.setattr(httpx.AsyncClient, "get", get)
    for _ in range(2):
        assert client.post(f"{STATUS}/anthropic/import", headers=headers, json={"lines": ["tok-refresh"]}).status_code == 200
    with Session(engine) as db:
        rows = db.scalars(select(RelayChannel)).all()
        assert len(rows) == 1


def test_import_rejects_unknown_provider_and_empty_body(environment, monkeypatch):
    client, _, headers = environment
    assert client.post(f"{STATUS}/mistral/import", headers=headers, json={"lines": ["x"]}).status_code == 404
    monkeypatch.setattr(settings, "anthropic_subscription_group_slug", GROUP)
    assert client.post(f"{STATUS}/anthropic/import", headers=headers, json={"lines": []}).status_code == 422
