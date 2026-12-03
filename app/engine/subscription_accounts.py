"""Registry of provider subscription accounts that supply plan usage instead of metered API keys.

Each entry pins one upstream contract so the rest of the gateway can stay
provider-agnostic:

* the ``auth_type`` marker stored on ``relay_channels``,
* the relay group the channel is confined to (never shared with API-key pools),
* the request paths the plan can serve,
* the OAuth flow shape (browser callback vs. copy/paste authorization code).

Adding a provider here is enough for routing, credential refresh, quota
pausing, admin enumeration and the patrol to pick it up.
"""

from __future__ import annotations

import re
from dataclasses import dataclass

from app.config import settings


@dataclass(frozen=True)
class SubscriptionProvider:
    key: str
    label: str
    protocol: str
    auth_type: str
    pool_tag: str
    group_setting: str
    base_url: str
    request_paths: tuple[str, ...]
    # "redirect": the provider returns to our public callback with a browser cookie.
    # "manual":   the provider shows a code the operator pastes back into /admin.
    flow: str
    # Upstream error codes after which the grant must be reauthorized.
    reauth_error_codes: frozenset[str] = frozenset()
    # Upstream error codes meaning plan usage is exhausted for now.
    limit_error_codes: frozenset[str] = frozenset()
    # Extra inbound paths this provider can serve after translation.
    bridge_paths: tuple[str, ...] = ()


_PROVIDERS: tuple[SubscriptionProvider, ...] = (
    SubscriptionProvider(
        key="openai",
        label="ChatGPT Plus / Pro",
        protocol="openai",
        auth_type="chatgpt_subscription",
        pool_tag="subscription-openai",
        group_setting="chatgpt_subscription_group_slug",
        base_url="https://api.openai.com/v1",
        request_paths=("/v1/responses",),
        bridge_paths=("/v1/chat/completions",),
        flow="redirect",
        reauth_error_codes=frozenset({
            "subscription_sharing_user_not_eligible", "subscription_sharing_invalid_user",
            "chatpass_v2_scope_not_authorized", "chatpass_v2_invalid_authorization_context",
        }),
        limit_error_codes=frozenset({"subscription_sharing_usage_limit_exceeded"}),
    ),
    SubscriptionProvider(
        key="anthropic",
        label="Claude Pro / Max",
        protocol="anthropic",
        auth_type="claude_subscription",
        pool_tag="subscription-anthropic",
        group_setting="anthropic_subscription_group_slug",
        base_url="https://api.anthropic.com",
        request_paths=("/v1/messages", "/v1/messages/count_tokens"),
        flow="manual",
        reauth_error_codes=frozenset({"oauth_token_revoked", "oauth_token_expired", "invalid_grant"}),
        limit_error_codes=frozenset({"subscription_usage_limit_exceeded"}),
    ),
    SubscriptionProvider(
        key="gemini",
        label="Gemini Google AI Pro / Ultra",
        protocol="gemini",
        auth_type="gemini_subscription",
        pool_tag="subscription-gemini",
        group_setting="gemini_subscription_group_slug",
        base_url="https://cloudcode-pa.googleapis.com",
        request_paths=("/v1beta/models/*",),
        flow="manual",
        reauth_error_codes=frozenset({"oauth_token_invalid", "invalid_grant", "UNAUTHENTICATED"}),
        limit_error_codes=frozenset({"subscription_usage_limit_exceeded"}),
    ),
)

PROVIDERS: dict[str, SubscriptionProvider] = {p.key: p for p in _PROVIDERS}
_BY_AUTH: dict[str, SubscriptionProvider] = {p.auth_type: p for p in _PROVIDERS}
SUBSCRIPTION_AUTH_TYPES: frozenset[str] = frozenset(_BY_AUTH)
SUBSCRIPTION_POOL_TAGS: frozenset[str] = frozenset(p.pool_tag for p in _PROVIDERS)
MANAGED_REAUTH_ERROR_CODES: frozenset[str] = frozenset().union(*(p.reauth_error_codes for p in _PROVIDERS))
MANAGED_LIMIT_ERROR_CODES: frozenset[str] = frozenset().union(*(p.limit_error_codes for p in _PROVIDERS))

_GROUP_SLUG = re.compile(r"[a-z0-9][a-z0-9_-]{1,47}")


def provider_for_auth(auth_type: str | None) -> SubscriptionProvider | None:
    return _BY_AUTH.get((auth_type or "").strip().lower())


def is_subscription_auth(auth_type: str | None) -> bool:
    return provider_for_auth(auth_type) is not None


def provider_for_session_fp(session_fp: str | None) -> SubscriptionProvider | None:
    """Sticky session suffixes are ``<provider>-plan`` for managed channels."""
    key = (session_fp or "").removesuffix("-plan")
    return PROVIDERS.get(key)


def configured_group(provider: SubscriptionProvider) -> str:
    """Return the relay group the provider is bound to, or ``""`` when unconfigured."""
    group = str(getattr(settings, provider.group_setting, "") or "").strip().lower()
    return group if _GROUP_SLUG.fullmatch(group) else ""


def provider_for_request(
    protocol: str, path: str, group_slug: str, *, bridged: bool = False,
) -> SubscriptionProvider | None:
    """Resolve the managed provider serving this group + protocol + path, if any.

    ``bridged`` asks for a provider that can serve a *translated* request: a plan
    grant only speaks `/v1/responses`, so `/v1/chat/completions` reaches it only
    through the bridge.
    """
    eff_group = (group_slug or "default").strip().lower()
    for provider in _PROVIDERS:
        if provider.protocol != protocol or configured_group(provider) != eff_group:
            continue
        if bridged:
            if provider.bridge_paths:
                return provider
            continue
        if any(
            path.startswith(pattern[:-1]) if pattern.endswith("*") else path == pattern
            for pattern in provider.request_paths
        ):
            return provider
    return None


def provider_for_channel_protocol(protocol: str, group_slug: str) -> SubscriptionProvider | None:
    eff_group = (group_slug or "default").strip().lower()
    return next(
        (p for p in _PROVIDERS if p.protocol == protocol and configured_group(p) == eff_group),
        None,
    )


def managed_channel_ready(channel, *, protocol: str, group_slug: str, paths: tuple[str, ...] = ()) -> bool:
    """True when a channel's auth type still matches its provider's current configuration."""
    provider = provider_for_auth(channel.auth_type)
    if provider is None:
        return False
    if provider.protocol != protocol or channel.group_slug != group_slug:
        return False
    if provider.base_url != channel.base_url:
        return False
    if paths and any(path not in provider.request_paths for path in paths):
        return False
    return True
