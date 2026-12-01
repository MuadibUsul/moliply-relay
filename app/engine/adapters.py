"""Zero-mutation protocol adapters for Anthropic, OpenAI, and Gemini native pass-through.

Design invariant:
- Never deserialize and re-serialize request bodies unless `model_map_json`
  explicitly remaps the model name. Original JSON key ordering, `cache_control`,
  `thinking`, `tools`, and `anthropic-beta` headers pass through byte-for-byte.
"""

from __future__ import annotations

import json
import re
from dataclasses import dataclass
from typing import Any

import httpx

from app.engine.credentials import ResolvedCredential

_HOP_BY_HOP = frozenset(
    {
        "host",
        "connection",
        "keep-alive",
        "proxy-authenticate",
        "proxy-authorization",
        "te",
        "trailers",
        "transfer-encoding",
        "upgrade",
        "content-length",
        "authorization",
        "x-api-key",
        "x-goog-api-key",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-real-ip",
    }
)

_CLIENTS: dict[tuple[int, str], httpx.AsyncClient] = {}


@dataclass
class UsageSummary:
    input_tokens: int = 0
    output_tokens: int = 0
    cache_creation_tokens: int = 0
    cache_read_tokens: int = 0


def get_upstream_client(channel_id: int, proxy_url: str | None) -> httpx.AsyncClient:
    """Reuse an HTTP/2-capable AsyncClient per (channel_id, proxy_url)."""
    key = (channel_id, proxy_url or "")
    client = _CLIENTS.get(key)
    if client is None or client.is_closed:
        client = httpx.AsyncClient(
            proxy=proxy_url or None,
            timeout=httpx.Timeout(connect=15.0, read=300.0, write=60.0, pool=15.0),
            limits=httpx.Limits(max_connections=100, max_keepalive_connections=30),
            follow_redirects=False,
        )
        _CLIENTS[key] = client
    return client


async def close_all_clients() -> None:
    for client in list(_CLIENTS.values()):
        if not client.is_closed:
            await client.aclose()
    _CLIENTS.clear()


def build_upstream_headers(
    incoming_headers: dict[str, str],
    cred: ResolvedCredential,
) -> dict[str, str]:
    """Strip hop-by-hop & proxy-identifying headers, inject clean upstream auth."""
    out: dict[str, str] = {}
    for k, v in incoming_headers.items():
        lk = k.lower()
        if lk in _HOP_BY_HOP or lk.startswith("cf-") or lk.startswith("x-vercel-"):
            continue
        out[k] = v

    if cred.auth_scheme == "x-api-key":
        out["x-api-key"] = cred.secret
    elif cred.auth_scheme == "x-goog-api-key":
        out["x-goog-api-key"] = cred.secret
    else:
        out["Authorization"] = f"Bearer {cred.secret}"

    for ek, ev in cred.extra_headers.items():
        out[ek] = ev
    return out


def maybe_remap_model(raw_body: bytes, model_map: dict[str, str] | None) -> tuple[bytes, str, bool]:
    """Inspect `(model, is_stream)` without mutating `raw_body` unless remapped."""
    if not raw_body:
        return raw_body, "", False
    try:
        parsed = json.loads(raw_body)
    except ValueError:
        return raw_body, "", False
    if not isinstance(parsed, dict):
        return raw_body, "", False

    model = str(parsed.get("model") or "")
    is_stream = bool(parsed.get("stream", False))

    if model_map and model in model_map and model_map[model] != model:
        mapped = str(model_map[model])
        # Minimal surgical string replacement only when explicitly configured.
        pattern = re.compile(r'("model"\s*:\s*")' + re.escape(model) + r'"')
        replaced = pattern.sub(rf'\g<1>{mapped}"', raw_body.decode("utf-8"), count=1).encode("utf-8")
        return replaced, mapped, is_stream

    return raw_body, model, is_stream


def extract_usage_from_json(protocol: str, payload: dict[str, Any]) -> UsageSummary:
    """Parse token usage from a non-streaming response JSON."""
    if not isinstance(payload, dict):
        return UsageSummary()
    if protocol == "anthropic":
        u = payload.get("usage") or {}
        return UsageSummary(
            input_tokens=int(u.get("input_tokens") or 0),
            output_tokens=int(u.get("output_tokens") or 0),
            cache_creation_tokens=int(u.get("cache_creation_input_tokens") or 0),
            cache_read_tokens=int(u.get("cache_read_input_tokens") or 0),
        )
    if protocol == "gemini":
        u = payload.get("usageMetadata") or {}
        return UsageSummary(
            input_tokens=int(u.get("promptTokenCount") or 0),
            output_tokens=int(u.get("candidatesTokenCount") or 0),
            cache_read_tokens=int(u.get("cachedContentTokenCount") or 0),
        )
    # OpenAI (Chat Completions & Responses API)
    u = payload.get("usage") or {}
    prompt_details = u.get("prompt_tokens_details") or u.get("input_tokens_details") or {}
    return UsageSummary(
        input_tokens=int(u.get("prompt_tokens") or u.get("input_tokens") or 0),
        output_tokens=int(u.get("completion_tokens") or u.get("output_tokens") or 0),
        cache_read_tokens=int(prompt_details.get("cached_tokens") or 0),
    )


def update_usage_from_sse_line(protocol: str, line: str, usage: UsageSummary) -> None:
    """Incrementally extract token usage from SSE `data: {...}` lines without buffering the stream."""
    stripped = line.strip()
    if not stripped.startswith("data:"):
        return
    data_str = stripped[5:].strip()
    if not data_str or data_str == "[DONE]":
        return
    try:
        obj = json.loads(data_str)
    except ValueError:
        return
    if not isinstance(obj, dict):
        return

    if protocol == "anthropic":
        ev_type = obj.get("type")
        if ev_type == "message_start":
            u = (obj.get("message") or {}).get("usage") or {}
            usage.input_tokens = max(usage.input_tokens, int(u.get("input_tokens") or 0))
            usage.cache_creation_tokens = max(
                usage.cache_creation_tokens, int(u.get("cache_creation_input_tokens") or 0)
            )
            usage.cache_read_tokens = max(
                usage.cache_read_tokens, int(u.get("cache_read_input_tokens") or 0)
            )
        elif ev_type == "message_delta":
            u = obj.get("usage") or {}
            if u.get("output_tokens") is not None:
                usage.output_tokens = max(usage.output_tokens, int(u.get("output_tokens") or 0))
    elif protocol == "gemini":
        u = obj.get("usageMetadata")
        if isinstance(u, dict):
            usage.input_tokens = max(usage.input_tokens, int(u.get("promptTokenCount") or 0))
            usage.output_tokens = max(usage.output_tokens, int(u.get("candidatesTokenCount") or 0))
            usage.cache_read_tokens = max(usage.cache_read_tokens, int(u.get("cachedContentTokenCount") or 0))
    else:
        u = obj.get("usage") or (obj.get("response") or {}).get("usage")
        if isinstance(u, dict):
            usage.input_tokens = max(usage.input_tokens, int(u.get("prompt_tokens") or u.get("input_tokens") or 0))
            usage.output_tokens = max(
                usage.output_tokens, int(u.get("completion_tokens") or u.get("output_tokens") or 0)
            )
            details = u.get("prompt_tokens_details") or u.get("input_tokens_details") or {}
            usage.cache_read_tokens = max(usage.cache_read_tokens, int(details.get("cached_tokens") or 0))


def protocol_error_response(protocol: str, status_code: int, message: str, code: str = "relay_error") -> dict[str, Any]:
    """Return provider-native error JSON so Claude Code / Cursor display clean errors."""
    if protocol == "anthropic":
        return {
            "type": "error",
            "error": {"type": code, "message": message},
        }
    if protocol == "gemini":
        return {
            "error": {"code": status_code, "message": message, "status": code.upper()},
        }
    return {
        "error": {"message": message, "type": code, "code": code},
    }
