"""Zero-content coding/agent session fingerprinting for Prompt Caching affinity.

Extracts a deterministic 64-bit hex fingerprint (`session_fp`) from incoming
Claude Code, Cursor, Cline, or SDK requests WITHOUT storing any prompt text:
  1. Explicit session header (`X-Session-Id`, `X-Claude-Code-Session`, `X-Cursor-Session-Id`)
  2. Explicit metadata session identifier (`metadata.user_id` / `user`)
  3. Canonical prefix skeleton digest (`SHA-256(system + first_user_message + tool_names)[:16]`)
     so multi-turn Agent loops lock onto the exact same upstream channel while
     concurrent tabs working on different tasks hash to distinct sticky slots.
"""

from __future__ import annotations

import hashlib
import json
from typing import Any, Mapping

_SESSION_HEADERS = (
    "x-session-id",
    "x-claude-code-session",
    "x-cursor-session-id",
    "x-conversation-id",
    "anthropic-session-id",
)


def _short_hash(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest()[:16]


def _normalize_content_piece(val: Any) -> str:
    if isinstance(val, str):
        return val[:2048]
    if isinstance(val, list):
        parts: list[str] = []
        for item in val[:6]:
            if isinstance(item, str):
                parts.append(item[:512])
            elif isinstance(item, dict):
                parts.append(str(item.get("text") or item.get("content") or item.get("type") or "")[:512])
        return "|".join(parts)
    if isinstance(val, dict):
        return str(val.get("text") or val.get("content") or "")[:1024]
    return ""


def extract_session_fingerprint(
    headers: Mapping[str, str],
    raw_body: bytes,
) -> tuple[str, int | None]:
    """Return ``(session_fp, sticky_ttl_hint_seconds)``.

    ``sticky_ttl_hint_seconds`` returns ``3600`` when Anthropic 1-hour ephemeral
    Prompt Caching (`"ttl": "1h"`) is detected in the payload, else ``None``.
    """
    lowered = {k.lower(): v for k, v in headers.items()}
    explicit_hdr = ""
    for h in _SESSION_HEADERS:
        val = (lowered.get(h) or "").strip()
        if val:
            explicit_hdr = _short_hash(f"hdr:{val}")
            break

    ttl_hint: int | None = None
    if raw_body and b'"1h"' in raw_body and b"cache_control" in raw_body:
        ttl_hint = 3600

    if explicit_hdr:
        return explicit_hdr, ttl_hint

    if not raw_body:
        return "default", ttl_hint

    try:
        parsed = json.loads(raw_body)
    except (ValueError, RecursionError):
        return "default", ttl_hint

    if not isinstance(parsed, dict):
        return "default", ttl_hint

    # Check explicit SDK metadata session tags (Claude Code sets `metadata.user_id` with session UUID).
    meta = parsed.get("metadata")
    if isinstance(meta, dict):
        uid = str(meta.get("session_id") or meta.get("user_id") or "").strip()
        if uid:
            return _short_hash(f"meta:{uid}"), ttl_hint
    user_tag = str(parsed.get("user") or "").strip()
    if user_tag and len(user_tag) >= 4:
        return _short_hash(f"user:{user_tag}"), ttl_hint

    # Fallback: hash canonical stable conversation prefix (system + first message + tool schema names).
    sys_part = _normalize_content_piece(parsed.get("system") or parsed.get("systemInstruction") or parsed.get("instructions"))
    first_msg_part = ""
    msgs = parsed.get("messages") or parsed.get("contents") or parsed.get("input")
    if isinstance(msgs, list) and msgs:
        # Take the first non-system message (plus system message if OpenAI puts system in messages[0]).
        picked: list[str] = []
        for m in msgs[:2]:
            if isinstance(m, dict):
                role = str(m.get("role") or "")
                body = _normalize_content_piece(m.get("content") or m.get("parts"))
                picked.append(f"{role}:{body}")
        first_msg_part = "||".join(picked)
    elif isinstance(msgs, str):
        first_msg_part = msgs[:1024]

    tool_names: list[str] = []
    tools = parsed.get("tools")
    if isinstance(tools, list):
        for t in tools[:24]:
            if isinstance(t, dict):
                fn = t.get("function") if isinstance(t.get("function"), dict) else t
                name = str(fn.get("name") or "")
                if name:
                    tool_names.append(name)

    skeleton = f"sys={sys_part}|m0={first_msg_part}|tools={','.join(tool_names)}"
    if skeleton == "sys=|m0=|tools=":
        return "default", ttl_hint
    return _short_hash(skeleton), ttl_hint
