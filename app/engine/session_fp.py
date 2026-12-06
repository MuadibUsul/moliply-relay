"""Zero-content coding/agent session fingerprinting for Prompt Caching affinity.

Extracts a deterministic hex fingerprint (`session_fp`) from incoming
Claude Code, Codex CLI, Cursor, Cline, or SDK requests WITHOUT storing any prompt text:
  1. Explicit session header (`X-Session-ID`, `X-Conversation-ID`, plus legacy CLI headers)
     sanitized and capped to 128 visible characters, scoped by API key & normalized model.
  2. Anthropic / SDK native metadata (`metadata.user_id`, `metadata.session_id`, `user`)
     so Claude Code `/compact` preserves affinity.
  3. Deterministic content-prefix fallback: normalized whitespace of system/instructions
     + first user/non-system message plain text, truncated to 512 chars (ignoring dynamic
     `cache_control` metadata), scoped by API key & normalized model so turn 1..100
     always hash to the exact same sticky slot.
"""

from __future__ import annotations

import hashlib
import json
import re
from typing import Any, Mapping

_SESSION_HEADERS = (
    "x-session-id",
    "x-conversation-id",
    "x-claude-code-session",
    "x-cursor-session-id",
    "anthropic-session-id",
)

_MAX_HEADER_LEN = 128
_PREFIX_CHARS = 512
_WHITESPACE_RE = re.compile(r"\s+")


def _short_hash(raw: str) -> str:
    return hashlib.sha256(raw.encode("utf-8", errors="ignore")).hexdigest()[:16]


def _sanitize_token(raw: str, *, max_len: int = _MAX_HEADER_LEN) -> str:
    """Keep visible printable characters (no control chars/newlines) and cap length."""
    cleaned = "".join(ch for ch in (raw or "").strip() if ch.isprintable() and ch not in "\r\n\t\x0b\x0c")
    return cleaned[:max_len].strip()


def _normalize_model_id(model: str) -> str:
    target = (model or "").strip().lower()
    if "/" in target:
        target = target.rsplit("/", 1)[-1]
    for pfx in ("us.anthropic.", "eu.anthropic.", "apac.anthropic.", "anthropic.", "openai.", "google."):
        if target.startswith(pfx):
            target = target[len(pfx):]
            break
    return target


def _extract_plain_text(val: Any) -> str:
    """Extract plain text from string, list of text/content blocks, or dict, ignoring cache_control."""
    if isinstance(val, str):
        return val
    if isinstance(val, list):
        parts: list[str] = []
        for item in val:
            if isinstance(item, str):
                parts.append(item)
            elif isinstance(item, dict):
                # Ignore non-text metadata such as `cache_control`; extract only text content.
                block_type = str(item.get("type") or "").lower()
                if block_type in {"", "text", "input_text", "output_text"}:
                    text = item.get("text")
                    if isinstance(text, str) and text:
                        parts.append(text)
                        continue
                content = item.get("content")
                if isinstance(content, (str, list, dict)):
                    extracted = _extract_plain_text(content)
                    if extracted:
                        parts.append(extracted)
                        continue
                if not block_type and isinstance(item.get("text"), str):
                    parts.append(item["text"])
        return " ".join(p for p in parts if p)
    if isinstance(val, dict):
        text = val.get("text")
        if isinstance(text, str) and text:
            return text
        content = val.get("content")
        if isinstance(content, (str, list, dict)):
            return _extract_plain_text(content)
    return ""


def _normalize_prefix(text: str) -> str:
    return _WHITESPACE_RE.sub(" ", text or "").strip()[:_PREFIX_CHARS]


def _extract_content_prefix(parsed: dict[str, Any]) -> str:
    """Extract stable system + first non-system plain text prefix across Anthropic, OpenAI Chat, Responses & Gemini."""
    parts: list[str] = []

    # 1. Top-level system / instructions (Anthropic `system`, OpenAI Responses `instructions`, Gemini `systemInstruction`)
    top_sys = _extract_plain_text(
        parsed.get("system") or parsed.get("instructions") or parsed.get("systemInstruction")
    )
    if top_sys:
        parts.append(top_sys)

    # 2. OpenAI Chat / Anthropic `messages`
    msgs = parsed.get("messages")
    if isinstance(msgs, list) and msgs:
        if not top_sys:
            for m in msgs:
                if isinstance(m, dict) and str(m.get("role") or "").lower() in {"system", "developer"}:
                    sys_txt = _extract_plain_text(m.get("content"))
                    if sys_txt:
                        parts.append(sys_txt)
                    break
        for m in msgs:
            if isinstance(m, dict) and str(m.get("role") or "").lower() not in {"system", "developer"}:
                first_txt = _extract_plain_text(m.get("content"))
                if first_txt:
                    parts.append(first_txt)
                break
        return _normalize_prefix(" ".join(parts))

    # 3. OpenAI Responses `input` (Codex CLI)
    inp = parsed.get("input")
    if isinstance(inp, str) and inp.strip():
        parts.append(inp)
        return _normalize_prefix(" ".join(parts))
    if isinstance(inp, list) and inp:
        if not top_sys:
            for item in inp:
                if isinstance(item, dict) and str(item.get("role") or "").lower() in {"system", "developer"}:
                    sys_txt = _extract_plain_text(item.get("content"))
                    if sys_txt:
                        parts.append(sys_txt)
                    break
        for item in inp:
            if isinstance(item, str) and item.strip():
                parts.append(item)
                break
            if isinstance(item, dict):
                role = str(item.get("role") or "").lower()
                if role in {"system", "developer"}:
                    continue
                txt = _extract_plain_text(item.get("content") if "content" in item else item)
                if txt:
                    parts.append(txt)
                    break
        return _normalize_prefix(" ".join(parts))

    # 4. Gemini `contents`
    contents = parsed.get("contents")
    if isinstance(contents, list) and contents:
        for item in contents:
            if isinstance(item, dict):
                txt = _extract_plain_text(item.get("parts") or item.get("content"))
                if txt:
                    parts.append(txt)
                    break
    elif isinstance(contents, str) and contents.strip():
        parts.append(contents)

    return _normalize_prefix(" ".join(parts))


def extract_session_fingerprint(
    headers: Mapping[str, str],
    raw_body: bytes,
    *,
    api_key_id: str | int = "",
    model: str = "",
) -> tuple[str, int | None]:
    """Return ``(session_fp, sticky_ttl_hint_seconds)``.

    ``sticky_ttl_hint_seconds`` returns ``3600`` when Anthropic 1-hour ephemeral
    Prompt Caching (`"ttl": "1h"`) is detected in the payload, else ``None``.
    """
    ttl_hint: int | None = None
    if raw_body and b'"1h"' in raw_body and b"cache_control" in raw_body:
        ttl_hint = 3600

    parsed: dict[str, Any] | None = None
    if raw_body:
        try:
            obj = json.loads(raw_body)
            if isinstance(obj, dict):
                parsed = obj
        except (ValueError, RecursionError):
            parsed = None

    eff_model = _normalize_model_id(model or (str(parsed.get("model") or "") if parsed else ""))
    scope_prefix = f"k={api_key_id}|m={eff_model}|" if (api_key_id != "" or eff_model) else ""

    # 1. Explicit session headers (highest priority: X-Session-ID, X-Conversation-ID, ...)
    lowered = {k.lower(): v for k, v in headers.items()}
    for h in _SESSION_HEADERS:
        val = _sanitize_token(str(lowered.get(h) or ""))
        if val:
            return _short_hash(f"hdr:{scope_prefix}{val}"), ttl_hint

    if parsed is None:
        return "default", ttl_hint

    # 2. Anthropic / SDK native metadata session tag (e.g. Claude Code `metadata.user_id`)
    meta = parsed.get("metadata")
    if isinstance(meta, dict):
        uid = _sanitize_token(str(meta.get("user_id") or meta.get("session_id") or ""))
        if uid:
            return _short_hash(f"meta:{scope_prefix}{uid}"), ttl_hint
    user_tag = _sanitize_token(str(parsed.get("user") or ""))
    if user_tag and len(user_tag) >= 4:
        return _short_hash(f"user:{scope_prefix}{user_tag}"), ttl_hint

    # 3. Deterministic content-prefix fallback (normalized whitespace, first 512 chars)
    prefix = _extract_content_prefix(parsed)
    if not prefix:
        return "default", ttl_hint
    return _short_hash(f"pfx:{scope_prefix}{prefix}"), ttl_hint
