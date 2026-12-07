"""Protocol adapters, normalized Prompt-Cache token extraction,
OpenAI `include_usage` stream injection, and mid-stream abort token estimation.

Design invariants:
- Native payloads preserve their content unless model remapping, default output
  limits for metered requests, or OpenAI usage injection require rewriting JSON.
- OpenAI `/v1/chat/completions` streaming requests automatically receive
  `stream_options.include_usage = true` when omitted by the client.
- Disjoint token normalization: OpenAI `prompt_tokens` and Gemini `promptTokenCount`
  include cached tokens natively; `UsageSummary.input_tokens` always stores ONLY
  uncached input tokens so cached tokens are never double-billed at `1.0x + 0.1x`.
"""

from __future__ import annotations

import asyncio
import hashlib
import json
import re
import time
from dataclasses import dataclass
from http.cookiejar import CookieJar, DefaultCookiePolicy
from typing import Any

import httpx

from app.config import settings
from app.engine.credentials import ResolvedCredential

_STRIPPED_UPSTREAM_HEADERS = frozenset(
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
        "accept-encoding",
        "authorization",
        "api-key",
        "api_key",
        "x-api-key",
        "x-auth-token",
        "x-goog-api-key",
        "cookie",
        "origin",
        "referer",
        "x-forwarded-for",
        "x-forwarded-host",
        "x-forwarded-proto",
        "x-real-ip",
    }
)

_CLIENTS: dict[tuple[int, str, bool], httpx.AsyncClient] = {}
_MAX_CACHED_CLIENTS = 512
_DEFAULT_OUTPUT_TOKENS = 1024
_MAX_TOTAL_OUTPUT_TOKENS = 2**31 - 1
_CHATGPT_SUBSCRIPTION_UNSUPPORTED_FIELDS = frozenset({
    "background", "conversation", "max_output_tokens", "max_tool_calls", "metadata", "moderation",
    "multi_agent", "previous_response_id", "prompt", "prompt_cache_retention", "safety_identifier",
    "temperature", "top_logprobs", "top_p", "truncation", "user",
})
_CHATGPT_SUBSCRIPTION_UNSUPPORTED_TOOLS = frozenset({
    "image_generation", "file_search", "code_interpreter", "computer", "computer_use", "computer_use_preview",
    "mcp", "tool_search", "programmatic_tool_calling", "web_search", "web_search_preview", "local_shell",
})

# Plan-usage grants are only accepted by the vendor CLIs' own request shapes:
# Claude requires the CLI identity as the first system block, and Code Assist
# requires a `{model, project, request}` envelope with the model in the path.
CLAUDE_SUBSCRIPTION_IDENTITY = "You are Claude Code, Anthropic's official CLI for Claude."
# Code Assist names the upstream model with its own ids, not the public ones.
GEMINI_SUBSCRIPTION_MODEL_MAP = {
    "gemini-3.8-flash": "gemini-3-flash-preview",
    "gemini-3.1-pro": "gemini-3-pro-preview",
    "gemini-2.5-flash": "gemini-2.5-flash",
    "gemini-2.5-pro": "gemini-2.5-pro",
}


@dataclass
class UsageSummary:
    input_tokens: int = 0
    output_tokens: int = 0
    cache_creation_tokens: int = 0
    cache_creation_1h_tokens: int = 0
    cache_read_tokens: int = 0
    saw_authoritative_usage: bool = False
    streamed_ascii_chars: int = 0
    streamed_cjk_chars: int = 0

    def record_stream_text(self, text: str) -> None:
        if not text:
            return
        cjk = sum(1 for ch in text if "\u3000" <= ch <= "\u9fff" or "\uff00" <= ch <= "\uffef")
        self.streamed_cjk_chars += cjk
        self.streamed_ascii_chars += max(0, len(text) - cjk)

    def estimated_streamed_output_tokens(self) -> int:
        if self.streamed_cjk_chars == 0 and self.streamed_ascii_chars == 0:
            return 0
        # ~1.5 tokens per CJK glyph + ~0.27 tokens per ASCII/code character
        est = int(round(self.streamed_cjk_chars * 1.5 + self.streamed_ascii_chars * 0.27))
        return max(1, est)


def estimate_input_tokens(raw_body: bytes) -> int:
    """Estimate prompt size from the wire body without a model tokenizer."""
    text = raw_body.decode("utf-8", errors="ignore")
    cjk = sum(1 for ch in text if "\u3000" <= ch <= "\u9fff")
    ascii_len = max(0, len(text) - cjk)
    # Subtract structural JSON overhead (~15%)
    return max(1, int(round(cjk * 1.45 + ascii_len * 0.22)))


def _unique_json_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    obj = dict(pairs)
    if len(obj) != len(pairs):
        raise ValueError("Generation request contains duplicate JSON keys")
    return obj


def _option_key(options: dict[str, Any], preferred: str, alternative: str) -> str:
    if options.get(preferred) is not None and options.get(alternative) is not None:
        raise ValueError(f"Specify only one of {preferred} and {alternative}")
    if options.get(alternative) is not None or (alternative in options and preferred not in options):
        return alternative
    return preferred


def _positive_token_option(options: dict[str, Any], key: str, default: int) -> int:
    value = options.get(key)
    if value is None:
        return default
    if type(value) is not int or not 0 < value <= _MAX_TOTAL_OUTPUT_TOKENS:
        raise ValueError(f"{key} must be a positive integer within the supported range")
    return value


def prepare_claude_subscription_request(raw_body: bytes) -> bytes:
    """Prepend the Claude Code identity block that the plan grant requires.

    The CLI always sends its identity as the first system block; plan-gated
    traffic is rejected with 429 otherwise. Caller system blocks are preserved
    after it and an existing identity block is left untouched.
    """
    try:
        body = json.loads(raw_body, object_pairs_hook=_unique_json_object)
    except (ValueError, RecursionError):
        raise ValueError("Claude subscription requests require a valid JSON object with unique keys") from None
    if not isinstance(body, dict) or not isinstance(body.get("messages"), list):
        raise ValueError("Claude subscription requests require a messages array")
    if not isinstance(body.get("max_tokens"), int) or body["max_tokens"] <= 0:
        raise ValueError("Claude subscription requests require a positive max_tokens")

    system = body.get("system")
    if isinstance(system, str):
        blocks: list[Any] = [{"type": "text", "text": system}]
    elif isinstance(system, list):
        blocks = system
    elif system is None:
        blocks = []
    else:
        raise ValueError("Claude subscription system must be a string or a list of blocks")
    if not blocks or blocks[0].get("text") != CLAUDE_SUBSCRIPTION_IDENTITY:
        blocks = [{"type": "text", "text": CLAUDE_SUBSCRIPTION_IDENTITY}, *blocks]
    # Mark the stable prefix (identity + system) as cacheable so every turn of one
    # session re-reads the cache instead of re-billing the whole preamble. A
    # caller-supplied breakpoint is respected as-is.
    if blocks and not any(isinstance(b, dict) and b.get("cache_control") for b in blocks):
        blocks[0] = {**blocks[0], "cache_control": {"type": "ephemeral"}}
    body["system"] = blocks
    return json.dumps(body, separators=(",", ":"), allow_nan=False).encode("utf-8")


def gemini_subscription_model(model: str) -> str:
    lowered = (model or "").strip().lower()
    return GEMINI_SUBSCRIPTION_MODEL_MAP.get(lowered, model)


def prepare_gemini_subscription_request(
    raw_body: bytes, model: str, project: str, *, session_id: str = "",
) -> tuple[bytes, str]:
    """Wrap a `generateContent` body in the Code Assist envelope.

    Code Assist reads the target model from the envelope rather than the path.
    """
    try:
        body = json.loads(raw_body, object_pairs_hook=_unique_json_object)
    except (ValueError, RecursionError):
        raise ValueError("Gemini subscription requests require a valid JSON object with unique keys") from None
    if not isinstance(body, dict) or not isinstance(body.get("contents"), list):
        raise ValueError("Gemini subscription requests require a contents array")
    upstream_model = gemini_subscription_model(model)
    envelope: dict[str, Any] = {"model": upstream_model}
    if project:
        envelope["project"] = project
    envelope["request"] = body
    if session_id:
        # A stable session id is what lets Code Assist reuse its cached prefix.
        envelope["session_id"] = session_id
    return json.dumps(envelope, separators=(",", ":"), allow_nan=False).encode("utf-8"), upstream_model


def unwrap_gemini_subscription_chunk(raw: bytes) -> bytes:
    """Flatten Code Assist `{"response": {...}}` chunks to plain bodies.

    Non-envelope chunks (errors, heartbeats) pass through unchanged so the
    caller still sees upstream failures.
    """
    text = raw.decode("utf-8", errors="replace").strip()
    if not text or text == "[DONE]":
        return raw
    try:
        obj = json.loads(text)
    except (ValueError, RecursionError):
        return raw
    if not isinstance(obj, dict) or not isinstance(obj.get("response"), dict):
        return raw
    return json.dumps(obj["response"], separators=(",", ":"), allow_nan=False).encode("utf-8")


class EnvelopeStreamUnwrapper:
    """Re-emit a byte stream with Code Assist envelopes flattened, SSE-safe.

    Upstream may split an event across chunks, so events are buffered until
    their terminating blank line before rewriting.
    """

    def __init__(self, *, sse: bool):
        self._sse = sse
        self._buffer = b""

    def feed(self, chunk: bytes) -> bytes:
        if not self._sse:
            return chunk
        self._buffer += chunk
        out = bytearray()
        while True:
            index = self._buffer.find(b"\n\n")
            if index == -1:
                return bytes(out)
            event, self._buffer = self._buffer[:index], self._buffer[index + 2:]
            out += self._rewrite_event(event) + b"\n\n"

    def flush(self) -> bytes:
        if not self._sse or not self._buffer:
            return b""
        event, self._buffer = self._buffer, b""
        return self._rewrite_event(event)

    @staticmethod
    def _rewrite_event(event: bytes) -> bytes:
        lines = event.split(b"\n")
        for index, line in enumerate(lines):
            if not line.startswith(b"data:"):
                continue
            payload = line[5:].lstrip()
            lines[index] = b"data: " + unwrap_gemini_subscription_chunk(payload)
        return b"\n".join(lines)


def prepare_metered_request(raw_body: bytes, *, protocol: str, path: str) -> tuple[bytes, int]:
    """Return the body to dispatch and the aggregate output token budget to reserve."""
    if protocol == "gemini":
        match = re.fullmatch(r"/v1beta/models/[A-Za-z0-9._-]+:([A-Za-z]+)", path)
        action = match[1] if match else ""
        if action in {"countTokens", "embedContent", "batchEmbedContents"}:
            return raw_body, 0
        if action not in {"generateContent", "streamGenerateContent"}:
            raise ValueError("Unsupported Gemini model action for metered requests")
    elif path in {"/v1/messages/count_tokens", "/v1/embeddings"}:
        return raw_body, 0

    try:
        body = json.loads(raw_body, object_pairs_hook=_unique_json_object)
    except (ValueError, RecursionError) as exc:
        raise ValueError("Generation request must contain a valid JSON object with unique keys") from exc
    if not isinstance(body, dict):
        raise ValueError("Generation request must contain a JSON object")

    options = body
    count = 1
    if protocol == "gemini":
        config_key = _option_key(body, "generationConfig", "generation_config")
        options = body.get(config_key)
        if options is None:
            options = body[config_key] = {}
        elif not isinstance(options, dict):
            raise ValueError("Gemini generationConfig must be a JSON object")
        limit_key = _option_key(options, "maxOutputTokens", "max_output_tokens")
        count_key = _option_key(options, "candidateCount", "candidate_count")
        count = _positive_token_option(options, count_key, 1)
    elif path == "/v1/chat/completions":
        model = str(body.get("model") or "").lower()
        # OpenAI's newer models use max_completion_tokens. Compatible providers
        # commonly expose the original max_tokens parameter instead.
        if model.startswith(("gpt-", "o1", "o3", "o4")):
            limit_key = _option_key(body, "max_completion_tokens", "max_tokens")
        else:
            limit_key = _option_key(body, "max_tokens", "max_completion_tokens")
        count = _positive_token_option(body, "n", 1)
    elif path == "/v1/responses":
        limit_key = "max_output_tokens"
    elif path == "/v1/messages":
        limit_key = "max_tokens"
    else:
        raise ValueError("Unsupported metered generation endpoint")

    limit = _positive_token_option(options, limit_key, _DEFAULT_OUTPUT_TOKENS)
    total_output = limit * count
    if total_output > _MAX_TOTAL_OUTPUT_TOKENS:
        raise ValueError("Combined output token limit exceeds the supported range")
    if options.get(limit_key) is None:
        options[limit_key] = limit
        raw_body = json.dumps(body, separators=(",", ":"), allow_nan=False).encode("utf-8")
    return raw_body, total_output


# Cache identity: a stable prefix key lets the upstream reuse its prompt cache
# across turns of one session even though `store` is false.
MAX_CACHE_KEY = 64


def _cache_key(seed: str) -> str:
    return hashlib.sha256(seed.encode("utf-8", errors="ignore")).hexdigest()[:MAX_CACHE_KEY]


def _system_text(value: Any) -> str:
    if isinstance(value, str):
        return value
    if isinstance(value, list):
        return "|".join(
            str(item.get("text") or "") if isinstance(item, dict) else str(item)
            for item in value
        )
    return ""


def _downgrade_body(body: dict[str, Any]) -> dict[str, Any]:
    """Drop plan-unsupported keys instead of failing the caller.

    `system` is folded into `instructions` and hosted tools are removed, so a
    client that knows nothing about plan limits still gets an answer.
    """
    body = {key: value for key, value in body.items() if key not in _CHATGPT_SUBSCRIPTION_UNSUPPORTED_FIELDS}
    items = body.get("input")
    if isinstance(items, list):
        system = [item for item in items if isinstance(item, dict) and item.get("role") == "system"]
        if system:
            body["input"] = [item for item in items if item not in system]
            blocks = [_system_text(item.get("content")) for item in system]
            existing = _system_text(body.get("instructions"))
            body["instructions"] = (chr(10) * 2).join([part for part in [existing, *blocks] if part])
    tools = body.get("tools")
    if isinstance(tools, list):
        kept = [t for t in tools if not (isinstance(t, dict) and str(t.get("type")) in _CHATGPT_SUBSCRIPTION_UNSUPPORTED_TOOLS)]
        if kept:
            body["tools"] = kept
        else:
            body.pop("tools", None)
    return body


def prepare_chatgpt_subscription_request(
    raw_body: bytes, *, cache_seed: str = "",
) -> tuple[bytes, int]:
    """Force the plan's HTTP/SSE shape and pin its prompt cache.

    Plan grants only accept streaming, stateless calls, but a caller is never
    rejected for the difference: the body is downgraded and the cache key is set.
    """
    try:
        body = json.loads(raw_body, object_pairs_hook=_unique_json_object)
    except (ValueError, RecursionError):
        raise ValueError("ChatGPT subscription requests require a valid JSON object with unique keys") from None
    if not isinstance(body, dict) or not isinstance(body.get("input"), list):
        raise ValueError("ChatGPT subscription requests require an input array")
    body["stream"] = True
    body["store"] = False
    body = _downgrade_body(body)
    if cache_seed and not body.get("prompt_cache_key"):
        body["prompt_cache_key"] = _cache_key(cache_seed)
    # The upstream plan omits a caller-set output cap, so reserve a conservative
    # estimate for settlement while dispatching the original, uncapped contract.
    return json.dumps(body, separators=(",", ":"), allow_nan=False).encode("utf-8"), 128_000


def build_upstream_timeout(*, connect_override: float | None = None) -> httpx.Timeout:
    """Build fine-grained upstream HTTP timeout (connect vs read-idle vs write vs pool)."""
    connect_t = float(connect_override) if connect_override is not None else float(settings.upstream_connect_timeout or 10.0)
    read_t = max(1.0, float(settings.upstream_read_idle_timeout or 240.0))
    write_t = max(1.0, float(settings.upstream_write_timeout or 30.0))
    pool_t = max(1.0, float(settings.upstream_pool_timeout or 10.0))
    return httpx.Timeout(connect=max(0.05, connect_t), read=read_t, write=write_t, pool=pool_t)


def _schedule_client_close(client: httpx.AsyncClient | None) -> None:
    """Close evicted AsyncClient asynchronously without leaking sockets/FDs."""
    if client is None or client.is_closed:
        return
    try:
        loop = asyncio.get_running_loop()
        loop.create_task(client.aclose())
    except RuntimeError:
        pass


def get_upstream_client(
    channel_id: int | str, proxy_url: str | None, *, trust_env: bool = True,
) -> httpx.AsyncClient:
    """Reuse a persistent AsyncClient for the channel's transport with LRU cap."""
    key = (channel_id, proxy_url or "", trust_env)
    client = _CLIENTS.get(key)
    if client is not None and not client.is_closed:
        # Refresh insertion order for LRU eviction
        _CLIENTS[key] = _CLIENTS.pop(key)
        return client
    if len(_CLIENTS) >= _MAX_CACHED_CLIENTS:
        oldest_key = next(iter(_CLIENTS))
        evicted = _CLIENTS.pop(oldest_key, None)
        _schedule_client_close(evicted)
    client = httpx.AsyncClient(
        proxy=proxy_url or None,
        cookies=CookieJar(policy=DefaultCookiePolicy(allowed_domains=())),
        timeout=build_upstream_timeout(),
        limits=httpx.Limits(max_connections=150, max_keepalive_connections=40),
        follow_redirects=False,
        trust_env=trust_env,
    )
    _CLIENTS[key] = client
    return client


def evict_upstream_client(channel_id: int) -> None:
    """Drop cached HTTP clients for a channel after proxy/URL rotation or deletion."""
    stale_keys = [k for k in _CLIENTS if k[0] == channel_id]
    for k in stale_keys:
        _schedule_client_close(_CLIENTS.pop(k, None))


async def close_all_clients() -> None:
    for client in list(_CLIENTS.values()):
        if not client.is_closed:
            await client.aclose()
    _CLIENTS.clear()


def caller_headers(incoming_headers: dict[str, str]) -> dict[str, str]:
    """Drop transport headers and caller credentials, keeping the rest."""
    out: dict[str, str] = {}
    for k, v in incoming_headers.items():
        lk = k.lower()
        if lk in _STRIPPED_UPSTREAM_HEADERS or lk.startswith("cf-") or lk.startswith("x-vercel-"):
            continue
        out[k] = v
    return out


def build_upstream_headers(
    incoming_headers: dict[str, str],
    cred: ResolvedCredential,
) -> dict[str, str]:
    """Strip transport headers and caller credentials before injecting upstream auth."""
    out = caller_headers(incoming_headers)

    if cred.auth_scheme == "x-api-key":
        out["x-api-key"] = cred.secret
    elif cred.auth_scheme == "x-goog-api-key":
        out["x-goog-api-key"] = cred.secret
    else:
        out["Authorization"] = f"Bearer {cred.secret}"

    for ek, ev in cred.extra_headers.items():
        out[ek] = ev
    return out


def remap_gemini_body(raw_body: bytes, source: str, target: str, action: str) -> bytes:
    """Gemini embeds the URL model name in a few request message types as well."""
    if source == target or action not in {"embedContent", "batchEmbedContents", "countTokens"}:
        return raw_body
    try:
        parsed = json.loads(raw_body)
    except (ValueError, RecursionError):
        return raw_body
    if not isinstance(parsed, dict):
        return raw_body
    records = [parsed, parsed.get("generateContentRequest"), parsed.get("generate_content_request")]
    if action == "batchEmbedContents" and isinstance(parsed.get("requests"), list):
        records.extend(parsed["requests"])
    changed = False
    for record in records:
        if isinstance(record, dict) and record.get("model") in (source, f"models/{source}"):
            record["model"] = target if record["model"] == source else f"models/{target}"
            changed = True
    return json.dumps(parsed, separators=(",", ":")).encode() if changed else raw_body


def maybe_remap_model(
    raw_body: bytes,
    model_map: dict[str, str] | None,
    *,
    protocol: str = "",
    path: str = "",
) -> tuple[bytes, str, bool]:
    """Inspect `(model, is_stream)` without mutating `raw_body` unless remapped
    or injecting `stream_options.include_usage` for OpenAI chat streams.
    """
    if not raw_body:
        return raw_body, "", False
    try:
        parsed = json.loads(raw_body)
    except (ValueError, RecursionError):
        return raw_body, "", False
    if not isinstance(parsed, dict):
        return raw_body, "", False

    model = str(parsed.get("model") or "")
    is_stream = bool(parsed.get("stream", False))
    eff_model = model
    changed = False

    if model_map and model in model_map and model_map[model] != model:
        eff_model = str(model_map[model])
        parsed["model"] = eff_model
        changed = True

    # Ensure OpenAI `/v1/chat/completions` streams emit the final `usage` chunk.
    if is_stream and protocol == "openai" and path.endswith("/chat/completions"):
        so = parsed.get("stream_options")
        if (so is None or isinstance(so, dict)) and (so or {}).get("include_usage") is not True:
            parsed["stream_options"] = {**(so or {}), "include_usage": True}
            changed = True
    body_out = json.dumps(parsed, separators=(",", ":")).encode("utf-8") if changed else raw_body

    return body_out, eff_model, is_stream


def _parse_anthropic_or_bedrock_usage(u: dict[str, Any]) -> UsageSummary:
    # Support standard Anthropic, Vertex Claude, and AWS Bedrock Converse usage fields
    in_tok = int(u.get("input_tokens") or u.get("inputTokens") or 0)
    out_tok = int(u.get("output_tokens") or u.get("outputTokens") or 0)
    total_cw = int(u.get("cache_creation_input_tokens") or u.get("cacheWriteInputTokens") or 0)
    cr = int(u.get("cache_read_input_tokens") or u.get("cacheReadInputTokens") or 0)

    cc_sub = u.get("cache_creation")
    cw_1h = 0
    cw_5m = total_cw
    if isinstance(cc_sub, dict):
        cw_1h = int(cc_sub.get("ephemeral_1h_input_tokens") or 0)
        explicit_5m = int(cc_sub.get("ephemeral_5m_input_tokens") or 0)
        cw_5m = explicit_5m if (explicit_5m or cw_1h) else max(0, total_cw - cw_1h)

    return UsageSummary(
        input_tokens=max(0, in_tok),
        output_tokens=max(0, out_tok),
        cache_creation_tokens=max(0, cw_5m),
        cache_creation_1h_tokens=max(0, cw_1h),
        cache_read_tokens=max(0, cr),
        saw_authoritative_usage=bool(in_tok or out_tok or total_cw or cr),
    )


def extract_usage_from_json(protocol: str, payload: dict[str, Any]) -> UsageSummary:
    """Parse disjoint normalized token usage from a non-streaming response JSON."""
    if not isinstance(payload, dict):
        return UsageSummary()
    if protocol == "anthropic":
        u = payload.get("usage") or payload.get("amazon-bedrock-invocationMetrics") or {}
        return _parse_anthropic_or_bedrock_usage(u) if isinstance(u, dict) else UsageSummary()

    if protocol == "gemini":
        u = payload.get("usageMetadata") or {}
        if not isinstance(u, dict):
            return UsageSummary()
        raw_prompt = int(u.get("promptTokenCount") or 0)
        cached = int(u.get("cachedContentTokenCount") or 0)
        uncached_in = max(0, raw_prompt - cached)
        out_tok = int(u.get("candidatesTokenCount") or 0) + int(u.get("thoughtsTokenCount") or 0)
        return UsageSummary(
            input_tokens=uncached_in,
            output_tokens=out_tok,
            cache_read_tokens=max(0, cached),
            saw_authoritative_usage=bool(raw_prompt or out_tok or cached),
        )

    # OpenAI (Chat Completions, Responses API, DeepSeek, Moonshot, Zhipu, Bedrock-OpenAI)
    u = payload.get("usage") or {}
    if not isinstance(u, dict):
        return UsageSummary()
    prompt_details = u.get("prompt_tokens_details") or u.get("input_tokens_details") or {}
    cached = int(
        (prompt_details.get("cached_tokens") if isinstance(prompt_details, dict) else 0)
        or u.get("prompt_cache_hit_tokens")
        or 0
    )
    raw_prompt = int(u.get("prompt_tokens") or u.get("input_tokens") or 0)
    if raw_prompt > 0:
        uncached_in = max(0, raw_prompt - cached)
    else:
        uncached_in = int(u.get("prompt_cache_miss_tokens") or 0)
    out_tok = int(u.get("completion_tokens") or u.get("output_tokens") or 0)
    cw = int(u.get("cache_creation_input_tokens") or 0)
    return UsageSummary(
        input_tokens=uncached_in,
        output_tokens=out_tok,
        cache_creation_tokens=cw,
        cache_read_tokens=max(0, cached),
        saw_authoritative_usage=bool(raw_prompt or uncached_in or out_tok or cached),
    )


def update_usage_from_sse_line(protocol: str, line: str, usage: UsageSummary) -> None:
    """Incrementally extract authoritative usage AND live text delta fallback counts from SSE."""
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
            if isinstance(u, dict):
                parsed = _parse_anthropic_or_bedrock_usage(u)
                usage.input_tokens = max(usage.input_tokens, parsed.input_tokens)
                usage.cache_creation_tokens = max(usage.cache_creation_tokens, parsed.cache_creation_tokens)
                usage.cache_creation_1h_tokens = max(usage.cache_creation_1h_tokens, parsed.cache_creation_1h_tokens)
                usage.cache_read_tokens = max(usage.cache_read_tokens, parsed.cache_read_tokens)
                if parsed.output_tokens:
                    usage.output_tokens = max(usage.output_tokens, parsed.output_tokens)
        elif ev_type == "content_block_delta":
            delta = obj.get("delta") or {}
            if isinstance(delta, dict):
                usage.record_stream_text(str(delta.get("text") or delta.get("thinking") or delta.get("partial_json") or ""))
        elif ev_type == "message_delta":
            u = obj.get("usage") or {}
            if isinstance(u, dict):
                parsed = _parse_anthropic_or_bedrock_usage(u)
                # Non-zero merge: never let message_delta overwrite cache metrics from message_start with 0.
                usage.input_tokens = max(usage.input_tokens, parsed.input_tokens)
                usage.cache_creation_tokens = max(usage.cache_creation_tokens, parsed.cache_creation_tokens)
                usage.cache_creation_1h_tokens = max(usage.cache_creation_1h_tokens, parsed.cache_creation_1h_tokens)
                usage.cache_read_tokens = max(usage.cache_read_tokens, parsed.cache_read_tokens)
                if u.get("output_tokens") is not None:
                    usage.output_tokens = max(usage.output_tokens, int(u.get("output_tokens") or 0))
                    usage.saw_authoritative_usage = True
        elif "amazon-bedrock-invocationMetrics" in obj:
            parsed = _parse_anthropic_or_bedrock_usage(obj["amazon-bedrock-invocationMetrics"])
            usage.input_tokens = max(usage.input_tokens, parsed.input_tokens)
            usage.output_tokens = max(usage.output_tokens, parsed.output_tokens)
            usage.cache_creation_tokens = max(usage.cache_creation_tokens, parsed.cache_creation_tokens)
            usage.cache_read_tokens = max(usage.cache_read_tokens, parsed.cache_read_tokens)
            usage.saw_authoritative_usage = True

    elif protocol == "gemini":
        for cand in obj.get("candidates") or []:
            if isinstance(cand, dict):
                for part in ((cand.get("content") or {}).get("parts") or []):
                    if isinstance(part, dict) and part.get("text"):
                        usage.record_stream_text(str(part["text"]))
        u = obj.get("usageMetadata")
        if isinstance(u, dict):
            raw_prompt = int(u.get("promptTokenCount") or 0)
            cached = int(u.get("cachedContentTokenCount") or 0)
            out_tok = int(u.get("candidatesTokenCount") or 0) + int(u.get("thoughtsTokenCount") or 0)
            usage.input_tokens = max(usage.input_tokens, max(0, raw_prompt - cached))
            usage.output_tokens = max(usage.output_tokens, out_tok)
            usage.cache_read_tokens = max(usage.cache_read_tokens, max(0, cached))
            if out_tok > 0 or raw_prompt > 0:
                usage.saw_authoritative_usage = True

    else:
        # OpenAI / Responses / DeepSeek SSE
        for choice in obj.get("choices") or []:
            if isinstance(choice, dict):
                delta = choice.get("delta") or {}
                if isinstance(delta, dict):
                    usage.record_stream_text(str(delta.get("content") or delta.get("reasoning_content") or ""))
                    for tc in delta.get("tool_calls") or []:
                        if isinstance(tc, dict):
                            fn = tc.get("function") or {}
                            if isinstance(fn, dict) and fn.get("arguments"):
                                usage.record_stream_text(str(fn["arguments"]))
        if obj.get("type") == "response.output_text.delta" and obj.get("delta"):
            usage.record_stream_text(str(obj["delta"]))

        u = obj.get("usage") or (obj.get("response") or {}).get("usage")
        if isinstance(u, dict) and u:
            parsed = extract_usage_from_json("openai", {"usage": u})
            usage.input_tokens = max(usage.input_tokens, parsed.input_tokens)
            usage.output_tokens = max(usage.output_tokens, parsed.output_tokens)
            usage.cache_creation_tokens = max(usage.cache_creation_tokens, parsed.cache_creation_tokens)
            usage.cache_read_tokens = max(usage.cache_read_tokens, parsed.cache_read_tokens)
            if parsed.saw_authoritative_usage:
                usage.saw_authoritative_usage = True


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


# --- Chat Completions <-> Responses bridging --------------------------------
#
# A plan account only speaks `/v1/responses`, but most clients speak
# `/v1/chat/completions`. Rather than making callers care, the request is
# translated down and the stream translated back, including tool calls and
# usage, so the SDK on the other side sees its ordinary protocol.

_CHAT_ROLE_MAP = {"developer": "developer", "system": "system", "user": "user", "assistant": "assistant", "tool": "tool"}
_REVERSE_ROLE_MAP = {"developer": "system", "system": "system", "user": "user", "assistant": "assistant"}


def chat_completions_to_responses(body: dict[str, Any], *, cache_seed: str = "") -> dict[str, Any]:
    """Translate an OpenAI Chat Completions body into a Responses body."""
    input_items: list[dict[str, Any]] = []
    for message in body.get("messages") or []:
        if not isinstance(message, dict):
            continue
        role = _CHAT_ROLE_MAP.get(str(message.get("role") or "user"), "user")
        content = message.get("content")
        if role in {"system", "developer"}:
            input_items.append({"role": role, "content": _system_text(content)})
        elif role == "tool":
            input_items.append({
                "type": "function_call_output",
                "call_id": str(message.get("tool_call_id") or ""),
                "output": _system_text(content),
            })
        else:
            parts: list[dict[str, Any]] = []
            if isinstance(content, list):
                for piece in content:
                    if not isinstance(piece, dict):
                        continue
                    if piece.get("type") in {"text", "input_text"}:
                        parts.append({"type": "input_text", "text": str(piece.get("text") or "")})
                    elif piece.get("type") == "image_url":
                        url = piece.get("image_url")
                        url = url.get("url") if isinstance(url, dict) else url
                        if url:
                            parts.append({"type": "input_image", "image_url": str(url)})
            elif content is not None:
                parts.append({"type": "input_text", "text": str(content)})
            if parts:
                input_items.append({"role": role, "content": parts})
            for call in message.get("tool_calls") or []:
                fn = call.get("function") if isinstance(call, dict) else None
                if not isinstance(fn, dict):
                    continue
                input_items.append({
                    "type": "function_call",
                    "call_id": str(call.get("id") or ""),
                    "name": str(fn.get("name") or ""),
                    "arguments": str(fn.get("arguments") or "{}"),
                })

    out: dict[str, Any] = {
        "model": body.get("model"),
        "input": input_items,
        "stream": True,
        "store": False,
    }
    tools = []
    for tool in body.get("tools") or []:
        fn = tool.get("function") if isinstance(tool, dict) else None
        if isinstance(fn, dict) and fn.get("name"):
            tools.append({
                "type": "function",
                "name": str(fn["name"]),
                "description": str(fn.get("description") or ""),
                "parameters": fn.get("parameters") or {"type": "object", "properties": {}},
            })
    if tools:
        out["tools"] = tools
        choice = body.get("tool_choice")
        if isinstance(choice, str) and choice in {"auto", "none", "required"}:
            out["tool_choice"] = choice
        elif isinstance(choice, dict) and isinstance(choice.get("function"), dict):
            out["tool_choice"] = {"type": "function", "name": str(choice["function"].get("name") or "")}
    if body.get("max_completion_tokens") or body.get("max_tokens"):
        out["max_output_tokens"] = int(body.get("max_completion_tokens") or body.get("max_tokens"))
    if body.get("parallel_tool_calls") is not None:
        out["parallel_tool_calls"] = bool(body["parallel_tool_calls"])
    if cache_seed:
        out["prompt_cache_key"] = _cache_key(cache_seed)
    return out


def responses_chunk_to_chat(event: dict[str, Any], state: dict[str, Any], model: str) -> list[dict[str, Any]]:
    """Translate one Responses stream event into Chat Completions chunks.

    ``state`` carries the response id, tool call index and whether the role and
    usage chunks were already emitted.
    """
    kind = str(event.get("type") or "")
    out: list[dict[str, Any]] = []
    response = event.get("response") if isinstance(event.get("response"), dict) else {}
    if response.get("id"):
        state["id"] = str(response["id"])
    state.setdefault("id", "resp_relay")

    def chunk(delta: dict[str, Any], finish: str | None = None) -> dict[str, Any]:
        return {
            "id": state["id"], "object": "chat.completion.chunk", "created": state.setdefault("created", int(time.time())),
            "model": model, "choices": [{"index": 0, "delta": delta, "finish_reason": finish}],
        }

    if not state.get("started") and kind in {"response.created", "response.in_progress", "response.output_text.delta", "response.output_item.added"}:
        state["started"] = True
        out.append(chunk({"role": "assistant", "content": ""}))

    if kind == "response.output_text.delta" and event.get("delta"):
        out.append(chunk({"content": str(event["delta"])}))
    elif kind == "response.output_item.added":
        item = event.get("item") or {}
        if item.get("type") == "function_call":
            index = state.setdefault("tool_index", -1) + 1
            state["tool_index"] = index
            state.setdefault("tool_ids", {})[item.get("call_id") or item.get("id")] = index
            out.append(chunk({"tool_calls": [{
                "index": index, "id": str(item.get("call_id") or f"call_{index}"), "type": "function",
                "function": {"name": str(item.get("name") or ""), "arguments": ""},
            }]}))
    elif kind == "response.function_call_arguments.delta":
        index = state.setdefault("tool_ids", {}).get(event.get("item_id"), state.get("tool_index", 0))
        out.append(chunk({"tool_calls": [{"index": index, "function": {"arguments": str(event.get("delta") or "")}}]}))
    elif kind in {"response.completed", "response.incomplete"}:
        usage = response.get("usage") or {}
        if usage and not state.get("usage_sent"):
            state["usage_sent"] = True
        reason = "tool_calls" if state.get("tool_index", -1) >= 0 else "stop"
        if kind == "response.incomplete":
            reason = "length"
        out.append(chunk({}, reason))
    elif kind in {"response.failed", "error"}:
        state["failed"] = True
    return out


def responses_usage_to_chat(usage: dict[str, Any]) -> dict[str, Any]:
    prompt = int(usage.get("input_tokens") or 0)
    cached = int(((usage.get("input_tokens_details") or {}).get("cached_tokens")) or 0)
    completion = int(usage.get("output_tokens") or 0)
    return {
        "prompt_tokens": prompt, "completion_tokens": completion, "total_tokens": prompt + completion,
        "prompt_tokens_details": {"cached_tokens": cached},
    }


def responses_json_to_chat(payload: dict[str, Any], model: str) -> dict[str, Any]:
    """Translate a buffered Responses object into a Chat Completions object."""
    text_parts: list[str] = []
    tool_calls: list[dict[str, Any]] = []
    for item in payload.get("output") or []:
        if not isinstance(item, dict):
            continue
        if item.get("type") == "message":
            for piece in item.get("content") or []:
                if isinstance(piece, dict) and piece.get("type") in {"output_text", "text"}:
                    text_parts.append(str(piece.get("text") or ""))
        elif item.get("type") == "function_call":
            tool_calls.append({
                "id": str(item.get("call_id") or ""), "type": "function",
                "function": {"name": str(item.get("name") or ""), "arguments": str(item.get("arguments") or "{}")},
            })
    message: dict[str, Any] = {"role": "assistant", "content": "".join(text_parts) or None}
    if tool_calls:
        message["tool_calls"] = tool_calls
    return {
        "id": str(payload.get("id") or "resp_relay"),
        "object": "chat.completion",
        "created": int(time.time()),
        "model": model,
        "choices": [{"index": 0, "message": message, "finish_reason": "tool_calls" if tool_calls else "stop"}],
        "usage": responses_usage_to_chat(payload.get("usage") or {}),
    }


class ResponsesToChatStream:
    """Re-emit a Responses SSE stream as Chat Completions SSE."""

    def __init__(self, model: str):
        self._model = model
        self._state: dict[str, Any] = {}
        self._buffer = b""

    def feed(self, chunk: bytes) -> bytes:
        self._buffer += chunk
        out = bytearray()
        while True:
            index = self._buffer.find(b"\n\n")
            if index == -1:
                return bytes(out)
            event, self._buffer = self._buffer[:index], self._buffer[index + 2:]
            out += self._rewrite(event)
        return bytes(out)

    def end(self) -> bytes:
        """Emit the terminator exactly once, after any trailing partial event."""
        tail = b""
        if self._buffer:
            event, self._buffer = self._buffer, b""
            tail = self._rewrite(event)
        return tail + b"data: [DONE]\n\n"

    def _rewrite(self, event: bytes) -> bytes:
        payload = b""
        for line in event.split(b"\n"):
            if line.startswith(b"data:"):
                payload = line[5:].strip()
        if not payload:
            return b""
        try:
            obj = json.loads(payload)
        except (ValueError, RecursionError):
            return b""
        if not isinstance(obj, dict):
            return b""
        out = bytearray()
        for chunk in responses_chunk_to_chat(obj, self._state, self._model):
            if obj.get("type") in {"response.completed", "response.incomplete"}:
                usage = (obj.get("response") or {}).get("usage") or {}
                if usage:
                    chunk["usage"] = responses_usage_to_chat(usage)
            out += b"data: " + json.dumps(chunk, separators=(",", ":"), allow_nan=False).encode() + b"\n\n"
        return bytes(out)


# --- Anthropic Messages <-> OpenAI Chat Completions bridging ----------------
#
# Coding Agents (Claude Code, ZCode, DeepSeek Harness, Cursor, Cline) often send
# Anthropic `/v1/messages` requests even when targeting OpenAI-compatible pools
# (DeepSeek, OpenRouter, GPT, Qwen, Kimi, GLM). When no native `anthropic`
# channel is available for the requested group/model, these translators bridge
# seamlessly in both sync and streaming modes while preserving tool calls,
# reasoning/thinking deltas, and prompt-cache usage telemetry.

_OAI_TO_ANTH_STOP = {
    "stop": "end_turn",
    "length": "max_tokens",
    "tool_calls": "tool_use",
    "function_call": "tool_use",
    "content_filter": "end_turn",
}


def _anth_blocks_to_text(content: Any) -> str:
    if isinstance(content, str):
        return content
    if isinstance(content, list):
        parts: list[str] = []
        for b in content:
            if isinstance(b, str):
                parts.append(b)
            elif isinstance(b, dict) and b.get("type") in {None, "", "text"}:
                t = b.get("text")
                if isinstance(t, str):
                    parts.append(t)
        return "\n".join(parts)
    return ""


def anthropic_to_openai_chat(body: dict[str, Any]) -> dict[str, Any]:
    """Translate an Anthropic `/v1/messages` body into OpenAI `/v1/chat/completions`."""
    messages: list[dict[str, Any]] = []
    sys_val = body.get("system")
    sys_text = _anth_blocks_to_text(sys_val).strip()
    if sys_text:
        messages.append({"role": "system", "content": sys_text})

    for msg in body.get("messages") or []:
        if not isinstance(msg, dict):
            continue
        role = str(msg.get("role") or "user").lower()
        content = msg.get("content")
        if isinstance(content, str):
            messages.append({"role": role, "content": content})
            continue
        if not isinstance(content, list):
            continue

        if role == "assistant":
            text_parts: list[str] = []
            tool_calls: list[dict[str, Any]] = []
            for block in content:
                if not isinstance(block, dict):
                    continue
                btype = str(block.get("type") or "")
                if btype == "text" and isinstance(block.get("text"), str):
                    text_parts.append(block["text"])
                elif btype == "tool_use":
                    raw_inp = block.get("input")
                    args_str = raw_inp if isinstance(raw_inp, str) else json.dumps(raw_inp or {}, ensure_ascii=False, separators=(",", ":"))
                    tool_calls.append({
                        "id": str(block.get("id") or f"call_{len(tool_calls)}"),
                        "type": "function",
                        "function": {
                            "name": str(block.get("name") or ""),
                            "arguments": args_str,
                        },
                    })
            item: dict[str, Any] = {"role": "assistant", "content": "".join(text_parts) if text_parts else (None if tool_calls else "")}
            if tool_calls:
                item["tool_calls"] = tool_calls
            messages.append(item)
        else:
            # User message may contain tool_result blocks + text/image blocks
            user_parts: list[dict[str, Any]] = []
            text_only = True
            for block in content:
                if isinstance(block, str):
                    user_parts.append({"type": "text", "text": block})
                    continue
                if not isinstance(block, dict):
                    continue
                btype = str(block.get("type") or "")
                if btype == "tool_result":
                    messages.append({
                        "role": "tool",
                        "tool_call_id": str(block.get("tool_use_id") or ""),
                        "content": _anth_blocks_to_text(block.get("content")) or "",
                    })
                elif btype == "text":
                    user_parts.append({"type": "text", "text": str(block.get("text") or "")})
                elif btype == "image":
                    src = block.get("source") or {}
                    if isinstance(src, dict):
                        if src.get("type") == "base64" and src.get("data"):
                            mt = str(src.get("media_type") or "image/png")
                            user_parts.append({"type": "image_url", "image_url": {"url": f"data:{mt};base64,{src['data']}"}})
                            text_only = False
                        elif src.get("type") == "url" and src.get("url"):
                            user_parts.append({"type": "image_url", "image_url": {"url": str(src["url"])}})
                            text_only = False
            if user_parts:
                if text_only:
                    messages.append({"role": "user", "content": "\n".join(p["text"] for p in user_parts)})
                else:
                    messages.append({"role": "user", "content": user_parts})

    out: dict[str, Any] = {
        "model": body.get("model"),
        "messages": messages,
    }
    if body.get("max_tokens") is not None:
        out["max_tokens"] = int(body["max_tokens"])
    if body.get("temperature") is not None:
        out["temperature"] = body["temperature"]
    if body.get("top_p") is not None:
        out["top_p"] = body["top_p"]
    if isinstance(body.get("stop_sequences"), list) and body["stop_sequences"]:
        out["stop"] = body["stop_sequences"]
    if body.get("stream"):
        out["stream"] = True
        out["stream_options"] = {"include_usage": True}

    oai_tools: list[dict[str, Any]] = []
    for t in body.get("tools") or []:
        if isinstance(t, dict) and t.get("name"):
            oai_tools.append({
                "type": "function",
                "function": {
                    "name": str(t["name"]),
                    "description": str(t.get("description") or ""),
                    "parameters": t.get("input_schema") or {"type": "object", "properties": {}},
                },
            })
    if oai_tools:
        out["tools"] = oai_tools
        tc = body.get("tool_choice")
        if isinstance(tc, dict):
            tc_type = str(tc.get("type") or "").lower()
            if tc_type == "auto":
                out["tool_choice"] = "auto"
            elif tc_type == "any":
                out["tool_choice"] = "required"
            elif tc_type == "none":
                out["tool_choice"] = "none"
            elif tc_type == "tool" and tc.get("name"):
                out["tool_choice"] = {"type": "function", "function": {"name": str(tc["name"])}}
    return out


def openai_chat_to_anthropic_json(payload: dict[str, Any], model: str) -> dict[str, Any]:
    """Translate a non-streaming OpenAI Chat Completions JSON into Anthropic Messages JSON."""
    choice = ((payload.get("choices") or [{}])[0]) if isinstance(payload.get("choices"), list) else {}
    msg = choice.get("message") if isinstance(choice, dict) else {}
    if not isinstance(msg, dict):
        msg = {}

    blocks: list[dict[str, Any]] = []
    reasoning = msg.get("reasoning_content")
    if isinstance(reasoning, str) and reasoning:
        blocks.append({"type": "thinking", "thinking": reasoning})
    text = msg.get("content")
    if isinstance(text, str) and text:
        blocks.append({"type": "text", "text": text})
    for idx, tc in enumerate(msg.get("tool_calls") or []):
        if not isinstance(tc, dict):
            continue
        fn = tc.get("function") or {}
        if not isinstance(fn, dict):
            continue
        raw_args = fn.get("arguments") or "{}"
        try:
            parsed_args = json.loads(raw_args) if isinstance(raw_args, str) else (raw_args or {})
        except ValueError:
            parsed_args = {"raw": str(raw_args)}
        if not isinstance(parsed_args, dict):
            parsed_args = {"value": parsed_args}
        blocks.append({
            "type": "tool_use",
            "id": str(tc.get("id") or f"toolu_{idx}"),
            "name": str(fn.get("name") or ""),
            "input": parsed_args,
        })
    if not blocks:
        blocks.append({"type": "text", "text": ""})

    u = extract_usage_from_json("openai", payload)
    stop_reason = _OAI_TO_ANTH_STOP.get(str(choice.get("finish_reason") or "stop"), "end_turn")
    return {
        "id": str(payload.get("id") or f"msg_{int(time.time())}"),
        "type": "message",
        "role": "assistant",
        "model": str(payload.get("model") or model),
        "content": blocks,
        "stop_reason": stop_reason,
        "stop_sequence": None,
        "usage": {
            "input_tokens": u.input_tokens,
            "output_tokens": u.output_tokens,
            "cache_creation_input_tokens": u.cache_creation_tokens,
            "cache_read_input_tokens": u.cache_read_tokens,
        },
    }


class OpenAIChatToAnthropicStream:
    """Re-emit an OpenAI Chat Completions SSE stream as Anthropic Messages SSE."""

    def __init__(self, model: str) -> None:
        self._model = model
        self._buffer = b""
        self._msg_id = f"msg_{int(time.time())}"
        self._started = False
        self._ended = False
        self._next_block_idx = 0
        self._active_kind: str = ""  # "", "thinking", "text", "tool_use"
        self._active_idx: int = -1
        self._tool_oai_to_anth: dict[int, int] = {}
        self._stop_reason = "end_turn"
        self._usage = UsageSummary()

    @staticmethod
    def _sse(event: str, payload: dict[str, Any]) -> bytes:
        return (
            f"event: {event}\ndata: "
            + json.dumps(payload, ensure_ascii=False, separators=(",", ":"), allow_nan=False)
            + "\n\n"
        ).encode("utf-8")

    def _ensure_started(self, out: bytearray) -> None:
        if self._started:
            return
        self._started = True
        out += self._sse("message_start", {
            "type": "message_start",
            "message": {
                "id": self._msg_id,
                "type": "message",
                "role": "assistant",
                "model": self._model,
                "content": [],
                "stop_reason": None,
                "stop_sequence": None,
                "usage": {
                    "input_tokens": self._usage.input_tokens,
                    "output_tokens": 0,
                    "cache_creation_input_tokens": self._usage.cache_creation_tokens,
                    "cache_read_input_tokens": self._usage.cache_read_tokens,
                },
            },
        })

    def _close_active_block(self, out: bytearray) -> None:
        if self._active_idx >= 0:
            out += self._sse("content_block_stop", {"type": "content_block_stop", "index": self._active_idx})
            self._active_idx = -1
            self._active_kind = ""

    def feed(self, chunk: bytes) -> bytes:
        self._buffer += chunk
        out = bytearray()
        while True:
            idx = self._buffer.find(b"\n")
            if idx == -1:
                break
            raw_line = self._buffer[:idx]
            self._buffer = self._buffer[idx + 1:]
            self._process_line(raw_line, out)
        return bytes(out)

    def end(self) -> bytes:
        out = bytearray()
        if self._buffer:
            self._process_line(self._buffer, out)
            self._buffer = b""
        if not self._ended:
            self._emit_finish(out)
        return bytes(out)

    def _emit_finish(self, out: bytearray) -> None:
        if self._ended:
            return
        self._ended = True
        self._ensure_started(out)
        self._close_active_block(out)
        out += self._sse("message_delta", {
            "type": "message_delta",
            "delta": {"stop_reason": self._stop_reason, "stop_sequence": None},
            "usage": {
                "input_tokens": self._usage.input_tokens,
                "output_tokens": self._usage.output_tokens,
                "cache_creation_input_tokens": self._usage.cache_creation_tokens,
                "cache_read_input_tokens": self._usage.cache_read_tokens,
            },
        })
        out += self._sse("message_stop", {"type": "message_stop"})

    def _process_line(self, raw_line: bytes, out: bytearray) -> None:
        line = raw_line.decode("utf-8", errors="replace").strip()
        if not line.startswith("data:"):
            return
        data = line[5:].strip()
        if not data:
            return
        if data == "[DONE]":
            self._emit_finish(out)
            return
        try:
            obj = json.loads(data)
        except (ValueError, RecursionError):
            return
        if not isinstance(obj, dict):
            return
        if obj.get("id"):
            self._msg_id = str(obj["id"])
        if isinstance(obj.get("usage"), dict) and obj["usage"]:
            parsed = extract_usage_from_json("openai", {"usage": obj["usage"]})
            self._usage.input_tokens = max(self._usage.input_tokens, parsed.input_tokens)
            self._usage.output_tokens = max(self._usage.output_tokens, parsed.output_tokens)
            self._usage.cache_creation_tokens = max(self._usage.cache_creation_tokens, parsed.cache_creation_tokens)
            self._usage.cache_read_tokens = max(self._usage.cache_read_tokens, parsed.cache_read_tokens)
        if obj.get("error"):
            err = obj["error"]
            msg = err.get("message") if isinstance(err, dict) else str(err)
            out += self._sse("error", {"type": "error", "error": {"type": "upstream_error", "message": str(msg)}})
            return

        choices = obj.get("choices") or []
        if not isinstance(choices, list) or not choices:
            return
        choice = choices[0] if isinstance(choices[0], dict) else {}
        delta = choice.get("delta") if isinstance(choice.get("delta"), dict) else {}

        self._ensure_started(out)

        reasoning = delta.get("reasoning_content")
        if isinstance(reasoning, str) and reasoning:
            if self._active_kind != "thinking":
                self._close_active_block(out)
                self._active_idx = self._next_block_idx
                self._next_block_idx += 1
                self._active_kind = "thinking"
                out += self._sse("content_block_start", {
                    "type": "content_block_start",
                    "index": self._active_idx,
                    "content_block": {"type": "thinking", "thinking": ""},
                })
            out += self._sse("content_block_delta", {
                "type": "content_block_delta",
                "index": self._active_idx,
                "delta": {"type": "thinking_delta", "thinking": reasoning},
            })

        content = delta.get("content")
        if isinstance(content, str) and content:
            if self._active_kind != "text":
                self._close_active_block(out)
                self._active_idx = self._next_block_idx
                self._next_block_idx += 1
                self._active_kind = "text"
                out += self._sse("content_block_start", {
                    "type": "content_block_start",
                    "index": self._active_idx,
                    "content_block": {"type": "text", "text": ""},
                })
            out += self._sse("content_block_delta", {
                "type": "content_block_delta",
                "index": self._active_idx,
                "delta": {"type": "text_delta", "text": content},
            })

        for tc in delta.get("tool_calls") or []:
            if not isinstance(tc, dict):
                continue
            oai_idx = int(tc.get("index") or 0)
            fn = tc.get("function") if isinstance(tc.get("function"), dict) else {}
            if oai_idx not in self._tool_oai_to_anth:
                self._close_active_block(out)
                anth_idx = self._next_block_idx
                self._next_block_idx += 1
                self._tool_oai_to_anth[oai_idx] = anth_idx
                self._active_idx = anth_idx
                self._active_kind = "tool_use"
                out += self._sse("content_block_start", {
                    "type": "content_block_start",
                    "index": anth_idx,
                    "content_block": {
                        "type": "tool_use",
                        "id": str(tc.get("id") or f"toolu_{anth_idx}"),
                        "name": str(fn.get("name") or ""),
                        "input": {},
                    },
                })
            args_part = fn.get("arguments")
            if isinstance(args_part, str) and args_part:
                out += self._sse("content_block_delta", {
                    "type": "content_block_delta",
                    "index": self._tool_oai_to_anth[oai_idx],
                    "delta": {"type": "input_json_delta", "partial_json": args_part},
                })

        fr = choice.get("finish_reason")
        if isinstance(fr, str) and fr:
            self._stop_reason = _OAI_TO_ANTH_STOP.get(fr, "end_turn")
