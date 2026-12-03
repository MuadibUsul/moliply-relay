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

import json
import re
from dataclasses import dataclass
from http.cookiejar import CookieJar, DefaultCookiePolicy
from typing import Any

import httpx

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

_CLIENTS: dict[tuple[int, str], httpx.AsyncClient] = {}
_DEFAULT_OUTPUT_TOKENS = 1024
_MAX_TOTAL_OUTPUT_TOKENS = 2**31 - 1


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


def get_upstream_client(channel_id: int, proxy_url: str | None) -> httpx.AsyncClient:
    """Reuse a persistent AsyncClient per (channel_id, proxy_url)."""
    key = (channel_id, proxy_url or "")
    client = _CLIENTS.get(key)
    if client is None or client.is_closed:
        client = httpx.AsyncClient(
            proxy=proxy_url or None,
            cookies=CookieJar(policy=DefaultCookiePolicy(allowed_domains=())),
            timeout=httpx.Timeout(connect=15.0, read=300.0, write=60.0, pool=15.0),
            limits=httpx.Limits(max_connections=150, max_keepalive_connections=40),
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
    """Strip transport headers and caller credentials before injecting upstream auth."""
    out: dict[str, str] = {}
    for k, v in incoming_headers.items():
        lk = k.lower()
        if lk in _STRIPPED_UPSTREAM_HEADERS or lk.startswith("cf-") or lk.startswith("x-vercel-"):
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
    body_out = raw_body
    eff_model = model

    if model_map and model in model_map and model_map[model] != model:
        mapped = str(model_map[model])
        pattern = re.compile(r'("model"\s*:\s*")' + re.escape(model) + r'"')
        body_out = pattern.sub(rf'\g<1>{mapped}"', body_out.decode("utf-8"), count=1).encode("utf-8")
        eff_model = mapped

    # Ensure OpenAI `/v1/chat/completions` streams emit the final `usage` chunk.
    if is_stream and protocol == "openai" and path.endswith("/chat/completions"):
        so = parsed.get("stream_options")
        if (so is None or isinstance(so, dict)) and (so or {}).get("include_usage") is not True:
            try:
                mut = json.loads(body_out)
                if isinstance(mut, dict):
                    opts = dict(mut.get("stream_options") or {})
                    opts["include_usage"] = True
                    mut["stream_options"] = opts
                    body_out = json.dumps(mut, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            except ValueError:
                pass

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
            if isinstance(u, dict) and u.get("output_tokens") is not None:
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
