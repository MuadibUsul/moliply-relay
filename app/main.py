"""MOLIPLY.COM — Standalone FastAPI application (Data Plane + Illoca/Gijinka Portal)."""

from __future__ import annotations

import json
import time
import uuid
from contextlib import asynccontextmanager
from datetime import timedelta
from decimal import Decimal
from pathlib import Path
from typing import Any, AsyncIterator

import httpx
from fastapi import Depends, FastAPI, Request
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.admin_routes import admin_router, bridge_router
from app.auth_routes import router as auth_router
from app.billing_routes import billing_router
from app.database import SessionLocal, get_db, init_db
from app.engine import accounting, adapters, credentials, pricing, router as ch_router
from app.models import RelayApiKey, RelayChannel, RelayUsageLog, utcnow

BASE_DIR = Path(__file__).resolve().parents[1]
PORTAL_HTML = Path(__file__).with_name("portal.html")
STATIC_DIR = BASE_DIR / "static"

_RETRYABLE = frozenset({429, 500, 502, 503, 504, 529})

_MODEL_META: dict[str, dict[str, Any]] = {
    "claude-opus-4": {"provider": "Anthropic", "avatar": "/static/characters/claude.webp", "context": 200000, "tags": ["Claude 娘", "Reasoning", "Cache 0.1x"], "desc": "橙发花朵发饰 · 最强深度推理与复杂系统架构"},
    "claude-sonnet-4": {"provider": "Anthropic", "avatar": "/static/characters/claude.webp", "context": 200000, "tags": ["Claude 娘", "Coding #1", "Cache 0.1x"], "desc": "橙发花朵发饰 · Claude Code 与 Cursor 首选主力"},
    "claude-3-7-sonnet": {"provider": "Anthropic", "avatar": "/static/characters/claude.webp", "context": 200000, "tags": ["Claude 娘", "Thinking", "Cache 0.1x"], "desc": "支持混合思考模式的均衡代码与写作模型"},
    "claude-3-5-sonnet": {"provider": "Anthropic", "avatar": "/static/characters/claude.webp", "context": 200000, "tags": ["Claude 娘", "Fast", "Cache 0.1x"], "desc": "经典高性价比长文本与工程助手"},
    "claude-3-5-haiku": {"provider": "Anthropic", "avatar": "/static/characters/claude.webp", "context": 200000, "tags": ["Claude 娘", "Ultra-Fast"], "desc": "毫秒级首字响应的高并发轻量模型"},
    "gpt-4o": {"provider": "OpenAI", "avatar": "/static/characters/gpt.webp", "context": 128000, "tags": ["GPT 娘", "白发龙娘", "Multimodal"], "desc": "白发龙娘 · 全能多模态对话与结构化输出主力"},
    "gpt-4o-mini": {"provider": "OpenAI", "avatar": "/static/characters/gpt.webp", "context": 128000, "tags": ["GPT 娘", "Ultra-Fast"], "desc": "极低成本摘要、翻译与结构化抽取"},
    "gpt-4.1": {"provider": "OpenAI", "avatar": "/static/characters/gpt.webp", "context": 1000000, "tags": ["GPT 娘", "1M Context", "Coding"], "desc": "白发龙娘 · 百万上下文精准指令遵循"},
    "gpt-4.1-mini": {"provider": "OpenAI", "avatar": "/static/characters/gpt.webp", "context": 1000000, "tags": ["GPT 娘", "1M Context"], "desc": "百万上下文轻量高性价比版本"},
    "o3": {"provider": "OpenAI", "avatar": "/static/characters/gpt.webp", "context": 200000, "tags": ["GPT 娘", "Deep Reasoning"], "desc": "白发龙娘 · 深度链式推理旗舰模型"},
    "o3-mini": {"provider": "OpenAI", "avatar": "/static/characters/gpt.webp", "context": 200000, "tags": ["GPT 娘", "Reasoning"], "desc": "高性价比 STEM 与代码推理模型"},
    "o4-mini": {"provider": "OpenAI", "avatar": "/static/characters/gpt.webp", "context": 200000, "tags": ["GPT 娘", "Reasoning", "Vision"], "desc": "新一代轻量多模态推理模型"},
    "gemini-2.5-pro": {"provider": "Google", "avatar": "/static/characters/gemini.webp", "context": 1000000, "tags": ["Gemini 娘", "异色瞳猫耳", "1M Context"], "desc": "异色瞳蓝紫猫耳 · 百万上下文多模态推理旗舰"},
    "gemini-2.5-flash": {"provider": "Google", "avatar": "/static/characters/gemini.webp", "context": 1000000, "tags": ["Gemini 娘", "1M Context", "Fast"], "desc": "异色瞳蓝紫猫耳 · 极速超低价多模态模型"},
    "deepseek-r1": {"provider": "DeepSeek", "avatar": "/static/characters/deepseek.webp", "context": 128000, "tags": ["DeepSeek 娘", "蓝发鲸鱼娘", "Reasoning"], "desc": "蓝发鲸鱼娘 · 开源深度推理旗舰"},
    "grok-3": {"provider": "xAI", "avatar": "/static/characters/grok.webp", "context": 131072, "tags": ["Grok 娘", "金发黑礼服", "Reasoning"], "desc": "金发与黑色礼服 · 实时洞察与高强度推理"},
    "qwen-max": {"provider": "Qwen", "avatar": "/static/characters/qwen.webp", "context": 128000, "tags": ["Qwen 娘", "新中式", "Coding"], "desc": "圆形发饰与蓝紫衣裙 · 中文理解与代码强项"},
    "kimi-k2": {"provider": "Moonshot", "avatar": "/static/characters/kimi.webp", "context": 200000, "tags": ["Kimi 娘", "200K LongCtx"], "desc": "银紫长发女仆装 · 超长文档与 Agent 专家"},
    "glm-4-plus": {"provider": "Zhipu", "avatar": "/static/characters/glm.webp", "context": 128000, "tags": ["GLM 娘", "黑发狐耳"], "desc": "黑发狐耳与女仆装 · 工具调用与中文多模态"},
}


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    yield
    await adapters.close_all_clients()


app = FastAPI(title="MOLIPLY.COM AI Relay", lifespan=lifespan)

if STATIC_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

app.include_router(auth_router)
app.include_router(billing_router)
app.include_router(admin_router)
app.include_router(bridge_router)


@app.middleware("http")
async def _req_id_mw(request: Request, call_next):
    rid = (request.headers.get("x-request-id") or "").strip()[:64] or uuid.uuid4().hex[:16]
    resp = await call_next(request)
    resp.headers["X-Request-Id"] = rid
    return resp


def _extract_key(request: Request) -> str:
    auth = request.headers.get("authorization") or ""
    if auth.lower().startswith("bearer "):
        return auth.split(" ", 1)[1].strip()
    return (request.headers.get("x-api-key") or request.headers.get("x-goog-api-key") or request.query_params.get("key") or "").strip()


def _upstream_url(base_url: str, path: str, query: str = "") -> str:
    b = base_url.rstrip("/")
    p = "/" + path.lstrip("/")
    if b.endswith("/v1") and p.startswith("/v1/"):
        p = p[3:]
    elif b.endswith("/v1beta") and p.startswith("/v1beta/"):
        p = p[7:]
    return f"{b}{p}" + (f"?{query}" if query else "")


def _log_usage(**kw) -> None:
    with SessionLocal() as db:
        db.add(RelayUsageLog(**kw))
        db.commit()


async def _proxy(request: Request, db: Session, *, protocol: str, path: str, model_hint: str = "", stream_hint: bool = False) -> Response:
    t0 = time.monotonic()
    api_key = accounting.authenticate_key(db, _extract_key(request))
    if api_key is None:
        return JSONResponse(adapters.protocol_error_response(protocol, 401, "Invalid or revoked MOLIPLY API key", "authentication_error"), status_code=401)
    rpm_ok, retry = accounting.check_key_rpm(api_key.id, api_key.rpm_limit)
    if not rpm_ok:
        return JSONResponse(adapters.protocol_error_response(protocol, 429, f"Rate limit exceeded; retry after {retry}s", "rate_limit_error"), status_code=429, headers={"Retry-After": str(max(1, int(retry)))})

    raw_body = await request.body()
    _, det_model, det_stream = adapters.maybe_remap_model(raw_body, None)
    model = det_model or model_hint or "unknown"
    is_stream = det_stream or stream_hint
    reserve = accounting.DEFAULT_RESERVE_USD
    if not accounting.reserve_credit(db, api_key.id, reserve):
        return JSONResponse(adapters.protocol_error_response(protocol, 402, "Insufficient API credit balance", "insufficient_quota"), status_code=402)

    tried: list[int] = []
    last_err, last_code = "No healthy upstream channel available", 503

    for _ in range(3):
        ch = ch_router.select_channel(db, protocol=protocol, model=model, api_key_id=api_key.id, exclude_ids=tried)
        if ch is None:
            break
        tried.append(ch.id)
        cid, cm = ch.id, Decimal(ch.cost_multiplier)
        send_body, eff_model, _ = adapters.maybe_remap_model(raw_body, ch.model_map_json)
        eff_model = eff_model or model
        try:
            cred = await credentials.resolve_channel_credential(db, ch)
        except credentials.CredentialError as exc:
            ch_router.release_channel_slot(cid)
            last_err, last_code = str(exc), 503
            continue

        url = _upstream_url(ch.base_url, path, request.url.query)
        headers = adapters.build_upstream_headers(dict(request.headers), cred)
        client = adapters.get_upstream_client(cid, cred.proxy_url)

        for auth_try in range(2):
            try:
                if is_stream:
                    resp = await client.send(client.build_request(request.method, url, headers=headers, content=send_body), stream=True)
                else:
                    resp = await client.request(request.method, url, headers=headers, content=send_body)
            except httpx.HTTPError as exc:
                ch_router.release_channel_slot(cid)
                ch_router.record_channel_failure(db, cid, reason=f"net:{exc}")
                last_err, last_code = str(exc), 502
                break

            if resp.status_code == 401 and cred.refreshable and auth_try == 0:
                await resp.aclose()
                try:
                    cred = await credentials.resolve_channel_credential(db, ch, force_refresh=True)
                    headers = adapters.build_upstream_headers(dict(request.headers), cred)
                    continue
                except credentials.CredentialError as exc:
                    ch_router.release_channel_slot(cid)
                    last_err, last_code = str(exc), 503
                    break

            if resp.status_code in _RETRYABLE:
                sc = resp.status_code
                await resp.aclose()
                ch_router.release_channel_slot(cid)
                ch_router.record_channel_failure(db, cid, reason=f"http_{sc}")
                last_err, last_code = f"Upstream HTTP {sc}", sc
                break

            if is_stream:
                out_h = {k: v for k, v in resp.headers.items() if k.lower() not in {"content-length", "transfer-encoding", "connection"}}
                out_h["x-moliply-channel"] = str(cid)

                async def _gen(r=resp, ch_id=cid, m=eff_model, mult=cm, kid=api_key.id) -> AsyncIterator[bytes]:
                    usage = adapters.UsageSummary()
                    ttft, buf = 0, ""
                    try:
                        async for chunk in r.aiter_bytes():
                            if ttft == 0:
                                ttft = int((time.monotonic() - t0) * 1000)
                            buf += chunk.decode("utf-8", errors="ignore")
                            while "\n" in buf:
                                line, buf = buf.split("\n", 1)
                                adapters.update_usage_from_sse_line(protocol, line, usage)
                            yield chunk
                    finally:
                        await r.aclose()
                        ch_router.release_channel_slot(ch_id)
                        retail, up = pricing.calculate_costs(model=m, input_tokens=usage.input_tokens, output_tokens=usage.output_tokens, cache_creation_tokens=usage.cache_creation_tokens, cache_read_tokens=usage.cache_read_tokens, upstream_cost_multiplier=mult)
                        with SessionLocal() as sdb:
                            accounting.settle_credit(sdb, kid, reserved_usd=reserve, actual_cost_usd=retail)
                            if r.status_code < 400:
                                ch_router.record_channel_success(sdb, ch_id)
                        _log_usage(api_key_id=kid, channel_id=ch_id, protocol=protocol, model=m, is_stream=True, status_code=r.status_code, input_tokens=usage.input_tokens, output_tokens=usage.output_tokens, cache_creation_tokens=usage.cache_creation_tokens, cache_read_tokens=usage.cache_read_tokens, cost_usd=retail, upstream_cost_usd=up, ttft_ms=ttft, total_ms=int((time.monotonic() - t0) * 1000))

                return StreamingResponse(_gen(), status_code=resp.status_code, media_type=resp.headers.get("content-type", "text/event-stream"), headers=out_h)

            content, sc = resp.content, resp.status_code
            ch_router.release_channel_slot(cid)
            usage = adapters.UsageSummary()
            if sc < 400:
                ch_router.record_channel_success(db, cid)
                try:
                    usage = adapters.extract_usage_from_json(protocol, json.loads(content))
                except ValueError:
                    pass
            retail, up = pricing.calculate_costs(model=eff_model, input_tokens=usage.input_tokens, output_tokens=usage.output_tokens, cache_creation_tokens=usage.cache_creation_tokens, cache_read_tokens=usage.cache_read_tokens, upstream_cost_multiplier=cm, db=db)
            accounting.settle_credit(db, api_key.id, reserved_usd=reserve, actual_cost_usd=retail)
            ms = int((time.monotonic() - t0) * 1000)
            _log_usage(api_key_id=api_key.id, channel_id=cid, protocol=protocol, model=eff_model, is_stream=False, status_code=sc, input_tokens=usage.input_tokens, output_tokens=usage.output_tokens, cache_creation_tokens=usage.cache_creation_tokens, cache_read_tokens=usage.cache_read_tokens, cost_usd=retail, upstream_cost_usd=up, ttft_ms=ms, total_ms=ms)
            return Response(content=content, status_code=sc, media_type=resp.headers.get("content-type", "application/json"), headers={"x-moliply-channel": str(cid)})

    accounting.settle_credit(db, api_key.id, reserved_usd=reserve, actual_cost_usd=Decimal("0"))
    return JSONResponse(adapters.protocol_error_response(protocol, last_code, last_err, "upstream_error"), status_code=last_code)


@app.get("/", response_class=HTMLResponse)
@app.get("/workspace", response_class=HTMLResponse)
@app.get("/models", response_class=HTMLResponse)
@app.get("/pricing", response_class=HTMLResponse)
@app.get("/docs", response_class=HTMLResponse)
async def home() -> HTMLResponse:
    return HTMLResponse(PORTAL_HTML.read_text(encoding="utf-8"))


@app.get("/healthz")
async def healthz() -> dict[str, Any]:
    return {"ok": True, "service": "moliply.com-relay"}


@app.get("/metrics", response_class=PlainTextResponse)
def metrics(db: Session = Depends(get_db)) -> PlainTextResponse:
    since = utcnow() - timedelta(hours=24)
    active_ch = db.query(func.count(RelayChannel.id)).filter(RelayChannel.status == "ACTIVE").scalar() or 0
    active_k = db.query(func.count(RelayApiKey.id)).filter(RelayApiKey.status == "ACTIVE").scalar() or 0
    req_24h = db.query(func.count(RelayUsageLog.id)).filter(RelayUsageLog.created_at >= since).scalar() or 0
    return PlainTextResponse(f"moliply_relay_channels_active {active_ch}\nmoliply_relay_keys_active {active_k}\nmoliply_relay_requests_24h {req_24h}\n")


@app.get("/v1/pricing")
def public_pricing(db: Session = Depends(get_db)) -> dict[str, Any]:
    specs = pricing._load_prices(db)
    return {
        "currency": "USD",
        "unit": "per_1m_tokens",
        "models": [
            {
                "model": s.model_pattern,
                "protocol": s.protocol,
                "provider": _MODEL_META.get(s.model_pattern, {}).get("provider", s.protocol.title()),
                "avatar": _MODEL_META.get(s.model_pattern, {}).get("avatar", "/static/characters/claude.webp"),
                "context_length": _MODEL_META.get(s.model_pattern, {}).get("context", 128000),
                "tags": _MODEL_META.get(s.model_pattern, {}).get("tags", []),
                "description": _MODEL_META.get(s.model_pattern, {}).get("desc", "原生零畸变透传模型"),
                "input_per_1m": float(s.input_per_1m),
                "output_per_1m": float(s.output_per_1m),
                "cache_write_per_1m": float(s.cache_write_per_1m),
                "cache_read_per_1m": float(s.cache_read_per_1m),
            }
            for s in sorted(specs, key=lambda x: (x.protocol, x.model_pattern))
        ],
    }


@app.get("/v1/models")
def list_models(request: Request, db: Session = Depends(get_db)) -> Response:
    if accounting.authenticate_key(db, _extract_key(request)) is None:
        return JSONResponse(adapters.protocol_error_response("openai", 401, "Invalid API key", "authentication_error"), status_code=401)
    return JSONResponse({"object": "list", "data": [{"id": p.model_pattern, "object": "model", "owned_by": "moliply"} for p in pricing.DEFAULT_PRICES]})


@app.get("/v1/me/usage")
def self_usage(request: Request, db: Session = Depends(get_db)) -> Response:
    k = accounting.authenticate_key(db, _extract_key(request))
    if k is None:
        return JSONResponse(adapters.protocol_error_response("openai", 401, "Invalid API key", "authentication_error"), status_code=401)
    agg = db.query(func.count(RelayUsageLog.id), func.coalesce(func.sum(RelayUsageLog.cache_read_tokens), 0)).filter(RelayUsageLog.api_key_id == k.id).first()
    rem = max(Decimal("0"), Decimal(k.credit_limit_usd) - Decimal(k.used_usd))
    return JSONResponse({"key_prefix": k.key_prefix, "status": k.status, "credit_limit_usd": float(k.credit_limit_usd), "used_usd": float(k.used_usd), "remaining_usd": float(rem), "requests_total": int(agg[0] or 0) if agg else 0, "cache_read_tokens_total": int(agg[1] or 0) if agg else 0})


@app.post("/v1/messages")
async def anthropic_messages(request: Request, db: Session = Depends(get_db)) -> Response:
    return await _proxy(request, db, protocol="anthropic", path="/v1/messages")


@app.post("/v1/messages/count_tokens")
async def anthropic_count(request: Request, db: Session = Depends(get_db)) -> Response:
    return await _proxy(request, db, protocol="anthropic", path="/v1/messages/count_tokens")


@app.post("/v1/chat/completions")
async def openai_chat(request: Request, db: Session = Depends(get_db)) -> Response:
    return await _proxy(request, db, protocol="openai", path="/v1/chat/completions")


@app.post("/v1/responses")
async def openai_responses(request: Request, db: Session = Depends(get_db)) -> Response:
    return await _proxy(request, db, protocol="openai", path="/v1/responses")


@app.post("/v1/embeddings")
async def openai_emb(request: Request, db: Session = Depends(get_db)) -> Response:
    return await _proxy(request, db, protocol="openai", path="/v1/embeddings")


@app.post("/v1beta/models/{model_and_action:path}")
async def gemini_gen(model_and_action: str, request: Request, db: Session = Depends(get_db)) -> Response:
    return await _proxy(request, db, protocol="gemini", path=f"/v1beta/models/{model_and_action}", model_hint=model_and_action.split(":", 1)[0], stream_hint="stream" in model_and_action.lower())
