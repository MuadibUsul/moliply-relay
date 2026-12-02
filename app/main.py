"""MOLIPLY.COM — Standalone FastAPI application (Data Plane + Illoca/Gijinka Portal)."""

from __future__ import annotations

import asyncio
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
from app.config import settings
from app.database import SessionLocal, get_db, init_db
from app.engine import accounting, adapters, credentials, patrol, pricing, risk, router as ch_router, session_fp, status_api
from app.engine.state_store import state_store
from app.models import RelayApiKey, RelayChannel, RelayUsageLog, utcnow

BASE_DIR = Path(__file__).resolve().parents[1]
PORTAL_HTML = Path(__file__).with_name("portal.html")
ADMIN_HTML = Path(__file__).with_name("admin.html")
STATIC_DIR = BASE_DIR / "static"

_RETRYABLE = frozenset({429, 500, 502, 503, 504, 529})

_MODEL_META: dict[str, dict[str, Any]] = {
    # Anthropic — Top 3 Flagships (Claude 5.5) + Plaza
    "claude-opus-5-5": {"provider": "Anthropic", "avatar": "/static/characters/claude.webp", "context": 1000000, "featured": True, "rank": 1, "tags": ["Flagship", "1M Context", "Cache 0.1x"], "desc": "Frontier agentic coding, deep architecture & long-horizon reasoning", "desc_zh": "前沿智能体工程、复杂系统架构与超长周期深度推理旗舰"},
    "claude-sonnet-5-5": {"provider": "Anthropic", "avatar": "/static/characters/claude.webp", "context": 1000000, "featured": True, "rank": 2, "tags": ["Coding #1", "1M Context", "Cache 0.1x"], "desc": "Optimal speed & intelligence balance for Claude Code and Cursor", "desc_zh": "速度与智力的黄金平衡，Claude Code 与 Cursor 首选主力"},
    "claude-haiku-5-5": {"provider": "Anthropic", "avatar": "/static/characters/claude.webp", "context": 1000000, "featured": True, "rank": 3, "tags": ["Sub-Second", "High-RPM"], "desc": "Ultra-low latency 1M-context model for high-volume agent loops", "desc_zh": "亚秒级响应百万上下文轻量旗舰，专为高频 Agent 循环优化"},
    "claude-fable-5-2": {"provider": "Anthropic", "avatar": "/static/characters/claude.webp", "context": 1000000, "featured": False, "rank": 11, "tags": ["Synthesis", "1M Context"], "desc": "Long-horizon creative & analytical synthesis specialist", "desc_zh": "超长篇幅创作、深度研报综合与多源语料凝练专家"},
    "claude-sonnet-4": {"provider": "Anthropic", "avatar": "/static/characters/claude.webp", "context": 200000, "featured": False, "rank": 12, "tags": ["Classic", "Cache 0.1x"], "desc": "Previous-generation production workhorse", "desc_zh": "成熟稳定的上一代企业生产主力模型"},
    # OpenAI — Top 3 Flagships (GPT-6.2 / GPT-6) + Plaza
    "gpt-6.2-astra": {"provider": "OpenAI", "avatar": "/static/characters/gpt.webp", "context": 1000000, "featured": True, "rank": 4, "tags": ["Flagship", "Deep Research"], "desc": "Top-tier multi-step autonomous research, STEM & system engineering", "desc_zh": "OpenAI 顶级自主深度研究、理工推演与复杂系统工程旗舰"},
    "gpt-6.2-sol": {"provider": "OpenAI", "avatar": "/static/characters/gpt.webp", "context": 1000000, "featured": True, "rank": 5, "tags": ["Balanced", "1M Context"], "desc": "Everyday flagship intelligence for full-stack coding & tool calls", "desc_zh": "全栈代码生成、多步工具调用与日常研发全能主力"},
    "gpt-6-luna": {"provider": "OpenAI", "avatar": "/static/characters/gpt.webp", "context": 512000, "featured": True, "rank": 6, "tags": ["Ultra-Fast", "Low-Cost"], "desc": "Fastest, lowest-cost GPT-6 tier for realtime routing & extraction", "desc_zh": "极速低成本 GPT-6 轻量模型，适合实时路由与结构化抽取"},
    "gpt-6.1-terra": {"provider": "OpenAI", "avatar": "/static/characters/gpt.webp", "context": 1000000, "featured": False, "rank": 13, "tags": ["Multimodal", "Value"], "desc": "Reliable multimodal visual and structured document workflows", "desc_zh": "高性价比多模态视觉解析与结构化文档流水线模型"},
    "o4-mini": {"provider": "OpenAI", "avatar": "/static/characters/gpt.webp", "context": 200000, "featured": False, "rank": 14, "tags": ["Reasoning", "Compact"], "desc": "Compact chain-of-thought STEM reasoning", "desc_zh": "精悍高效的原生思维链数理与算法推理模型"},
    # Google — Top 3 Flagships (Gemini 4 / 3.8) + Plaza
    "gemini-4-carbon": {"provider": "Google", "avatar": "/static/characters/gemini.webp", "context": 2000000, "featured": True, "rank": 7, "tags": ["Flagship", "2M Context"], "desc": "Highest-capability Gemini 4 deep reasoning & full-repo synthesis", "desc_zh": "Gemini 4 最强旗舰，支持 2M 超长上下文全仓代码与深度推理"},
    "gemini-4-neon": {"provider": "Google", "avatar": "/static/characters/gemini.webp", "context": 2000000, "featured": True, "rank": 8, "tags": ["2M Context", "Multimodal"], "desc": "High-efficiency deep analysis across massive multimodal contexts", "desc_zh": "兼顾高吞吐与 2M 原生多模态理解的高效能主力模型"},
    "gemini-3.8-flash": {"provider": "Google", "avatar": "/static/characters/gemini.webp", "context": 1000000, "featured": True, "rank": 9, "tags": ["Ultra-Fast", "Agentic"], "desc": "High-throughput low-cost agentic coding & tool execution", "desc_zh": "高并发低延迟 Agent 编排与高频工具执行首选"},
    "gemini-4-hydrogen": {"provider": "Google", "avatar": "/static/characters/gemini.webp", "context": 1000000, "featured": False, "rank": 15, "tags": ["General", "Fast"], "desc": "Streamlined general-purpose Gemini 4 tier", "desc_zh": "轻快通用的 Gemini 4 日常对话与批处理节点"},
    # DeepSeek — Top 3 Flagships (V4)
    "deepseek-v4-pro": {"provider": "DeepSeek", "avatar": "/static/characters/deepseek.webp", "context": 256000, "featured": True, "rank": 10, "tags": ["Flagship", "Reasoning"], "desc": "DeepSeek V4 Pro flagship for math, code & deep chain-of-thought", "desc_zh": "DeepSeek V4 Pro 旗舰，专精算法竞赛、硬核工程与深度思维链"},
    "deepseek-flash": {"provider": "DeepSeek", "avatar": "/static/characters/deepseek.webp", "context": 256000, "featured": True, "rank": 11, "tags": ["V4.1 Flash", "Ultra-Value"], "desc": "DeepSeek V4.1 Flash high-speed inference at minimal cost", "desc_zh": "DeepSeek V4.1 Flash 极速推理，极致性价比大规模调用首选"},
    "deepseek-r1": {"provider": "DeepSeek", "avatar": "/static/characters/deepseek.webp", "context": 128000, "featured": True, "rank": 12, "tags": ["Open-Weights", "CoT"], "desc": "Classic open-weights reinforcement reasoning checkpoint", "desc_zh": "经典开源强化学习长思维链推理模型"},
    # xAI — Top 3 Flagships (Grok 4.7 / 4.6 / 4.5)
    "grok-4.7": {"provider": "xAI", "avatar": "/static/characters/grok.webp", "context": 512000, "featured": True, "rank": 13, "tags": ["Flagship", "Realtime"], "desc": "xAI flagship reasoning, code synthesis & unfiltered analysis", "desc_zh": "xAI 最新旗舰，强悍代码生成、深度推理与敏锐实时洞察"},
    "grok-4.6": {"provider": "xAI", "avatar": "/static/characters/grok.webp", "context": 512000, "featured": True, "rank": 14, "tags": ["Balanced", "Coding"], "desc": "High-compute Grok 4.6 general engineering model", "desc_zh": "高算力均衡工程模型，适配复杂重构与技术架构问答"},
    "grok-4.5": {"provider": "xAI", "avatar": "/static/characters/grok.webp", "context": 256000, "featured": True, "rank": 15, "tags": ["Fast", "Default"], "desc": "Low-latency Grok 4.5 developer session model", "desc_zh": "低延迟交互式开发辅助与快速问答主力"},
    # Extended Plaza Families (Qwen 4 / Kimi K3.1 / GLM 5.4)
    "qwen4-max": {"provider": "Qwen", "avatar": "/static/characters/qwen.webp", "context": 512000, "featured": False, "rank": 20, "tags": ["Flagship", "Bilingual"], "desc": "Alibaba Qwen4 Max flagship bilingual reasoning & code", "desc_zh": "通义千问 Qwen4 Max 旗舰，中英双语复杂推理与代码能力拔群"},
    "qwen3.5-flash": {"provider": "Qwen", "avatar": "/static/characters/qwen.webp", "context": 256000, "featured": False, "rank": 21, "tags": ["Fast", "Value"], "desc": "High-speed Qwen 3.5 Flash inference", "desc_zh": "千问 3.5 Flash 高速低延迟批处理与轻量化服务节点"},
    "qwen3-vl-plus": {"provider": "Qwen", "avatar": "/static/characters/qwen.webp", "context": 256000, "featured": False, "rank": 22, "tags": ["Vision", "Multimodal"], "desc": "Vision-language UI & document understanding", "desc_zh": "高精度视觉语言模型，擅长 UI 截图识别与复杂图表解析"},
    "kimi-k3.1-pro": {"provider": "Moonshot", "avatar": "/static/characters/kimi.webp", "context": 1000000, "featured": False, "rank": 23, "tags": ["1M Context", "3T MoE"], "desc": "Moonshot 3T-class 1M-context multimodal agentic flagship", "desc_zh": "月之暗面 3T 级混合专家百万上下文多模态 Agent 旗舰"},
    "kimi-k3.1-pro-highspeed": {"provider": "Moonshot", "avatar": "/static/characters/kimi.webp", "context": 1000000, "featured": False, "rank": 24, "tags": ["Highspeed", "1M Context"], "desc": "Accelerated low-TTFT Kimi K3.1 Pro endpoint", "desc_zh": "首字极速加速版 Kimi K3.1 Pro 百万上下文专线"},
    "kimi-k2.7-code": {"provider": "Moonshot", "avatar": "/static/characters/kimi.webp", "context": 256000, "featured": False, "rank": 25, "tags": ["Coding", "Agentic"], "desc": "Dedicated repository-scale coding specialist", "desc_zh": "面向仓库级重构与自动化单元测试的代码专精模型"},
    "glm-5.4": {"provider": "Zhipu", "avatar": "/static/characters/glm.webp", "context": 256000, "featured": False, "rank": 26, "tags": ["Loop-Transformer", "Coding"], "desc": "Zhipu GLM-5.4 flagship loop-transformer for agentic engineering", "desc_zh": "智谱 GLM-5.4 循环 Transformer 架构旗舰，深耕智能体工程"},
    "glm-5.3": {"provider": "Zhipu", "avatar": "/static/characters/glm.webp", "context": 256000, "featured": False, "rank": 27, "tags": ["Reasoning", "Tool-Use"], "desc": "Enterprise function-calling & structured reasoning", "desc_zh": "企业级高可靠 Function Calling 与结构化推演模型"},
    "glm-5.3-flash": {"provider": "Zhipu", "avatar": "/static/characters/glm.webp", "context": 256000, "featured": False, "rank": 28, "tags": ["Ultra-Fast", "Multimodal"], "desc": "Lightweight high-concurrency multimodal GLM", "desc_zh": "超轻量高并发多模态实时推理节点"},
}


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    stop_event = asyncio.Event()
    patrol_task = asyncio.create_task(patrol.background_patrol_loop(SessionLocal, stop_event))
    try:
        yield
    finally:
        stop_event.set()
        patrol_task.cancel()
        try:
            await patrol_task
        except asyncio.CancelledError:
            pass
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
    request.state.req_id = rid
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
    req_id = getattr(request.state, "req_id", "") or uuid.uuid4().hex[:16]
    api_key = accounting.authenticate_key(db, _extract_key(request))
    if api_key is None:
        return JSONResponse(adapters.protocol_error_response(protocol, 401, "Invalid or revoked MOLIPLY API key", "authentication_error"), status_code=401)

    raw_body = await request.body()
    _, det_model, det_stream = adapters.maybe_remap_model(raw_body, None, protocol=protocol, path=path)
    model = det_model or model_hint or "unknown"
    is_stream = det_stream or stream_hint
    est_in_tok, req_max_tok = adapters.estimate_input_tokens_from_body(raw_body)
    sess_fp, sticky_ttl_hint = session_fp.extract_session_fingerprint(request.headers, raw_body)
    eff_group, owner_user, grp_row = accounting.resolve_effective_group(db, api_key)
    grp_mult = Decimal(grp_row.price_multiplier) if grp_row is not None else Decimal("1.0000")
    grp_max_conc = int(grp_row.max_concurrency) if grp_row is not None else 100
    owner_email = api_key.owner_email or ""
    user_scope = owner_email or f"k{api_key.id}"

    # Module 3: ACLs + 3-tier RPM (key/user/group) + 3-tier TPM (key/user/group)
    rl_res = risk.check_request_acl_and_limits(
        api_key=api_key,
        owner_user=owner_user,
        group_row=grp_row,
        group_slug=eff_group,
        protocol=protocol,
        model=model,
        est_input_tokens=est_in_tok,
    )
    if not rl_res.allowed:
        return JSONResponse(
            adapters.protocol_error_response(protocol, rl_res.status_code, rl_res.message, rl_res.error_code),
            status_code=rl_res.status_code,
            headers=rl_res.headers or {},
        )

    # Enforce strict per-group concurrency isolation pool
    if not state_store.acquire_slot(f"grp:{eff_group}", req_id, grp_max_conc, lease_seconds=330):
        return JSONResponse(
            adapters.protocol_error_response(protocol, 429, f"Group '{eff_group}' concurrency limit ({grp_max_conc}) reached", "rate_limit_error"),
            status_code=429,
            headers={"Retry-After": "2"},
        )

    reserve = pricing.estimate_preauth_reserve_usd(
        model=model,
        est_input_tokens=est_in_tok,
        max_output_tokens=req_max_tok,
        group_multiplier=grp_mult,
        db=db,
    )
    if not accounting.reserve_credit(db, api_key.id, reserve, req_id=req_id):
        state_store.release_slot(f"grp:{eff_group}", req_id)
        return JSONResponse(adapters.protocol_error_response(protocol, 402, "Insufficient API credit balance", "insufficient_quota"), status_code=402)

    tried: list[int] = []
    last_err, last_code = f"No healthy upstream channel available for group '{eff_group}'", 503

    for _ in range(4):
        picked = ch_router.select_channel_with_slot(
            db,
            protocol=protocol,
            model=model,
            api_key_id=api_key.id,
            user_scope=user_scope,
            group_slug=eff_group,
            session_fp=sess_fp,
            req_id=req_id,
            sticky_ttl_override=sticky_ttl_hint,
            exclude_ids=tried,
        )
        if picked is None:
            break
        ch, slot_id, is_probe = picked
        tried.append(ch.id)
        cid, cm = ch.id, Decimal(ch.cost_multiplier)
        fb_timeout = max(0.05, float(ch.first_byte_timeout_sec or settings.default_first_byte_timeout_sec))
        send_body, eff_model, _ = adapters.maybe_remap_model(raw_body, ch.model_map_json, protocol=protocol, path=path)
        eff_model = eff_model or model
        try:
            cred = await credentials.resolve_channel_credential(db, ch)
        except credentials.CredentialError as exc:
            ch_router.release_channel_slot(cid, slot_id)
            if is_probe:
                ch_router.record_channel_failure(db, cid, reason=f"cred:{exc}", was_probe=True)
            last_err, last_code = str(exc), 503
            continue

        url = _upstream_url(ch.base_url, path, request.url.query)
        headers = adapters.build_upstream_headers(dict(request.headers), cred)
        client = adapters.get_upstream_client(cid, cred.proxy_url)

        for auth_try in range(2):
            try:
                if is_stream:
                    req_obj = client.build_request(
                        request.method,
                        url,
                        headers=headers,
                        content=send_body,
                        timeout=httpx.Timeout(connect=min(10.0, fb_timeout), read=settings.stream_read_timeout_sec, write=60.0, pool=10.0),
                    )
                    resp = await asyncio.wait_for(client.send(req_obj, stream=True), timeout=fb_timeout)
                else:
                    resp = await asyncio.wait_for(
                        client.request(request.method, url, headers=headers, content=send_body),
                        timeout=max(fb_timeout, 30.0) if ch.first_byte_timeout_sec == 15 else fb_timeout,
                    )
            except (httpx.HTTPError, asyncio.TimeoutError) as exc:
                ch_router.release_channel_slot(cid, slot_id)
                ch_router.record_channel_failure(db, cid, reason=f"net:{type(exc).__name__}:{exc}", was_probe=is_probe)
                last_err, last_code = f"Upstream network/timeout: {type(exc).__name__}", 504 if isinstance(exc, (httpx.TimeoutException, asyncio.TimeoutError)) else 502
                break

            if resp.status_code == 401 and cred.refreshable and auth_try == 0:
                await resp.aclose()
                try:
                    cred = await credentials.resolve_channel_credential(db, ch, force_refresh=True)
                    headers = adapters.build_upstream_headers(dict(request.headers), cred)
                    continue
                except credentials.CredentialError as exc:
                    ch_router.release_channel_slot(cid, slot_id)
                    ch_router.evict_dead_pool_channel(db, cid, status="AUTH_EXPIRED", reason=str(exc))
                    last_err, last_code = str(exc), 503
                    break

            if resp.status_code in {401, 403}:
                sc = resp.status_code
                await resp.aclose()
                ch_router.release_channel_slot(cid, slot_id)
                if ch.auth_type in {"oauth_token", "cce_pool"}:
                    ch_router.evict_dead_pool_channel(
                        db,
                        cid,
                        status="AUTH_EXPIRED" if sc == 401 else "DISABLED_BANNED",
                        reason=f"upstream_http_{sc}",
                    )
                else:
                    ch_router.record_channel_failure(db, cid, reason=f"upstream_auth_{sc}", was_probe=is_probe)
                last_err, last_code = f"Upstream channel credential error ({sc})", 502
                break

            if resp.status_code in _RETRYABLE:
                sc = resp.status_code
                ra = ch_router.parse_retry_after_seconds(resp.headers)
                await resp.aclose()
                ch_router.release_channel_slot(cid, slot_id)
                ch_router.record_channel_failure(db, cid, reason=f"http_{sc}", retry_after_seconds=ra, was_probe=is_probe)
                last_err, last_code = f"Upstream HTTP {sc}", sc
                break

            if is_stream:
                out_h = {k: v for k, v in resp.headers.items() if k.lower() not in {"content-length", "transfer-encoding", "connection"}}
                out_h["x-moliply-channel"] = str(cid)
                out_h["x-moliply-group"] = eff_group
                out_h["x-moliply-session-fp"] = sess_fp

                async def _gen(r=resp, ch_id=cid, s_id=slot_id, probe_flag=is_probe, m=eff_model, mult=cm, g_mult=grp_mult, g_slug=eff_group, kid=api_key.id, rid=req_id, est_in=est_in_tok) -> AsyncIterator[bytes]:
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
                        if buf.strip():
                            adapters.update_usage_from_sse_line(protocol, buf, usage)
                        await r.aclose()
                        ch_router.release_channel_slot(ch_id, s_id)
                        state_store.release_slot(f"grp:{g_slug}", rid)

                        # Reconcile mid-stream disconnects or missing final usage chunk
                        billing_src = "upstream_exact"
                        final_in = usage.input_tokens
                        final_out = usage.output_tokens
                        if not usage.saw_authoritative_usage:
                            est_out = usage.estimated_streamed_output_tokens()
                            if est_out > 0 or final_in > 0:
                                billing_src = "stream_abort_estimated"
                                final_in = final_in if final_in > 0 else est_in
                                final_out = max(final_out, est_out)

                        with SessionLocal() as sdb:
                            retail, up = pricing.calculate_costs(
                                model=m,
                                input_tokens=final_in,
                                output_tokens=final_out,
                                cache_creation_tokens=usage.cache_creation_tokens,
                                cache_creation_1h_tokens=usage.cache_creation_1h_tokens,
                                cache_read_tokens=usage.cache_read_tokens,
                                group_multiplier=g_mult,
                                upstream_cost_multiplier=mult,
                                db=sdb,
                            )
                            accounting.settle_credit(sdb, kid, reserved_usd=reserve, actual_cost_usd=retail, req_id=rid)
                            risk.reconcile_tpm_post_usage(
                                key_id=kid,
                                user_email=owner_email,
                                group_slug=g_slug,
                                est_reserved_tokens=est_in,
                                actual_total_tokens=final_in + final_out + usage.cache_read_tokens + usage.cache_creation_tokens + usage.cache_creation_1h_tokens,
                            )
                            risk.evaluate_spend_anomaly(sdb, key_id=kid, user_email=owner_email, cost_usd=retail, model=m)
                            if r.status_code < 400:
                                ch_router.record_channel_success(sdb, ch_id, was_probe=probe_flag)
                        _log_usage(
                            request_id=rid,
                            api_key_id=kid,
                            channel_id=ch_id,
                            group_slug=g_slug,
                            protocol=protocol,
                            model=m,
                            is_stream=True,
                            status_code=r.status_code,
                            input_tokens=final_in,
                            output_tokens=final_out,
                            cache_creation_tokens=usage.cache_creation_tokens + usage.cache_creation_1h_tokens,
                            cache_read_tokens=usage.cache_read_tokens,
                            cost_usd=retail,
                            upstream_cost_usd=up,
                            group_multiplier=g_mult,
                            billing_source=billing_src,
                            ttft_ms=ttft,
                            total_ms=int((time.monotonic() - t0) * 1000),
                        )

                return StreamingResponse(_gen(), status_code=resp.status_code, media_type=resp.headers.get("content-type", "text/event-stream"), headers=out_h)

            content, sc = resp.content, resp.status_code
            ch_router.release_channel_slot(cid, slot_id)
            state_store.release_slot(f"grp:{eff_group}", req_id)
            usage = adapters.UsageSummary()
            if sc < 400:
                ch_router.record_channel_success(db, cid, was_probe=is_probe)
                try:
                    usage = adapters.extract_usage_from_json(protocol, json.loads(content))
                except ValueError:
                    pass
            retail, up = pricing.calculate_costs(
                model=eff_model,
                input_tokens=usage.input_tokens,
                output_tokens=usage.output_tokens,
                cache_creation_tokens=usage.cache_creation_tokens,
                cache_creation_1h_tokens=usage.cache_creation_1h_tokens,
                cache_read_tokens=usage.cache_read_tokens,
                group_multiplier=grp_mult,
                upstream_cost_multiplier=cm,
                db=db,
            )
            accounting.settle_credit(db, api_key.id, reserved_usd=reserve, actual_cost_usd=retail, req_id=req_id)
            risk.reconcile_tpm_post_usage(
                key_id=api_key.id,
                user_email=owner_email,
                group_slug=eff_group,
                est_reserved_tokens=est_in_tok,
                actual_total_tokens=usage.input_tokens + usage.output_tokens + usage.cache_read_tokens + usage.cache_creation_tokens + usage.cache_creation_1h_tokens,
            )
            risk.evaluate_spend_anomaly(db, key_id=api_key.id, user_email=owner_email, cost_usd=retail, model=eff_model)
            ms = int((time.monotonic() - t0) * 1000)
            _log_usage(
                request_id=req_id,
                api_key_id=api_key.id,
                channel_id=cid,
                group_slug=eff_group,
                protocol=protocol,
                model=eff_model,
                is_stream=False,
                status_code=sc,
                input_tokens=usage.input_tokens,
                output_tokens=usage.output_tokens,
                cache_creation_tokens=usage.cache_creation_tokens + usage.cache_creation_1h_tokens,
                cache_read_tokens=usage.cache_read_tokens,
                cost_usd=retail,
                upstream_cost_usd=up,
                group_multiplier=grp_mult,
                billing_source="upstream_exact",
                ttft_ms=ms,
                total_ms=ms,
            )
            return Response(
                content=content,
                status_code=sc,
                media_type=resp.headers.get("content-type", "application/json"),
                headers={"x-moliply-channel": str(cid), "x-moliply-group": eff_group, "x-moliply-session-fp": sess_fp},
            )

    state_store.release_slot(f"grp:{eff_group}", req_id)
    accounting.settle_credit(db, api_key.id, reserved_usd=reserve, actual_cost_usd=Decimal("0"), req_id=req_id)
    return JSONResponse(adapters.protocol_error_response(protocol, last_code, last_err, "upstream_error"), status_code=last_code)


@app.get("/", response_class=HTMLResponse)
@app.get("/workspace", response_class=HTMLResponse)
@app.get("/models", response_class=HTMLResponse)
@app.get("/pricing", response_class=HTMLResponse)
@app.get("/docs", response_class=HTMLResponse)
async def home() -> HTMLResponse:
    return HTMLResponse(PORTAL_HTML.read_text(encoding="utf-8"))


@app.get("/admin", response_class=HTMLResponse)
async def admin_console() -> HTMLResponse:
    return HTMLResponse(ADMIN_HTML.read_text(encoding="utf-8"))


@app.get("/healthz")
async def healthz() -> dict[str, Any]:
    return {"ok": True, "service": "moliply.com-relay"}


@app.get("/v1/status")
@app.get("/api/v1/public/status")
def public_status(db: Session = Depends(get_db)) -> dict[str, Any]:
    return status_api.build_public_status(db)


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
                "context_length": _MODEL_META.get(s.model_pattern, {}).get("context", 256000),
                "featured": bool(_MODEL_META.get(s.model_pattern, {}).get("featured", False)),
                "rank": int(_MODEL_META.get(s.model_pattern, {}).get("rank", 99)),
                "tags": _MODEL_META.get(s.model_pattern, {}).get("tags", []),
                "description": _MODEL_META.get(s.model_pattern, {}).get("desc", "Zero-mutation pass-through frontier model"),
                "description_zh": _MODEL_META.get(s.model_pattern, {}).get("desc_zh", ""),
                "input_per_1m": float(s.input_per_1m),
                "output_per_1m": float(s.output_per_1m),
                "cache_write_per_1m": float(s.cache_write_per_1m),
                "cache_read_per_1m": float(s.cache_read_per_1m),
            }
            for s in sorted(specs, key=lambda x: (_MODEL_META.get(x.model_pattern, {}).get("rank", 99), x.model_pattern))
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
