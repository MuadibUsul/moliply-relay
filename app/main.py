"""MOLIPLY.COM — Standalone FastAPI application (Data Plane + Customer Portal + Admin)."""

from __future__ import annotations

import asyncio
from contextlib import asynccontextmanager
from datetime import timedelta
from decimal import Decimal
import json
import logging
import math
from pathlib import Path
import re
import time
from typing import Any
from urllib.parse import urlencode
import uuid

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import func
from sqlalchemy.orm import Session

from app.admin_routes import admin_router, bridge_router
from app.auth_routes import _validate_public_https_url, require_user, router as auth_router
from app.billing_routes import billing_router
from app.provider_routes import provider_admin_router, provider_router
from app.config import settings
from app.crypto import decrypt_text
from app.database import SessionLocal, get_db, init_db
from app.engine import account_pool, accounting, adapters, credentials, model_discovery, patrol, pricing, readiness, risk, router as ch_router, session_fp, status_api, subscription_accounts, subscription_pool
from app.engine.state_store import state_store
from app.engine.streams import RelayStreamingResponse, StreamMonitor, UpstreamStreamPump
from app.models import RelayApiKey, RelayChannel, RelayPoolAccount, RelaySubscriptionAccount, RelayUsageLog, RelayUser, RelayUserByokKey, utcnow
from app.subscription_routes import subscription_admin_router, subscription_callback_router

logger = logging.getLogger(__name__)

BASE_DIR = Path(__file__).resolve().parents[1]
PORTAL_HTML = Path(__file__).with_name("portal.html")
ADMIN_HTML = Path(__file__).with_name("admin.html")
PROVIDER_HTML = Path(__file__).with_name("provider.html")
TRANSPARENCY_HTML = Path(__file__).with_name("transparency.html")
STATIC_DIR = BASE_DIR / "static"

_RETRYABLE = frozenset({408, 429, 500, 502, 503, 504, 529})
_AUTH_QUERY_PARAMS = frozenset({"key", "api_key", "api-key", "x-api-key", "x-goog-api-key", "access_token", "authorization"})
_DROP_STREAM_HEADERS = frozenset({"content-length", "content-encoding", "transfer-encoding", "connection", "set-cookie"})
_CHATGPT_SUBSCRIPTION_ERRORS = {
    "subscription_sharing_user_not_eligible": "ChatGPT plan usage is unavailable for the connected account or workspace",
    credentials.CHATGPT_SUBSCRIPTION_LIMIT: "ChatGPT plan usage is limited. Review Usage in ChatGPT Settings",
    "subscription_sharing_usage_unavailable": "ChatGPT plan usage is temporarily unavailable",
    "subscription_sharing_unsupported_capability": "The requested capability is unavailable through ChatGPT plan usage",
    "subscription_sharing_route_not_supported": "The ChatGPT plan does not support this route",
    "subscription_sharing_invalid_user": "The connected ChatGPT account must be reauthorized",
    "chatpass_v2_scope_not_authorized": "The ChatGPT account has not authorized plan usage",
    "chatpass_v2_invalid_authorization_context": "The ChatGPT account must reauthorize plan usage",
    "subscription_sharing_user_unavailable": "The ChatGPT account is temporarily unavailable",
}
_CHATGPT_SUBSCRIPTION_REAUTHORIZE_ERRORS = frozenset({
    "subscription_sharing_user_not_eligible", "subscription_sharing_invalid_user",
    "chatpass_v2_scope_not_authorized", "chatpass_v2_invalid_authorization_context",
})
_CLAUDE_SUBSCRIPTION_ERRORS = {
    "subscription_usage_limit_exceeded": "Claude plan usage is limited. Check Usage in Claude settings",
    "oauth_token_expired": "The connected Claude account must be reauthorized",
    "oauth_token_revoked": "The connected Claude account must be reauthorized",
}
_GEMINI_SUBSCRIPTION_ERRORS = {
    "subscription_usage_limit_exceeded": "Gemini plan usage is limited. Check usage in Google AI Studio",
}
_MANAGED_ERRORS: dict[str, dict[str, str]] = {
    "openai": _CHATGPT_SUBSCRIPTION_ERRORS,
    "anthropic": _CLAUDE_SUBSCRIPTION_ERRORS,
    "gemini": _GEMINI_SUBSCRIPTION_ERRORS,
}
_MANAGED_FALLBACK_ERROR = "Plan usage request was rejected"

_MODEL_META: dict[str, dict[str, Any]] = {
    # Anthropic — Top 3 Flagships (Claude 5.5) + Production Series
    "claude-opus-5-5": {"provider": "Anthropic", "avatar": "/static/characters/claude.webp", "context": 1000000, "featured": True, "rank": 1, "tags": ["Flagship", "1M Context", "Cache 0.1x"], "desc": "Frontier agentic coding, deep architecture & long-horizon reasoning", "desc_zh": "前沿智能体工程、复杂系统架构与超长周期深度推理旗舰"},
    "claude-sonnet-5-5": {"provider": "Anthropic", "avatar": "/static/characters/claude.webp", "context": 1000000, "featured": True, "rank": 2, "tags": ["Coding #1", "1M Context", "Cache 0.1x"], "desc": "Optimal speed & intelligence balance for Claude Code and Cursor", "desc_zh": "速度与智力的黄金平衡，Claude Code 与 Cursor 首选主力"},
    "claude-haiku-5-5": {"provider": "Anthropic", "avatar": "/static/characters/claude.webp", "context": 1000000, "featured": True, "rank": 3, "tags": ["Sub-Second", "High-RPM"], "desc": "Ultra-low latency 1M-context model for high-volume agent loops", "desc_zh": "亚秒级响应百万上下文轻量旗舰，专为高频 Agent 循环优化"},
    "claude-fable-5-2": {"provider": "Anthropic", "avatar": "/static/characters/claude.webp", "context": 1000000, "featured": False, "rank": 16, "tags": ["Synthesis", "1M Context"], "desc": "Long-horizon creative & analytical synthesis specialist", "desc_zh": "超长篇幅创作、深度研报综合与多源语料凝练专家"},
    "claude-opus-4-5": {"provider": "Anthropic", "avatar": "/static/characters/claude.webp", "context": 200000, "featured": False, "rank": 17, "tags": ["Claude 4.5", "Cache 0.1x"], "desc": "Claude Opus 4.5 high-precision engineering & research model", "desc_zh": "Claude Opus 4.5 高精度复杂工程与深度推理模型"},
    "claude-sonnet-4-5": {"provider": "Anthropic", "avatar": "/static/characters/claude.webp", "context": 200000, "featured": False, "rank": 18, "tags": ["Claude 4.5", "Coding"], "desc": "Claude Sonnet 4.5 widely-adopted coding agent model", "desc_zh": "Claude Sonnet 4.5 广泛兼容的生产级代码与工具调用模型"},
    "claude-haiku-4-5": {"provider": "Anthropic", "avatar": "/static/characters/claude.webp", "context": 200000, "featured": False, "rank": 19, "tags": ["Claude 4.5", "Fast"], "desc": "Fast, cost-efficient Claude Haiku 4.5 endpoint", "desc_zh": "高吞吐低延迟 Claude Haiku 4.5 实时任务节点"},
    "claude-opus-4": {"provider": "Anthropic", "avatar": "/static/characters/claude.webp", "context": 200000, "featured": False, "rank": 30, "tags": ["Classic", "Cache 0.1x"], "desc": "Claude Opus 4 enterprise reasoning model", "desc_zh": "Claude Opus 4 企业级深度推理模型"},
    "claude-sonnet-4": {"provider": "Anthropic", "avatar": "/static/characters/claude.webp", "context": 200000, "featured": False, "rank": 31, "tags": ["Classic", "Cache 0.1x"], "desc": "Previous-generation production workhorse", "desc_zh": "成熟稳定的企业生产主力模型"},
    "claude-3-7-sonnet": {"provider": "Anthropic", "avatar": "/static/characters/claude.webp", "context": 200000, "featured": False, "rank": 32, "tags": ["Extended Thinking", "Compat"], "desc": "Claude 3.7 Sonnet hybrid reasoning compatibility ID", "desc_zh": "Claude 3.7 Sonnet 混合思维链兼容模型"},
    "claude-3-5-sonnet": {"provider": "Anthropic", "avatar": "/static/characters/claude.webp", "context": 200000, "featured": False, "rank": 33, "tags": ["SDK Default", "Compat"], "desc": "Legacy SDK default Claude 3.5 Sonnet model", "desc_zh": "兼容各类存量客户端默认配置的 Claude 3.5 Sonnet"},
    # OpenAI — Top 3 Flagships (GPT-6.2 / GPT-6) + GPT-4.1 / GPT-4o / o-Series / Embeddings
    "gpt-6.2-astra": {"provider": "OpenAI", "avatar": "/static/characters/gpt.webp", "context": 1000000, "featured": True, "rank": 4, "tags": ["Flagship", "Deep Research"], "desc": "Top-tier multi-step autonomous research, STEM & system engineering", "desc_zh": "OpenAI 顶级自主深度研究、理工推演与复杂系统工程旗舰"},
    "gpt-6.2-sol": {"provider": "OpenAI", "avatar": "/static/characters/gpt.webp", "context": 1000000, "featured": True, "rank": 5, "tags": ["Balanced", "1M Context"], "desc": "Everyday flagship intelligence for full-stack coding & tool calls", "desc_zh": "全栈代码生成、多步工具调用与日常研发全能主力"},
    "gpt-6-luna": {"provider": "OpenAI", "avatar": "/static/characters/gpt.webp", "context": 512000, "featured": True, "rank": 6, "tags": ["Ultra-Fast", "Low-Cost"], "desc": "Fastest, lowest-cost GPT-6 tier for realtime routing & extraction", "desc_zh": "极速低成本 GPT-6 轻量模型，适合实时路由与结构化抽取"},
    "gpt-6.1-terra": {"provider": "OpenAI", "avatar": "/static/characters/gpt.webp", "context": 1000000, "featured": False, "rank": 20, "tags": ["Multimodal", "Value"], "desc": "Reliable multimodal visual and structured document workflows", "desc_zh": "高性价比多模态视觉解析与结构化文档流水线模型"},
    "gpt-4.1": {"provider": "OpenAI", "avatar": "/static/characters/gpt.webp", "context": 1000000, "featured": False, "rank": 34, "tags": ["1M Context", "Coding"], "desc": "GPT-4.1 1M-context instruction-following & diff coding model", "desc_zh": "GPT-4.1 百万上下文精准指令遵循与代码补丁模型"},
    "gpt-4.1-mini": {"provider": "OpenAI", "avatar": "/static/characters/gpt.webp", "context": 1000000, "featured": False, "rank": 35, "tags": ["1M Context", "Fast"], "desc": "High-speed 1M-context GPT-4.1 Mini workhorse", "desc_zh": "高速高性价比百万上下文 GPT-4.1 Mini 节点"},
    "gpt-4o": {"provider": "OpenAI", "avatar": "/static/characters/gpt.webp", "context": 128000, "featured": False, "rank": 36, "tags": ["Multimodal", "Standard"], "desc": "Universal OpenAI multimodal chat completion baseline", "desc_zh": "通用客户端标准兼容的 GPT-4o 多模态模型"},
    "gpt-4o-mini": {"provider": "OpenAI", "avatar": "/static/characters/gpt.webp", "context": 128000, "featured": False, "rank": 37, "tags": ["Lightweight", "High-RPM"], "desc": "Ultra-economical lightweight OpenAI model", "desc_zh": "轻量级高频翻译、分类与批处理经济模型"},
    "o3": {"provider": "OpenAI", "avatar": "/static/characters/gpt.webp", "context": 200000, "featured": False, "rank": 38, "tags": ["Reasoning", "STEM"], "desc": "OpenAI o3 deep reasoning model for math, science & architecture", "desc_zh": "OpenAI o3 深度数理逻辑与架构推演模型"},
    "o4-mini": {"provider": "OpenAI", "avatar": "/static/characters/gpt.webp", "context": 200000, "featured": False, "rank": 39, "tags": ["Reasoning", "Compact"], "desc": "Compact chain-of-thought STEM reasoning", "desc_zh": "精悍高效的原生思维链数理与算法推理模型"},
    "o3-mini": {"provider": "OpenAI", "avatar": "/static/characters/gpt.webp", "context": 200000, "featured": False, "rank": 40, "tags": ["Reasoning", "Fast"], "desc": "Fast STEM chain-of-thought reasoning endpoint", "desc_zh": "快速思维链代码与理科推理模型"},
    "text-embedding-3-large": {"provider": "OpenAI", "avatar": "/static/characters/gpt.webp", "context": 8192, "featured": False, "rank": 60, "tags": ["Embeddings", "3072-dim"], "desc": "High-dimensional vector embeddings for RAG & semantic retrieval", "desc_zh": "3072 维高精度向量检索与企业知识库 RAG 嵌入模型"},
    "text-embedding-3-small": {"provider": "OpenAI", "avatar": "/static/characters/gpt.webp", "context": 8192, "featured": False, "rank": 61, "tags": ["Embeddings", "1536-dim"], "desc": "Low-cost vector embeddings for high-volume indexing", "desc_zh": "超低成本大规模文档索引向量嵌入模型"},
    # Google — Top 3 Flagships (Gemini 4 / 3.8) + 2.5 Series
    "gemini-4-carbon": {"provider": "Google", "avatar": "/static/characters/gemini.webp", "context": 2000000, "featured": True, "rank": 7, "tags": ["Flagship", "2M Context"], "desc": "Highest-capability Gemini 4 deep reasoning & full-repo synthesis", "desc_zh": "Gemini 4 最强旗舰，支持 2M 超长上下文全仓代码与深度推理"},
    "gemini-4-neon": {"provider": "Google", "avatar": "/static/characters/gemini.webp", "context": 2000000, "featured": True, "rank": 8, "tags": ["2M Context", "Multimodal"], "desc": "High-efficiency deep analysis across massive multimodal contexts", "desc_zh": "兼顾高吞吐与 2M 原生多模态理解的高效能主力模型"},
    "gemini-3.8-flash": {"provider": "Google", "avatar": "/static/characters/gemini.webp", "context": 1000000, "featured": True, "rank": 9, "tags": ["Ultra-Fast", "Agentic"], "desc": "High-throughput low-cost agentic coding & tool execution", "desc_zh": "高并发低延迟 Agent 编排与高频工具执行首选"},
    "gemini-4-hydrogen": {"provider": "Google", "avatar": "/static/characters/gemini.webp", "context": 1000000, "featured": False, "rank": 21, "tags": ["General", "Fast"], "desc": "Streamlined general-purpose Gemini 4 tier", "desc_zh": "轻快通用的 Gemini 4 日常对话与批处理节点"},
    "gemini-2.5-pro": {"provider": "Google", "avatar": "/static/characters/gemini.webp", "context": 1000000, "featured": False, "rank": 41, "tags": ["1M Context", "Thinking"], "desc": "Gemini 2.5 Pro multimodal reasoning & coding model", "desc_zh": "Gemini 2.5 Pro 百万上下文多模态思考与代码模型"},
    "gemini-2.5-flash": {"provider": "Google", "avatar": "/static/characters/gemini.webp", "context": 1000000, "featured": False, "rank": 42, "tags": ["1M Context", "Fast"], "desc": "Gemini 2.5 Flash low-latency multimodal model", "desc_zh": "Gemini 2.5 Flash 高速多模态实时处理模型"},
    # DeepSeek — Top 3 Flagships (V4) + Standard Official IDs
    "deepseek-v4-pro": {"provider": "DeepSeek", "avatar": "/static/characters/deepseek.webp", "context": 256000, "featured": True, "rank": 10, "tags": ["Flagship", "Reasoning"], "desc": "DeepSeek V4 Pro flagship for math, code & deep chain-of-thought", "desc_zh": "DeepSeek V4 Pro 旗舰，专精算法竞赛、硬核工程与深度思维链"},
    "deepseek-flash": {"provider": "DeepSeek", "avatar": "/static/characters/deepseek.webp", "context": 256000, "featured": True, "rank": 11, "tags": ["V4.1 Flash", "Ultra-Value"], "desc": "DeepSeek V4.1 Flash high-speed inference at minimal cost", "desc_zh": "DeepSeek V4.1 Flash 极速推理，极致性价比大规模调用首选"},
    "deepseek-r1": {"provider": "DeepSeek", "avatar": "/static/characters/deepseek.webp", "context": 128000, "featured": True, "rank": 12, "tags": ["Open-Weights", "CoT"], "desc": "Classic open-weights reinforcement reasoning checkpoint", "desc_zh": "经典开源强化学习长思维链推理模型"},
    "deepseek-reasoner": {"provider": "DeepSeek", "avatar": "/static/characters/deepseek.webp", "context": 128000, "featured": False, "rank": 43, "tags": ["Official ID", "CoT"], "desc": "Standard DeepSeek Reasoner official SDK model ID", "desc_zh": "兼容官方 SDK 的 deepseek-reasoner 深度思考端点"},
    "deepseek-chat": {"provider": "DeepSeek", "avatar": "/static/characters/deepseek.webp", "context": 128000, "featured": False, "rank": 44, "tags": ["Official ID", "Value"], "desc": "Standard DeepSeek Chat official SDK model ID", "desc_zh": "兼容官方 SDK 的 deepseek-chat 高性价比对话端点"},
    # xAI — Top 3 Flagships (Grok 4.7 / 4.6 / 4.5)
    "grok-4.7": {"provider": "xAI", "avatar": "/static/characters/grok.webp", "context": 512000, "featured": True, "rank": 13, "tags": ["Flagship", "Realtime"], "desc": "xAI flagship reasoning, code synthesis & unfiltered analysis", "desc_zh": "xAI 最新旗舰，强悍代码生成、深度推理与敏锐实时洞察"},
    "grok-4.6": {"provider": "xAI", "avatar": "/static/characters/grok.webp", "context": 512000, "featured": True, "rank": 14, "tags": ["Balanced", "Coding"], "desc": "High-compute Grok 4.6 general engineering model", "desc_zh": "高算力均衡工程模型，适配复杂重构与技术架构问答"},
    "grok-4.5": {"provider": "xAI", "avatar": "/static/characters/grok.webp", "context": 256000, "featured": True, "rank": 15, "tags": ["Fast", "Default"], "desc": "Low-latency Grok 4.5 developer session model", "desc_zh": "低延迟交互式开发辅助与快速问答主力"},
    # Extended Plaza Families (Qwen 4 / Kimi K3.1 / GLM 5.4)
    "qwen4-max": {"provider": "Qwen", "avatar": "/static/characters/qwen.webp", "context": 512000, "featured": False, "rank": 22, "tags": ["Flagship", "Bilingual"], "desc": "Alibaba Qwen4 Max flagship bilingual reasoning & code", "desc_zh": "通义千问 Qwen4 Max 旗舰，中英双语复杂推理与代码能力拔群"},
    "qwen3.5-flash": {"provider": "Qwen", "avatar": "/static/characters/qwen.webp", "context": 256000, "featured": False, "rank": 23, "tags": ["Fast", "Value"], "desc": "High-speed Qwen 3.5 Flash inference", "desc_zh": "千问 3.5 Flash 高速低延迟批处理与轻量化服务节点"},
    "qwen3-vl-plus": {"provider": "Qwen", "avatar": "/static/characters/qwen.webp", "context": 256000, "featured": False, "rank": 24, "tags": ["Vision", "Multimodal"], "desc": "Vision-language UI & document understanding", "desc_zh": "高精度视觉语言模型，擅长 UI 截图识别与复杂图表解析"},
    "kimi-k3.1-pro": {"provider": "Moonshot", "avatar": "/static/characters/kimi.webp", "context": 1000000, "featured": False, "rank": 25, "tags": ["1M Context", "3T MoE"], "desc": "Moonshot 3T-class 1M-context multimodal agentic flagship", "desc_zh": "月之暗面 3T 级混合专家百万上下文多模态 Agent 旗舰"},
    "kimi-k3.1-pro-highspeed": {"provider": "Moonshot", "avatar": "/static/characters/kimi.webp", "context": 1000000, "featured": False, "rank": 26, "tags": ["Highspeed", "1M Context"], "desc": "Accelerated low-TTFT Kimi K3.1 Pro endpoint", "desc_zh": "首字极速加速版 Kimi K3.1 Pro 百万上下文专线"},
    "kimi-k2.7-code": {"provider": "Moonshot", "avatar": "/static/characters/kimi.webp", "context": 256000, "featured": False, "rank": 27, "tags": ["Coding", "Agentic"], "desc": "Dedicated repository-scale coding specialist", "desc_zh": "面向仓库级重构与自动化单元测试的代码专精模型"},
    "glm-5.4": {"provider": "Zhipu", "avatar": "/static/characters/glm.webp", "context": 256000, "featured": False, "rank": 28, "tags": ["Loop-Transformer", "Coding"], "desc": "Zhipu GLM-5.4 flagship loop-transformer for agentic engineering", "desc_zh": "智谱 GLM-5.4 循环 Transformer 架构旗舰，深耕智能体工程"},
    "glm-5.3": {"provider": "Zhipu", "avatar": "/static/characters/glm.webp", "context": 256000, "featured": False, "rank": 29, "tags": ["Reasoning", "Tool-Use"], "desc": "Enterprise function-calling & structured reasoning", "desc_zh": "企业级高可靠 Function Calling 与结构化推演模型"},
    "glm-5.3-flash": {"provider": "Zhipu", "avatar": "/static/characters/glm.webp", "context": 256000, "featured": False, "rank": 45, "tags": ["Ultra-Fast", "Multimodal"], "desc": "Lightweight high-concurrency multimodal GLM", "desc_zh": "超轻量高并发多模态实时推理节点"},
}


def get_production_security_warnings() -> list[str]:
    warnings: list[str] = []
    if settings.secret_key in {"dev-moliply-relay-secret-change-in-production", "change-me-to-random-64-char-secret"} or len(settings.secret_key) < 24:
        warnings.append("SECRET_KEY 仍为默认或弱密钥，请在 .env 中配置至少 32 位随机强密钥")
    if settings.admin_password in {"admin123456", "change-me-strong-password"} or len(settings.admin_password) < 10:
        warnings.append("ADMIN_PASSWORD 仍为默认密码或少于 10 位，请立即修改强密码")
    if settings.relay_internal_secret in {"dev-internal-bridge-secret", "change-me-shared-secret-with-moliply-shop"}:
        warnings.append("RELAY_INTERNAL_SECRET 仍为默认密钥，如启用商城互通请配置高强度共享密钥")
    if not settings.master_aes_key.strip():
        warnings.append("MASTER_AES_KEY 未单独设置（当前派生自 SECRET_KEY），生产环境建议独立配置 32 字节 Base64 密钥")
    return warnings


@asynccontextmanager
async def lifespan(_: FastAPI):
    init_db()
    if settings.app_env.strip().lower() == "production":
        for w in get_production_security_warnings():
            logger.warning("[SECURITY] %s", w)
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


app = FastAPI(title="MOLIPLY.COM AI Relay", lifespan=lifespan, docs_url="/openapi-docs", redoc_url=None)

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=False,
    allow_methods=["GET", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"],
    allow_headers=["*"],
    expose_headers=[
        "X-Request-Id",
        "X-Moliply-Request-Id",
        "Retry-After",
        "X-RateLimit-Scope",
        "X-RateLimit-Metric",
        "X-RateLimit-Limit",
        "x-moliply-channel",
        "x-moliply-group",
        "x-moliply-session-fp",
        "x-moliply-byok",
    ],
)

if STATIC_DIR.is_dir():
    app.mount("/static", StaticFiles(directory=str(STATIC_DIR)), name="static")

app.include_router(auth_router)
app.include_router(billing_router)
app.include_router(admin_router)
app.include_router(bridge_router)
app.include_router(subscription_admin_router)
app.include_router(subscription_callback_router)
app.include_router(provider_router)
app.include_router(provider_admin_router)


@app.middleware("http")
async def _req_id_mw(request: Request, call_next):
    caller_id = (request.headers.get("x-request-id") or "").strip()[:64]
    rid = uuid.uuid4().hex
    request.state.req_id = rid
    resp = await call_next(request)
    resp.headers["X-Request-Id"] = caller_id or rid
    resp.headers["X-Moliply-Request-Id"] = rid
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("X-Frame-Options", "SAMEORIGIN")
    resp.headers.setdefault("Referrer-Policy", "strict-origin-when-cross-origin")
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


def _upstream_query(request: Request) -> str:
    return urlencode([(k, v) for k, v in request.query_params.multi_items() if k.lower() not in _AUTH_QUERY_PARAMS])


def _chatgpt_request_headers(cred: credentials.ResolvedCredential) -> dict[str, str]:
    return {
        "Accept": "text/event-stream", "Content-Type": "application/json",
        "Authorization": f"Bearer {cred.secret}",
    }


def _managed_request_headers(
    provider: str, cred: credentials.ResolvedCredential, is_stream: bool, extra: dict[str, str] | None = None,
) -> dict[str, str]:
    """Fixed vendor header set; only Claude keeps harmless caller headers.

    The ChatGPT plan endpoint rejects caller headers such as
    `OpenAI-Organization`, while Code Assist ignores them.
    """
    headers = {"Authorization": f"Bearer {cred.secret}", "Content-Type": "application/json"}
    if is_stream:
        headers["Accept"] = "text/event-stream"
    if provider == "anthropic" and extra:
        headers.update(adapters.caller_headers(extra))
    headers.update(cred.extra_headers)
    return headers


def _managed_response_headers(provider: str, resp: httpx.Response, bearer: str, is_stream: bool) -> dict[str, str]:
    if provider == "openai":
        return _chatgpt_response_headers(resp, bearer)
    headers = {k: v for k, v in resp.headers.items() if k.lower() not in _DROP_STREAM_HEADERS}
    if not is_stream:
        headers = {k: v for k, v in headers.items() if k.lower() != "content-type"}
    return headers


def _managed_error_message(provider: str, code: str) -> str:
    return _MANAGED_ERRORS.get(provider, {}).get(code) or _MANAGED_FALLBACK_ERROR


def _managed_limit_code(provider: subscription_accounts.SubscriptionProvider) -> str:
    return next(iter(provider.limit_error_codes), "upstream_error")


def _sub_account_id(lease_obj: subscription_pool.SubscriptionLease | None) -> int | None:
    """Usage-log attribution for pooled plan accounts."""
    return lease_obj.account_id if lease_obj is not None else None


def _managed_error_code(payload: Any) -> str:
    """Extract a provider error code from JSON or an SSE error event body."""
    if not isinstance(payload, dict):
        return ""
    error = payload.get("error")
    if isinstance(error, list) and error:
        error = error[0]
    code = error.get("code") if isinstance(error, dict) else error
    if isinstance(code, dict):
        code = code.get("code")
    if not isinstance(code, str) or not code:
        code = payload.get("code") if isinstance(payload.get("code"), str) else ""
    return code[:80]


def _chatgpt_response_headers(resp: httpx.Response, bearer: str) -> dict[str, str]:
    request_id = resp.headers.get("x-request-id", "")
    if bearer not in request_id and re.fullmatch(r"[A-Za-z0-9._:-]{1,128}", request_id):
        return {"X-Upstream-Request-ID": request_id}
    return {}


async def _managed_response_error(provider: str, resp: httpx.Response) -> str:
    """Read a bounded error body and return the provider error code, if known."""

    async def read_error() -> bytes:
        body = bytearray()
        async for chunk in resp.aiter_bytes():
            if len(body) + len(chunk) > 16_384:
                return b""
            body.extend(chunk)
        return bytes(body)

    try:
        text = (await asyncio.wait_for(read_error(), timeout=5)).decode("utf-8", errors="replace").strip()
    except (httpx.HTTPError, asyncio.TimeoutError):
        return ""
    candidates = [text]
    # Anthropic and Code Assist stream errors as SSE events even on 4xx/5xx.
    candidates += [line[5:].strip() for line in text.splitlines() if line.startswith("data:")]
    for candidate in candidates:
        try:
            payload = json.loads(candidate)
        except (ValueError, RecursionError):
            continue
        code = _managed_error_code(payload)
        if code:
            return code
    return ""


async def _close_stream(response: httpx.Response) -> None:
    try:
        await response.aclose()
    except httpx.HTTPError as exc:
        logger.warning("Upstream response close failed: %s", type(exc).__name__)


def _log_usage(**kw) -> None:
    with SessionLocal() as db:
        db.add(RelayUsageLog(**kw))
        db.commit()


async def _try_dispatch_user_byok(
    request: Request,
    db: Session,
    *,
    byok_row: RelayUserByokKey,
    api_key_id: int,
    eff_group: str,
    sess_fp: str,
    protocol: str,
    path: str,
    model: str,
    is_stream: bool,
    send_body: bytes,
    req_id: str,
    t0: float,
) -> Response | None:
    """Attempt zero-fee pass-through using the customer's own encrypted BYOK credential.
    Returns `Response` on definitive completion, or `None` if `fallback_to_pool` should take over.
    """
    try:
        safe_base = _validate_public_https_url(byok_row.base_url)
        secret = decrypt_text(byok_row.api_key_enc).strip()
    except Exception:  # noqa: BLE001
        return None if byok_row.fallback_to_pool else JSONResponse(
            adapters.protocol_error_response(protocol, 502, "Invalid BYOK configuration", "byok_error"),
            status_code=502,
        )

    scheme = "x-api-key" if protocol == "anthropic" else ("x-goog-api-key" if protocol == "gemini" else "bearer")
    cred = credentials.ResolvedCredential(secret=secret, auth_scheme=scheme)
    headers = adapters.build_upstream_headers(dict(request.headers), cred)
    url = _upstream_url(safe_base, path, _upstream_query(request))
    client = adapters.get_upstream_client(-int(byok_row.id), None)

    try:
        if is_stream:
            req_obj = client.build_request(
                request.method,
                url,
                headers=headers,
                content=send_body,
                timeout=adapters.build_upstream_timeout(),
            )
            resp = await asyncio.wait_for(client.send(req_obj, stream=True), timeout=settings.default_first_byte_timeout_sec)
        else:
            resp = await asyncio.wait_for(client.request(request.method, url, headers=headers, content=send_body), timeout=45.0)
    except (httpx.HTTPError, asyncio.TimeoutError) as exc:
        byok_row.last_status = f"Error: {type(exc).__name__}"
        db.add(byok_row)
        db.commit()
        if byok_row.fallback_to_pool:
            return None
        return JSONResponse(
            adapters.protocol_error_response(protocol, 502, f"BYOK upstream network error: {type(exc).__name__}", "byok_upstream_error"),
            status_code=502,
        )

    if resp.status_code >= 400 and byok_row.fallback_to_pool and resp.status_code in (_RETRYABLE | {401, 402, 403}):
        sc = resp.status_code
        await resp.aclose()
        byok_row.last_status = f"Fallback (HTTP {sc})"
        db.add(byok_row)
        db.commit()
        return None

    byok_row.last_used_at = utcnow()
    byok_row.last_status = f"HTTP {resp.status_code}"
    db.add(byok_row)
    db.commit()

    if is_stream:
        out_h = {k: v for k, v in resp.headers.items() if k.lower() not in _DROP_STREAM_HEADERS}
        out_h["Cache-Control"] = "no-cache, no-transform"
        out_h["X-Accel-Buffering"] = "no"
        out_h["x-moliply-byok"] = byok_row.provider
        out_h["x-moliply-group"] = eff_group
        out_h["x-moliply-session-fp"] = sess_fp

        monitor = StreamMonitor(protocol, path, t0, resp.headers.get("content-type", ""))
        byok_is_sse = "text/event-stream" in resp.headers.get("content-type", "text/event-stream").lower()
        byok_pump = UpstreamStreamPump(resp.aiter_bytes())

        async def _byok_gen():
            async for out_chunk in byok_pump.iter_chunks(
                keepalive_interval=settings.sse_keepalive_interval,
                is_sse=byok_is_sse,
                on_visible=monitor.add,
            ):
                yield out_chunk

        async def _finish_byok(interruption: str) -> None:
            state_store.release_slot(f"grp:{eff_group}", req_id)
            await _close_stream(resp)
            error_code = monitor.finish(resp.status_code, interruption)
            usage = monitor.usage
            _log_usage(
                request_id=req_id,
                api_key_id=api_key_id,
                channel_id=None,
                group_slug=eff_group,
                protocol=protocol,
                model=model,
                is_stream=True,
                status_code=resp.status_code,
                error_code=error_code,
                input_tokens=usage.input_tokens,
                output_tokens=usage.output_tokens,
                cache_creation_tokens=usage.cache_creation_tokens + usage.cache_creation_1h_tokens,
                cache_read_tokens=usage.cache_read_tokens,
                cost_usd=Decimal("0"),
                upstream_cost_usd=Decimal("0"),
                group_multiplier=Decimal("0"),
                billing_source="user_byok",
                ttft_ms=monitor.ttft_ms,
                total_ms=int((time.monotonic() - t0) * 1000),
            )

        return RelayStreamingResponse(_byok_gen(), _finish_byok, status_code=resp.status_code, media_type=resp.headers.get("content-type", "text/event-stream"), headers=out_h)

    content, sc = resp.content, resp.status_code
    usage = adapters.UsageSummary()
    if sc < 400:
        try:
            usage = adapters.extract_usage_from_json(protocol, json.loads(content))
        except ValueError:
            pass
    ms = int((time.monotonic() - t0) * 1000)
    _log_usage(
        request_id=req_id,
        api_key_id=api_key_id,
        channel_id=None,
        group_slug=eff_group,
        protocol=protocol,
        model=model,
        is_stream=False,
        status_code=sc,
        input_tokens=usage.input_tokens,
        output_tokens=usage.output_tokens,
        cache_creation_tokens=usage.cache_creation_tokens + usage.cache_creation_1h_tokens,
        cache_read_tokens=usage.cache_read_tokens,
        cost_usd=Decimal("0"),
        upstream_cost_usd=Decimal("0"),
        group_multiplier=Decimal("0"),
        billing_source="user_byok",
        ttft_ms=ms,
        total_ms=ms,
    )
    return Response(
        content=content,
        status_code=sc,
        media_type=resp.headers.get("content-type", "application/json"),
        headers={"x-moliply-byok": byok_row.provider, "x-moliply-group": eff_group, "x-moliply-session-fp": sess_fp},
    )


async def _proxy(
    request: Request,
    db: Session,
    *,
    protocol: str,
    path: str,
    model_hint: str = "",
    stream_hint: bool = False,
    authenticated_key: RelayApiKey | None = None,
) -> Response:
    t0 = time.monotonic()
    req_id = getattr(request.state, "req_id", "") or uuid.uuid4().hex[:16]
    api_key = authenticated_key if authenticated_key is not None else accounting.authenticate_key(db, _extract_key(request))
    if api_key is None:
        return JSONResponse(adapters.protocol_error_response(protocol, 401, "Invalid or revoked MOLIPLY API key", "authentication_error"), status_code=401)

    raw_body = await request.body()
    byok_send_body, det_model, det_stream = adapters.maybe_remap_model(raw_body, None, protocol=protocol, path=path)
    model = (model_hint if protocol == "gemini" else det_model) or "unknown"
    is_stream = det_stream or stream_hint
    est_in_tok = adapters.estimate_input_tokens(raw_body)
    sess_fp, sticky_ttl_hint = session_fp.extract_session_fingerprint(
        request.headers, raw_body, api_key_id=api_key.id, model=model,
    )
    eff_group, owner_user, grp_row = accounting.resolve_effective_group(db, api_key)
    managed = subscription_accounts.provider_for_request(protocol, path, eff_group)
    # A chat-completions caller is served by a provider that only speaks
    # responses: translate down and re-emit the stream in the caller's shape.
    bridged = (
        managed is None
        and path == "/v1/chat/completions"
        and subscription_accounts.provider_for_request(protocol, path, eff_group, bridged=True) is not None
    )
    if bridged:
        managed = subscription_accounts.provider_for_request(protocol, path, eff_group, bridged=True)
    managed_key = managed.key if managed is not None else ""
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

    # Zero-retention in-memory anti-distillation burst guard (never stores/logs prompt text)
    distill_res = risk.check_in_memory_distillation_guard(
        key_id=api_key.id,
        owner_email=owner_email,
        raw_body=raw_body,
        model=model,
    )
    if not distill_res.allowed:
        return JSONResponse(
            adapters.protocol_error_response(protocol, distill_res.status_code, distill_res.message, distill_res.error_code),
            status_code=distill_res.status_code,
            headers=distill_res.headers or {},
        )

    # Enforce strict per-group concurrency isolation pool
    if not state_store.acquire_slot(f"grp:{eff_group}", req_id, grp_max_conc, lease_seconds=330):
        return JSONResponse(
            adapters.protocol_error_response(protocol, 429, f"Group '{eff_group}' concurrency limit ({grp_max_conc}) reached", "rate_limit_error"),
            status_code=429,
            headers={"Retry-After": "2"},
        )

    # Optional Customer BYOK zero-fee route (prioritized when user configured an active matching BYOK key)
    if owner_email and managed is None:
        byok_candidates = (
            db.query(RelayUserByokKey)
            .filter(
                RelayUserByokKey.user_email == owner_email,
                RelayUserByokKey.protocol == protocol,
                RelayUserByokKey.enabled.is_(True),
            )
            .order_by(RelayUserByokKey.id.asc())
            .all()
        )
        matched_byok = next((b for b in byok_candidates if risk._model_matches_acl(b.models_json, model)), None)
        if matched_byok is not None:
            byok_resp = await _try_dispatch_user_byok(
                request,
                db,
                byok_row=matched_byok,
                api_key_id=api_key.id,
                eff_group=eff_group,
                sess_fp=sess_fp,
                protocol=protocol,
                path=path,
                model=model,
                is_stream=is_stream,
                send_body=byok_send_body,
                req_id=req_id,
                t0=t0,
            )
            if byok_resp is not None:
                if not isinstance(byok_resp, StreamingResponse):
                    state_store.release_slot(f"grp:{eff_group}", req_id)
                return byok_resp

    try:
        if bridged:
            parsed = json.loads(raw_body)
            if not isinstance(parsed, dict):
                raise ValueError("Chat Completions requests require a JSON object")
            raw_body = json.dumps(
                adapters.chat_completions_to_responses(parsed, cache_seed=f"{api_key.id}:{sess_fp}"),
                separators=(",", ":"), allow_nan=False,
            ).encode("utf-8")
            metered_body, req_max_tok = adapters.prepare_chatgpt_subscription_request(
                raw_body, cache_seed=f"{api_key.id}:{sess_fp}",
            )
            is_stream = True
        elif managed is not None and managed.key == "openai":
            metered_body, req_max_tok = adapters.prepare_chatgpt_subscription_request(
                raw_body, cache_seed=f"{api_key.id}:{sess_fp}",
            )
            is_stream = True
        elif managed is not None and managed.key == "gemini":
            # The project is only known after the credential resolves, so the
            # envelope is built inside the dispatch loop.
            metered_body, req_max_tok = adapters.prepare_metered_request(raw_body, protocol=protocol, path=path)
        else:
            metered_body, req_max_tok = adapters.prepare_metered_request(raw_body, protocol=protocol, path=path)
    except ValueError as exc:
        state_store.release_slot(f"grp:{eff_group}", req_id)
        return JSONResponse(adapters.protocol_error_response(protocol, 400, str(exc), "invalid_request"), status_code=400)

    if managed is not None and managed.key == "anthropic":
        try:
            metered_body = adapters.prepare_claude_subscription_request(metered_body)
        except ValueError as exc:
            state_store.release_slot(f"grp:{eff_group}", req_id)
            return JSONResponse(adapters.protocol_error_response(protocol, 400, str(exc), "invalid_request"), status_code=400)

    reserve = pricing.estimate_preauth_reserve_usd(
        model=model,
        est_input_tokens=est_in_tok,
        max_output_tokens=req_max_tok,
        protocol=protocol,
        group_multiplier=grp_mult,
        db=db,
    )
    if not accounting.reserve_credit(db, api_key.id, reserve, req_id=req_id):
        state_store.release_slot(f"grp:{eff_group}", req_id)
        return JSONResponse(adapters.protocol_error_response(protocol, 402, "Insufficient API credit balance", "insufficient_quota"), status_code=402)

    tried: list[int] = []
    query = "" if managed is not None else _upstream_query(request)
    last_err, last_code = f"No healthy upstream channel available for group '{eff_group}'", 503
    last_error_code = "upstream_error"
    last_headers: dict[str, str] = {}
    downstream_committed = False
    max_attempts = 1 + max(0, int(getattr(settings, "pre_ttfb_max_retries", 2)))
    if managed is None:
        max_attempts = max(1, min(6, max_attempts))

    for _ in range(max_attempts):
        anth_to_oai_bridged = False
        picked = ch_router.select_channel_with_slot(
            db,
            protocol=protocol,
            model=model,
            api_key_id=api_key.id,
            path=path,
            user_scope=user_scope,
            group_slug=eff_group,
            session_fp=sess_fp,
            req_id=req_id,
            sticky_ttl_override=sticky_ttl_hint,
            exclude_ids=tried,
            managed_provider=managed,
            managed_bridged=bridged,
        )
        if picked is None and managed is None and protocol == "anthropic":
            if path == "/v1/messages/count_tokens" and not tried:
                bridge_probe = ch_router.select_channel_with_slot(
                    db,
                    protocol="openai",
                    model=model,
                    api_key_id=api_key.id,
                    path="/v1/chat/completions",
                    user_scope=user_scope,
                    group_slug=eff_group,
                    session_fp=sess_fp,
                    req_id=req_id,
                    sticky_ttl_override=sticky_ttl_hint,
                    exclude_ids=tried,
                )
                if bridge_probe is not None:
                    ch_router.release_channel_slot(bridge_probe[0].id, bridge_probe[1])
                    if bridge_probe[2]:
                        state_store.release_probe(bridge_probe[0].id)
                    accounting.settle_credit(db, api_key.id, actual_cost_usd=Decimal("0"), req_id=req_id)
                    state_store.release_slot(f"grp:{eff_group}", req_id)
                    return JSONResponse({"input_tokens": est_in_tok}, status_code=200)
            if path == "/v1/messages":
                picked = ch_router.select_channel_with_slot(
                    db,
                    protocol="openai",
                    model=model,
                    api_key_id=api_key.id,
                    path="/v1/chat/completions",
                    user_scope=user_scope,
                    group_slug=eff_group,
                    session_fp=sess_fp,
                    req_id=req_id,
                    sticky_ttl_override=sticky_ttl_hint,
                    exclude_ids=tried,
                )
                if picked is not None:
                    anth_to_oai_bridged = True
        if picked is None and managed is None and api_key.fallback_models_json:
            for fb_raw in (api_key.fallback_models_json or []):
                fb_model = str(fb_raw or "").strip()
                if not fb_model or fb_model == model:
                    continue
                if not risk._model_matches_acl(api_key.allowed_models, fb_model):
                    continue
                fb_pick = ch_router.select_channel_with_slot(
                    db,
                    protocol=protocol,
                    model=fb_model,
                    api_key_id=api_key.id,
                    path=path,
                    user_scope=user_scope,
                    group_slug=eff_group,
                    session_fp=sess_fp,
                    req_id=req_id,
                    sticky_ttl_override=sticky_ttl_hint,
                    exclude_ids=tried,
                )
                if fb_pick is not None:
                    picked = fb_pick
                    model = fb_model
                    try:
                        parsed_fb = json.loads(metered_body)
                        if isinstance(parsed_fb, dict) and "model" in parsed_fb:
                            parsed_fb["model"] = fb_model
                            metered_body = json.dumps(parsed_fb, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
                    except (ValueError, TypeError):
                        pass
                    break
        if picked is None:
            break
        ch, slot_id, is_probe = picked
        tried.append(ch.id)
        cid, cm = ch.id, Decimal(ch.cost_multiplier)
        attempt_credential = ch.credentials_enc
        fb_timeout = max(0.05, float(ch.first_byte_timeout_sec or settings.default_first_byte_timeout_sec))
        if managed is not None:
            if credentials.subscription_limit_active(ch):
                ch_router.release_channel_slot(cid, slot_id)
                if is_probe:
                    state_store.release_probe(cid)
                last_error_code = _managed_limit_code(managed)
                last_err, last_code = _managed_error_message(managed.key, last_error_code), 429
                retry_after = None if ch.cooldown_until is None else max(1, math.ceil((ch.cooldown_until - utcnow()).total_seconds()))
                if retry_after is not None:
                    last_headers["Retry-After"] = str(retry_after)
                ch_router.retain_subscription_affinity(eff_group, user_scope, model, cid, retry_after, managed.key, sess_fp)
                break
            send_body, eff_model = metered_body, model
        elif anth_to_oai_bridged:
            try:
                parsed_anth = json.loads(metered_body)
                oai_payload = adapters.anthropic_to_openai_chat(parsed_anth)
                oai_bytes = json.dumps(oai_payload, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
            except (ValueError, TypeError) as exc:
                ch_router.release_channel_slot(cid, slot_id)
                last_err, last_code = f"Invalid Anthropic payload for OpenAI bridge: {exc}", 400
                break
            send_body, eff_model, _ = adapters.maybe_remap_model(
                oai_bytes, ch.model_map_json, protocol="openai", path="/v1/chat/completions",
            )
            eff_model = eff_model or model
        else:
            send_body, eff_model, _ = adapters.maybe_remap_model(metered_body, ch.model_map_json, protocol=protocol, path=path)
            eff_model = eff_model or model
        preferred_cred_id = ""
        cur_binding = ch_router.get_sticky_binding(
            eff_group, user_scope, model, sess_fp, ttl_seconds=sticky_ttl_hint, managed_provider=managed,
        )
        if cur_binding is not None and int(cur_binding.get("channel_id", -1)) == cid:
            preferred_cred_id = str(cur_binding.get("credential_id") or "")

        is_pool_channel = (ch.auth_type or "").strip().lower() == account_pool.ACCOUNT_POOL_AUTH
        is_sub_pool_channel = (ch.auth_type or "").strip().lower() == subscription_pool.SUBSCRIPTION_POOL_AUTH
        pool_excluded: set[int] = set()
        max_pool_tries = 1
        if is_pool_channel:
            max_pool_tries = 3
        elif is_sub_pool_channel:
            max_pool_tries = max(1, int(settings.pool_max_account_tries or 1))
        pool_lease: account_pool.PoolAccountLease | None = None
        sub_lease: subscription_pool.SubscriptionLease | None = None
        resp: httpx.Response | None = None
        cred: credentials.ResolvedCredential | None = None
        abort_outer = False

        for pool_try in range(max_pool_tries):
            pool_lease = None
            sub_lease = None
            if is_sub_pool_channel:
                try:
                    sub_lease = subscription_pool.lease(
                        db,
                        ch,
                        preferred_credential_id=preferred_cred_id if pool_try == 0 else "",
                        exclude_account_ids=pool_excluded,
                    )
                except subscription_pool.PoolUnavailable as exc:
                    ch_router.release_channel_slot(cid, slot_id)
                    if is_probe:
                        state_store.release_probe(cid)
                    last_err, last_code = str(exc), 429
                    last_error_code = _managed_limit_code(managed) if managed is not None else "upstream_error"
                    if exc.retry_after:
                        last_headers["Retry-After"] = str(exc.retry_after)
                    break
                pool_excluded.add(sub_lease.account_id)
                cred = credentials.ResolvedCredential(
                    secret=sub_lease.secret,
                    auth_scheme="bearer",
                    extra_headers=sub_lease.extra_headers,
                    proxy_url=sub_lease.proxy_url,
                    refreshable=True,
                    managed_provider=sub_lease.provider,
                    credential_id=f"sub:{sub_lease.account_id}",
                    account_id=sub_lease.label,
                )
            elif is_pool_channel:
                pool_lease = account_pool.acquire_pool_account(
                    db,
                    ch,
                    preferred_credential_id=preferred_cred_id if pool_try == 0 else "",
                    exclude_account_ids=pool_excluded,
                )
                if pool_lease is None:
                    ch_router.release_channel_slot(cid, slot_id)
                    if pool_try == 0:
                        if is_probe:
                            ch_router.record_channel_failure(db, cid, reason="account_pool_empty", was_probe=True)
                        last_err, last_code = "Account pool channel has no active accounts", 503
                    else:
                        ch_router.record_channel_failure(db, cid, reason="account_pool_exhausted", was_probe=is_probe)
                    break
                pool_excluded.add(pool_lease.account_id)
                cred = pool_lease.credential
            else:
                try:
                    cred = await credentials.resolve_channel_credential(
                        db, ch, preferred_credential_id=preferred_cred_id,
                    )
                except credentials.CredentialError as exc:
                    ch_router.release_channel_slot(cid, slot_id)
                    if is_probe:
                        if isinstance(exc, credentials.CredentialRefreshUnavailable):
                            state_store.release_probe(cid)
                        else:
                            ch_router.record_channel_failure(db, cid, reason="upstream_credential_error", was_probe=True)
                    last_err, last_code = "Upstream credentials unavailable", 503
                    if managed is not None:
                        if not isinstance(exc, credentials.CredentialRefreshUnavailable):
                            ch_router.evict_dead_pool_channel(db, cid, status="AUTH_EXPIRED", reason="upstream_credential_error", expected_credentials_enc=ch.credentials_enc)
                        abort_outer = True
                    break

            # Plan channels keep the session pin too: it is what makes the cache
            # prefix and the plan window stay with one account.
            if managed is None or is_sub_pool_channel:
                if ch.sticky_ttl_seconds is None or int(ch.sticky_ttl_seconds) > 0:
                    eff_pin_ttl = sticky_ttl_hint if sticky_ttl_hint is not None else (
                        int(settings.sticky_session_ttl_seconds or 600) if int(ch.sticky_ttl_seconds or 0) in (0, 300) else int(ch.sticky_ttl_seconds)
                    )
                    ch_router.repin_session_sticky(
                        eff_group,
                        user_scope,
                        model,
                        sess_fp,
                        cid,
                        ttl_seconds=eff_pin_ttl,
                        credential_id=cred.credential_id,
                        account_id=cred.account_id,
                        expected_old_channel_id=tried[-2] if len(tried) >= 2 else None,
                        managed_provider=managed,
                    )

            if managed is not None:
                if managed.key == "openai":
                    # Bridged and native calls both land on the plan's only route.
                    url = credentials.CHATGPT_SUBSCRIPTION_ENDPOINT + "/responses"
                elif managed.key == "anthropic":
                    url = managed.base_url + path
                else:
                    gemini_model = ""
                    project_hint = (sub_lease.project if sub_lease is not None else "") or credentials.subscription_project(ch)
                    try:
                        send_body, gemini_model = adapters.prepare_gemini_subscription_request(
                            metered_body, model, project_hint, session_id=sess_fp,
                        )
                    except ValueError as exc:
                        ch_router.release_channel_slot(cid, slot_id)
                        account_pool.release_pool_account(pool_lease)
                        subscription_pool.release(sub_lease)
                        last_err, last_code = str(exc), 400
                        abort_outer = True
                        break
                    eff_model = gemini_model
                    action = "streamGenerateContent" if is_stream else "generateContent"
                    url = f"{managed.base_url}/v1internal:{action}" + ("?alt=sse" if is_stream else "")
                headers = _managed_request_headers(managed.key, cred, is_stream, dict(request.headers))
                # Per-channel proxy only; plan traffic must not pick up ambient env proxies.
                # Each pooled account gets its own transport so its egress stays isolated.
                client_key: int | str = sub_lease.proxy_key if sub_lease is not None else cid
                client = adapters.get_upstream_client(client_key, cred.proxy_url, trust_env=False)
            else:
                upstream_path = "/v1/chat/completions" if anth_to_oai_bridged else path
                url = _upstream_url(ch.base_url, upstream_path, query)
                incoming_hdrs = dict(request.headers)
                if anth_to_oai_bridged:
                    incoming_hdrs = {k: v for k, v in incoming_hdrs.items() if not k.lower().startswith("anthropic-")}
                headers = adapters.build_upstream_headers(incoming_hdrs, cred)
                client_pool_key: int | str = pool_lease.proxy_key if pool_lease is not None else cid
                client = adapters.get_upstream_client(client_pool_key, cred.proxy_url)

            pool_retry_next = False
            for auth_try in range(2):
                try:
                    if is_stream:
                        req_obj = client.build_request(
                            request.method,
                            url,
                            headers=headers,
                            content=send_body,
                            timeout=adapters.build_upstream_timeout(
                                connect_override=min(float(settings.upstream_connect_timeout or 10.0), fb_timeout),
                            ),
                        )
                        cand_resp = await asyncio.wait_for(client.send(req_obj, stream=True), timeout=fb_timeout)
                    else:
                        cand_resp = await asyncio.wait_for(
                            client.request(request.method, url, headers=headers, content=send_body),
                            timeout=max(fb_timeout, 30.0) if ch.first_byte_timeout_sec == 15 else fb_timeout,
                        )
                except (httpx.HTTPError, asyncio.TimeoutError) as exc:
                    last_err, last_code = f"Upstream network/timeout: {type(exc).__name__}", 504 if isinstance(exc, (httpx.TimeoutException, asyncio.TimeoutError)) else 502
                    if pool_lease is not None:
                        account_pool.release_pool_account(pool_lease)
                        account_pool.transition_account_cooldown(
                            db, pool_lease.account_id, reason=f"net:{type(exc).__name__}", short_cooldown=True,
                        )
                        pool_lease = None
                        if pool_try + 1 < max_pool_tries:
                            pool_retry_next = True
                            break
                    ch_router.release_channel_slot(cid, slot_id)
                    ch_router.record_channel_failure(db, cid, reason=f"net:{type(exc).__name__}", was_probe=is_probe)
                    break

                if cand_resp.status_code == 401 and cred.refreshable and auth_try == 0:
                    await cand_resp.aclose()
                    if sub_lease is not None:
                        # Pool path: refresh this account in place, else swap it out.
                        acct_obj = db.get(RelaySubscriptionAccount, sub_lease.account_id)
                        refreshed = acct_obj is not None and await subscription_pool.refresh(
                            db, sub_lease.account_id, channel_name=ch.name,
                        )
                        if refreshed and acct_obj is not None:
                            db.refresh(acct_obj)
                            cred = credentials.ResolvedCredential(
                                secret=decrypt_text(acct_obj.access_token_enc).strip(),
                                auth_scheme="bearer",
                                extra_headers=subscription_pool._build_headers(acct_obj),
                                proxy_url=sub_lease.proxy_url,
                                refreshable=True,
                                managed_provider=sub_lease.provider,
                                credential_id=f"sub:{sub_lease.account_id}",
                                account_id=sub_lease.label,
                            )
                            headers = _managed_request_headers(managed.key, cred, is_stream, dict(request.headers))
                            continue
                        subscription_pool.release(sub_lease)
                        last_err, last_code = "Upstream pool account token refresh failed", 502
                        if pool_try + 1 < max_pool_tries:
                            pool_retry_next = True
                            break
                        ch_router.release_channel_slot(cid, slot_id)
                        break
                    if pool_lease is not None:
                        acct_obj = db.get(RelayPoolAccount, pool_lease.account_id)
                        if acct_obj is not None and await account_pool.refresh_pool_account_token(db, ch, acct_obj):
                            cred, _ = account_pool._build_credential(db, ch, acct_obj)
                            headers = adapters.build_upstream_headers(incoming_hdrs, cred)
                            continue
                        account_pool.release_pool_account(pool_lease)
                        account_pool.transition_account_banned(db, pool_lease.account_id, channel_name=ch.name, reason="http_401_refresh_failed")
                        pool_lease = None
                        last_err, last_code = "Upstream pool account token refresh failed", 502
                        if pool_try + 1 < max_pool_tries:
                            pool_retry_next = True
                            break
                        ch_router.release_channel_slot(cid, slot_id)
                        ch_router.record_channel_failure(db, cid, reason="pool_refresh_failed", was_probe=is_probe)
                        break
                    try:
                        cred = await credentials.resolve_channel_credential(db, ch, force_refresh=True, rejected_token=cred.secret)
                        if managed is not None:
                            headers = _managed_request_headers(managed.key, cred, is_stream, dict(request.headers))
                            attempt_credential = ch.credentials_enc
                        else:
                            headers = adapters.build_upstream_headers(dict(request.headers), cred)
                        continue
                    except credentials.CredentialError as exc:
                        ch_router.release_channel_slot(cid, slot_id)
                        if isinstance(exc, credentials.CredentialRefreshUnavailable):
                            if is_probe:
                                state_store.release_probe(cid)
                        else:
                            ch_router.evict_dead_pool_channel(db, cid, status="AUTH_EXPIRED", reason="upstream_refresh_failed", expected_credentials_enc=attempt_credential if managed is not None else None)
                        last_err, last_code = "Upstream credential refresh unavailable", 503
                        break

                if managed is not None and not 200 <= cand_resp.status_code < 300:
                    status = cand_resp.status_code
                    last_headers = _managed_response_headers(managed.key, cand_resp, cred.secret, False)
                    last_error_code = await _managed_response_error(managed.key, cand_resp) or "upstream_error"
                    if status == 429 and last_error_code == "upstream_error":
                        last_error_code = _managed_limit_code(managed)
                    last_err = _managed_error_message(managed.key, last_error_code)
                    last_code = status if 400 <= status < 600 else 502
                    await _close_stream(cand_resp)
                    ch_router.release_channel_slot(cid, slot_id)
                    if is_probe:
                        state_store.release_probe(cid)

                    if sub_lease is not None:
                        retry_after = ch_router.parse_retry_after_seconds(
                            cand_resp.headers, max_seconds=86400 * 365,
                        )
                        if retry_after is not None:
                            last_headers["Retry-After"] = str(retry_after)
                        subscription_pool.release(sub_lease)
                        if status == 429 or last_error_code in managed.limit_error_codes:
                            subscription_pool.mark_rate_limited(
                                db, sub_lease.account_id, retry_after_seconds=retry_after, reason=last_error_code,
                            )
                        elif status in {401, 403} or last_error_code in managed.reauth_error_codes:
                            subscription_pool.mark_reauth(
                                db, sub_lease.account_id, channel_name=ch.name, reason=last_error_code,
                            )
                        elif status in {408, 409, 425} or status >= 500:
                            subscription_pool.mark_transient(db, sub_lease.account_id, reason=f"http_{status}")
                        if pool_try + 1 < max_pool_tries:
                            pool_retry_next = True
                            break
                        # Exhausted our tries: surface the provider error, not a bare 502.
                        break

                    if status == 429:
                        retry_after = ch_router.parse_retry_after_seconds(
                            {"Retry-After": cand_resp.headers.get("Retry-After", "")}, max_seconds=86400 * 365,
                        )
                        if retry_after is not None:
                            last_headers["Retry-After"] = str(retry_after)
                        if ch_router.record_subscription_limit(db, cid, attempt_credential, retry_after, last_error_code):
                            ch_router.retain_subscription_affinity(eff_group, user_scope, model, cid, retry_after, managed.key, sess_fp)
                    elif status == 401 or last_error_code in managed.reauth_error_codes:
                        ch_router.evict_dead_pool_channel(db, cid, status="AUTH_EXPIRED", reason=last_error_code, expected_credentials_enc=attempt_credential)
                    break

                if cand_resp.status_code in {401, 402, 403}:
                    sc = cand_resp.status_code
                    await cand_resp.aclose()
                    last_err, last_code = f"Upstream channel credential/quota error ({sc})", 502
                    if pool_lease is not None:
                        account_pool.release_pool_account(pool_lease)
                        account_pool.transition_account_banned(
                            db, pool_lease.account_id, channel_name=ch.name, reason=f"http_{sc}",
                        )
                        pool_lease = None
                        if pool_try + 1 < max_pool_tries:
                            pool_retry_next = True
                            break
                        ch_router.release_channel_slot(cid, slot_id)
                        ch_router.record_channel_failure(db, cid, reason=f"pool_auth_{sc}", was_probe=is_probe)
                        break
                    ch_router.release_channel_slot(cid, slot_id)
                    if cred.credential_id.startswith("sub:"):
                        state_store.set_subkey_cooldown(cid, cred.credential_id, ttl_seconds=300)
                    if ch.auth_type in {"oauth_token", "cce_pool"} and sc in {401, 403}:
                        ch_router.evict_dead_pool_channel(
                            db,
                            cid,
                            status="AUTH_EXPIRED" if sc == 401 else "DISABLED_BANNED",
                            reason=f"upstream_http_{sc}",
                        )
                    else:
                        ch_router.record_channel_failure(db, cid, reason=f"upstream_auth_{sc}", was_probe=is_probe)
                    break

                if cand_resp.status_code in _RETRYABLE:
                    sc = cand_resp.status_code
                    ra = ch_router.parse_retry_after_seconds(cand_resp.headers)
                    await cand_resp.aclose()
                    last_err, last_code = f"Upstream HTTP {sc}", sc
                    if sub_lease is not None:
                        subscription_pool.release(sub_lease)
                        subscription_pool.mark_rate_limited(
                            db, sub_lease.account_id, retry_after_seconds=ra, reason=f"http_{sc}",
                        )
                        if ra is not None:
                            last_headers["Retry-After"] = str(ra)
                        if pool_try + 1 < max_pool_tries:
                            pool_retry_next = True
                            break
                        ch_router.release_channel_slot(cid, slot_id)
                        break
                    if pool_lease is not None:
                        account_pool.release_pool_account(pool_lease)
                        account_pool.transition_account_cooldown(
                            db,
                            pool_lease.account_id,
                            retry_after_seconds=ra,
                            reason=f"http_{sc}",
                            short_cooldown=(sc != 429),
                        )
                        pool_lease = None
                        if pool_try + 1 < max_pool_tries:
                            pool_retry_next = True
                            break
                        ch_router.release_channel_slot(cid, slot_id)
                        ch_router.record_channel_failure(db, cid, reason=f"pool_http_{sc}", retry_after_seconds=ra, was_probe=is_probe)
                        break
                    ch_router.release_channel_slot(cid, slot_id)
                    if sc == 429 and cred.credential_id.startswith("sub:"):
                        state_store.set_subkey_cooldown(cid, cred.credential_id, ttl_seconds=ra or 60)
                    ch_router.record_channel_failure(db, cid, reason=f"http_{sc}", retry_after_seconds=ra, was_probe=is_probe)
                    break

                resp = cand_resp
                break

            if resp is not None or not pool_retry_next:
                break

        if abort_outer or (resp is None and managed is not None):
            break
        if resp is None or cred is None:
            continue

        for _dispatch_once in (0,):

            if is_stream:
                if managed is None and resp.status_code < 400:
                    ch_router.record_upstream_ratelimit_headers(cid, resp.headers)
                    if pool_lease is not None:
                        account_pool.update_account_window_from_headers(db, pool_lease.account_id, resp.headers)
                out_h = _managed_response_headers(managed.key, resp, cred.secret, True) if managed is not None else {
                    k: v for k, v in resp.headers.items() if k.lower() not in _DROP_STREAM_HEADERS
                }
                out_h["Cache-Control"] = "no-cache, no-transform"
                out_h["X-Accel-Buffering"] = "no"
                out_h["x-moliply-channel"] = str(cid)
                if pool_lease is not None:
                    out_h["x-moliply-pool-account"] = str(pool_lease.account_id)
                if sub_lease is not None:
                    out_h["x-moliply-subscription-account"] = str(sub_lease.account_id)
                    subscription_pool.note_usage(db, sub_lease.account_id)
                out_h["x-moliply-group"] = eff_group
                out_h["x-moliply-session-fp"] = sess_fp

                content_type = resp.headers.get("content-type", "text/event-stream")
                is_sse_stream = "text/event-stream" in content_type.lower() or (
                    protocol != "gemini" and "application/json" not in content_type.lower()
                )
                monitor = StreamMonitor(protocol, path, t0, content_type)
                unwrapper = (
                    adapters.EnvelopeStreamUnwrapper(sse=True) if managed is not None and managed.key == "gemini" else None
                )
                chat_bridge = adapters.ResponsesToChatStream(model) if bridged else None
                anth_bridge = adapters.OpenAIChatToAnthropicStream(model) if anth_to_oai_bridged else None

                def _transform_chunk(raw_chunk: bytes, _unw=unwrapper, _br=chat_bridge, _ab=anth_bridge) -> bytes:
                    if _unw is not None:
                        return _unw.feed(raw_chunk)
                    if _br is not None:
                        return _br.feed(raw_chunk)
                    if _ab is not None:
                        return _ab.feed(raw_chunk)
                    return raw_chunk

                def _flush_tail(_unw=unwrapper, _br=chat_bridge, _ab=anth_bridge) -> bytes:
                    if _unw is not None:
                        return _unw.flush()
                    if _br is not None:
                        return _br.end()
                    if _ab is not None:
                        return _ab.end()
                    return b""

                pump = UpstreamStreamPump(resp.aiter_bytes())
                first_visible: bytes | None = None
                initial_keepalive = False
                preflight_eof = False

                # Strict Pre-TTFB inspection while downstream_committed is still False:
                # retry next healthy channel on early stream disconnect or first-frame upstream error.
                if not downstream_committed and resp.status_code < 400:
                    preflight_wait = min(
                        fb_timeout,
                        max(0.05, float(getattr(settings, "sse_keepalive_interval", 15.0) or 15.0)),
                    )
                    try:
                        kind, first_raw = await pump.preflight_first_chunk(preflight_wait)
                    except (httpx.HTTPError, OSError) as exc:
                        await pump.close()
                        await _close_stream(resp)
                        if pool_lease is not None:
                            account_pool.release_pool_account(pool_lease)
                            account_pool.transition_account_cooldown(db, pool_lease.account_id, reason=f"pre_ttfb:{type(exc).__name__}", short_cooldown=True)
                        ch_router.release_channel_slot(cid, slot_id)
                        ch_router.record_channel_failure(db, cid, reason=f"pre_ttfb:{type(exc).__name__}", was_probe=is_probe)
                        last_err, last_code = f"Upstream pre-TTFB stream error: {type(exc).__name__}", 502
                        break
                    if kind == "eof":
                        preflight_eof = True
                    elif kind == "timeout":
                        # Healthy 200 OK in long thinking silence -> commit downstream with keep-alive, never retry!
                        initial_keepalive = is_sse_stream
                    elif first_raw is not None:
                        first_visible = _transform_chunk(first_raw)
                        if first_visible:
                            monitor.add(first_visible)
                        if managed is None and monitor.is_upstream_error:
                            err_tag = monitor.upstream_error_code or "stream_error_frame"
                            await pump.close()
                            await _close_stream(resp)
                            if pool_lease is not None:
                                account_pool.release_pool_account(pool_lease)
                                account_pool.transition_account_cooldown(db, pool_lease.account_id, reason=f"pre_ttfb:{err_tag}", short_cooldown=True)
                            ch_router.release_channel_slot(cid, slot_id)
                            ch_router.record_channel_failure(db, cid, reason=f"pre_ttfb:{err_tag}", was_probe=is_probe)
                            last_err, last_code = f"Upstream error frame before TTFB: {err_tag}", 502
                            break

                downstream_committed = True

                async def _gen(_pump=pump, _first=first_visible, _init_ka=initial_keepalive, _eof=preflight_eof, _is_sse=is_sse_stream, _tr=_transform_chunk, _fl=_flush_tail):
                    if _eof:
                        tail = _fl()
                        if tail:
                            monitor.add(tail)
                            yield tail
                        await _pump.close()
                        return
                    next_renewal = time.monotonic() + 60

                    async def _renew_if_due() -> None:
                        nonlocal next_renewal
                        if time.monotonic() >= next_renewal:
                            with SessionLocal() as sdb:
                                accounting.renew_credit_reservation(sdb, req_id)
                            next_renewal = time.monotonic() + 60

                    async for out_chunk in _pump.iter_chunks(
                        keepalive_interval=settings.sse_keepalive_interval,
                        is_sse=_is_sse,
                        initial_visible=_first,
                        initial_keepalive=_init_ka,
                        transform=_tr,
                        on_visible=monitor.add,
                        on_flush=_fl,
                        on_tick=_renew_if_due,
                    ):
                        yield out_chunk

                async def _finish_stream(interruption: str, r=resp, ch_id=cid, s_id=slot_id, probe_flag=is_probe, upstream_model=eff_model, mult=cm, g_mult=grp_mult, g_slug=eff_group, kid=api_key.id, rid=req_id, est_in=est_in_tok, provider=managed, expected_cred=attempt_credential, _pool_lease=pool_lease, _sub_lease=sub_lease) -> None:
                    try:
                        await _close_stream(r)
                        error_code = monitor.finish(r.status_code, interruption)
                        if provider is not None and monitor.upstream_error_code in provider.limit_error_codes | provider.reauth_error_codes:
                            error_code = monitor.upstream_error_code
                        usage = monitor.usage

                        # Reconcile mid-stream disconnects or missing final usage chunk
                        billing_src = "upstream_exact"
                        final_in = usage.input_tokens
                        final_out = usage.output_tokens
                        if r.status_code < 400 and (not usage.saw_authoritative_usage or (error_code and not monitor.has_final_usage)):
                            est_out = usage.estimated_streamed_output_tokens()
                            if est_out > final_out or (not usage.saw_authoritative_usage and final_in > 0):
                                billing_src = "stream_abort_estimated"
                                final_in = final_in if final_in > 0 else est_in
                                final_out = max(final_out, est_out)

                        with SessionLocal() as sdb:
                            retail, up = pricing.calculate_costs(
                                model=model,
                                input_tokens=final_in,
                                output_tokens=final_out,
                                cache_creation_tokens=usage.cache_creation_tokens,
                                cache_creation_1h_tokens=usage.cache_creation_1h_tokens,
                                cache_read_tokens=usage.cache_read_tokens,
                                group_multiplier=g_mult,
                                upstream_cost_multiplier=mult,
                                upstream_model=upstream_model,
                                db=sdb,
                            )
                            saved_usd = pricing.calculate_cache_savings_usd(
                                model=model,
                                cache_read_tokens=usage.cache_read_tokens,
                                protocol=protocol,
                                group_multiplier=g_mult,
                                db=sdb,
                            )
                            usage_log = RelayUsageLog(
                                request_id=rid,
                                api_key_id=kid,
                                channel_id=ch_id,
                                subscription_account_id=_sub_account_id(sub_lease),
                                group_slug=g_slug,
                                protocol=protocol,
                                model=model,
                                is_stream=True,
                                status_code=r.status_code,
                                error_code=error_code,
                                input_tokens=final_in,
                                output_tokens=final_out,
                                cache_creation_tokens=usage.cache_creation_tokens + usage.cache_creation_1h_tokens,
                                cache_read_tokens=usage.cache_read_tokens,
                                cost_usd=retail,
                                upstream_cost_usd=up,
                                saved_amount_usd=saved_usd,
                                group_multiplier=g_mult,
                                billing_source=billing_src,
                                ttft_ms=monitor.ttft_ms,
                                total_ms=int((time.monotonic() - t0) * 1000),
                            )
                            settled = accounting.settle_credit(sdb, kid, actual_cost_usd=retail, req_id=rid, usage_log=usage_log)
                            if settled:
                                risk.reconcile_tpm_post_usage(
                                    key_id=kid,
                                    user_email=owner_email,
                                    group_slug=g_slug,
                                    est_reserved_tokens=est_in,
                                    actual_total_tokens=final_in + final_out + usage.cache_read_tokens + usage.cache_creation_tokens + usage.cache_creation_1h_tokens,
                                )
                                risk.evaluate_spend_anomaly(sdb, key_id=kid, user_email=owner_email, cost_usd=retail, model=model)
                            if not error_code and r.status_code < 400:
                                ch_router.record_channel_success(sdb, ch_id, was_probe=probe_flag, ttft_ms=monitor.ttft_ms)
                                if _pool_lease is not None:
                                    account_pool.settle_provider_earning(sdb, _pool_lease.account_id, request_id=rid, model=model, retail_usd=retail)
                                if _sub_lease is not None:
                                    subscription_pool.note_usage(sdb, _sub_lease.account_id)
                            elif provider is not None and error_code in provider.limit_error_codes:
                                if _sub_lease is not None:
                                    subscription_pool.mark_rate_limited(
                                        sdb, _sub_lease.account_id, reason=error_code,
                                    )
                                elif ch_router.record_subscription_limit(sdb, ch_id, expected_cred, None, error_code):
                                    ch_router.retain_subscription_affinity(g_slug, user_scope, model, ch_id, None, provider.key, sess_fp)
                            elif provider is not None and error_code in provider.reauth_error_codes:
                                if _sub_lease is not None:
                                    subscription_pool.mark_reauth(sdb, _sub_lease.account_id, reason=error_code)
                                else:
                                    ch_router.evict_dead_pool_channel(sdb, ch_id, status="AUTH_EXPIRED", reason=error_code, expected_credentials_enc=expected_cred)
                            elif provider is None and error_code in {"stream_incomplete", "stream_upstream_error"} and (r.status_code < 400 or r.status_code >= 500):
                                ch_router.record_channel_failure(sdb, ch_id, reason=error_code, was_probe=probe_flag)
                            elif probe_flag:
                                state_store.release_probe(ch_id)
                    finally:
                        if managed is not None and probe_flag:
                            state_store.release_probe(ch_id)
                        account_pool.release_pool_account(_pool_lease)
                        subscription_pool.release(_sub_lease)
                        ch_router.release_channel_slot(ch_id, s_id)
                        state_store.release_slot(f"grp:{g_slug}", rid)

                return RelayStreamingResponse(_gen(), _finish_stream, status_code=resp.status_code, media_type=resp.headers.get("content-type", "text/event-stream"), headers=out_h)

            try:
                content, sc = resp.content, resp.status_code
                if managed is not None and managed.key == "gemini" and sc < 400:
                    content = adapters.unwrap_gemini_subscription_chunk(content)
                if bridged and sc < 400:
                    # A bridged caller never asked for responses shape; but a
                    # plan call is always streamed, so this only fires for errors.
                    try:
                        shaped = json.loads(content)
                    except ValueError:
                        shaped = None
                    if isinstance(shaped, dict) and "output" in shaped:
                        content = json.dumps(
                            adapters.responses_json_to_chat(shaped, model), separators=(",", ":"),
                        ).encode("utf-8")
                if anth_to_oai_bridged and sc < 400:
                    try:
                        shaped = json.loads(content)
                    except ValueError:
                        shaped = None
                    if isinstance(shaped, dict) and "choices" in shaped:
                        content = json.dumps(
                            adapters.openai_chat_to_anthropic_json(shaped, model),
                            ensure_ascii=False,
                            separators=(",", ":"),
                        ).encode("utf-8")
                usage = adapters.UsageSummary()
                if sc < 400:
                    if managed is None:
                        ch_router.record_upstream_ratelimit_headers(cid, resp.headers)
                        if pool_lease is not None:
                            account_pool.update_account_window_from_headers(db, pool_lease.account_id, resp.headers)
                    ch_router.record_channel_success(db, cid, was_probe=is_probe, ttft_ms=int((time.monotonic() - t0) * 1000))
                    try:
                        usage = adapters.extract_usage_from_json(protocol, json.loads(content))
                    except ValueError:
                        pass
                # Serving the request clears a plan-usage pause but keeps the
                # expiry of a soft one so the pin does not drift.
                if managed is not None and credentials.subscription_limit_active(ch):
                    ch_router.record_channel_success(db, cid, was_probe=is_probe)
                if sub_lease is not None and sc < 400:
                    subscription_pool.note_usage(db, sub_lease.account_id)
                retail, up = pricing.calculate_costs(
                    model=model,
                    input_tokens=usage.input_tokens,
                    output_tokens=usage.output_tokens,
                    cache_creation_tokens=usage.cache_creation_tokens,
                    cache_creation_1h_tokens=usage.cache_creation_1h_tokens,
                    cache_read_tokens=usage.cache_read_tokens,
                    group_multiplier=grp_mult,
                    upstream_cost_multiplier=cm,
                    upstream_model=eff_model,
                    db=db,
                )
                saved_usd = pricing.calculate_cache_savings_usd(
                    model=model,
                    cache_read_tokens=usage.cache_read_tokens,
                    protocol=protocol,
                    group_multiplier=grp_mult,
                    db=db,
                )
                ms = int((time.monotonic() - t0) * 1000)
                usage_log = RelayUsageLog(
                    request_id=req_id,
                    api_key_id=api_key.id,
                    channel_id=cid,
                    subscription_account_id=_sub_account_id(sub_lease),
                    group_slug=eff_group,
                    protocol=protocol,
                    model=model,
                    is_stream=False,
                    status_code=sc,
                    input_tokens=usage.input_tokens,
                    output_tokens=usage.output_tokens,
                    cache_creation_tokens=usage.cache_creation_tokens + usage.cache_creation_1h_tokens,
                    cache_read_tokens=usage.cache_read_tokens,
                    cost_usd=retail,
                    upstream_cost_usd=up,
                    saved_amount_usd=saved_usd,
                    group_multiplier=grp_mult,
                    billing_source="upstream_exact",
                    ttft_ms=ms,
                    total_ms=ms,
                )
                if accounting.settle_credit(db, api_key.id, actual_cost_usd=retail, req_id=req_id, usage_log=usage_log):
                    if pool_lease is not None and sc < 400:
                        account_pool.settle_provider_earning(db, pool_lease.account_id, request_id=req_id, model=model, retail_usd=retail)
                    risk.reconcile_tpm_post_usage(
                        key_id=api_key.id,
                        user_email=owner_email,
                        group_slug=eff_group,
                        est_reserved_tokens=est_in_tok,
                        actual_total_tokens=usage.input_tokens + usage.output_tokens + usage.cache_read_tokens + usage.cache_creation_tokens + usage.cache_creation_1h_tokens,
                    )
                    risk.evaluate_spend_anomaly(db, key_id=api_key.id, user_email=owner_email, cost_usd=retail, model=model)
                resp_hdrs = {"x-moliply-channel": str(cid), "x-moliply-group": eff_group, "x-moliply-session-fp": sess_fp}
                if pool_lease is not None:
                    resp_hdrs["x-moliply-pool-account"] = str(pool_lease.account_id)
                if sub_lease is not None:
                    resp_hdrs["x-moliply-subscription-account"] = str(sub_lease.account_id)
                return Response(
                    content=content,
                    status_code=sc,
                    media_type=resp.headers.get("content-type", "application/json"),
                    headers=resp_hdrs,
                )
            finally:
                account_pool.release_pool_account(pool_lease)
                subscription_pool.release(sub_lease)
                ch_router.release_channel_slot(cid, slot_id)
                state_store.release_slot(f"grp:{eff_group}", req_id)

        # Once a subscription attempt starts, keep its account and billing path.
        if managed is not None:
            break

    state_store.release_slot(f"grp:{eff_group}", req_id)
    accounting.settle_credit(db, api_key.id, actual_cost_usd=Decimal("0"), req_id=req_id, usage_log=RelayUsageLog(
        request_id=req_id, api_key_id=api_key.id, channel_id=tried[-1] if tried else None,
        group_slug=eff_group, protocol=protocol, model=model, is_stream=is_stream,
        status_code=last_code, error_code=last_error_code, group_multiplier=grp_mult,
        total_ms=int((time.monotonic() - t0) * 1000),
    ))
    return JSONResponse(adapters.protocol_error_response(protocol, last_code, last_err, last_error_code), status_code=last_code, headers=last_headers)


def _serialize_public_models(db: Session) -> list[dict[str, Any]]:
    specs = pricing._load_prices(db)
    return [
        {
            "model": s.model_pattern,
            "protocol": s.protocol,
            "provider": _MODEL_META.get(s.model_pattern, {}).get("provider") or model_discovery.infer_provider_slug(s.model_pattern, s.protocol)[1],
            "avatar": _MODEL_META.get(s.model_pattern, {}).get("avatar") or _avatar_for_protocol(s.protocol, s.model_pattern),
            "context_length": _MODEL_META.get(s.model_pattern, {}).get("context", 256000),
            "featured": bool(_MODEL_META.get(s.model_pattern, {}).get("featured", False)),
            "rank": int(_MODEL_META.get(s.model_pattern, {}).get("rank", 99)),
            "tags": _MODEL_META.get(s.model_pattern, {}).get("tags", []),
            "description": _MODEL_META.get(s.model_pattern, {}).get("desc", "Zero-mutation pass-through frontier model"),
            "description_zh": _MODEL_META.get(s.model_pattern, {}).get("desc_zh", "零畸变原生透传模型"),
            "input_per_1m": float(s.input_per_1m * s.retail_multiplier),
            "output_per_1m": float(s.output_per_1m * s.retail_multiplier),
            "cache_write_per_1m": float(s.cache_write_per_1m * s.retail_multiplier),
            "cache_read_per_1m": float(s.cache_read_per_1m * s.retail_multiplier),
        }
        for s in sorted(specs, key=lambda x: (_MODEL_META.get(x.model_pattern, {}).get("rank", 99), x.model_pattern))
    ]


def _portal_response(db: Session, *, view: str, lang: str = "zh") -> HTMLResponse:
    from app import seo_geo

    raw_html = PORTAL_HTML.read_text(encoding="utf-8")
    models = _serialize_public_models(db)
    rendered = seo_geo.render_portal_html(
        raw_html,
        models,
        view=view,
        lang=lang,
        base_url=settings.public_base_url,
    )
    cache_hdr = (
        "private, no-store"
        if view == "workspace"
        else "public, max-age=60, stale-while-revalidate=600"
    )
    headers: dict[str, str] = {"Cache-Control": cache_hdr}
    if view == "workspace":
        headers["X-Robots-Tag"] = "noindex, nofollow"
    return HTMLResponse(rendered, headers=headers)


@app.get("/", response_class=HTMLResponse)
@app.get("/pricing", response_class=HTMLResponse)
def portal_home(db: Session = Depends(get_db)) -> HTMLResponse:
    return _portal_response(db, view="landing", lang="zh")


@app.get("/models", response_class=HTMLResponse)
def portal_models(db: Session = Depends(get_db)) -> HTMLResponse:
    return _portal_response(db, view="models", lang="zh")


@app.get("/docs", response_class=HTMLResponse)
def portal_docs(db: Session = Depends(get_db)) -> HTMLResponse:
    return _portal_response(db, view="docs", lang="zh")


@app.get("/status", response_class=HTMLResponse)
def portal_status(db: Session = Depends(get_db)) -> HTMLResponse:
    return _portal_response(db, view="status", lang="zh")


@app.get("/workspace", response_class=HTMLResponse)
def portal_workspace(db: Session = Depends(get_db)) -> HTMLResponse:
    return _portal_response(db, view="workspace", lang="zh")


@app.get("/en", response_class=HTMLResponse)
@app.get("/en/", response_class=HTMLResponse)
def portal_home_en(db: Session = Depends(get_db)) -> HTMLResponse:
    return _portal_response(db, view="landing", lang="en")


@app.get("/en/models", response_class=HTMLResponse)
def portal_models_en(db: Session = Depends(get_db)) -> HTMLResponse:
    return _portal_response(db, view="models", lang="en")


@app.get("/en/docs", response_class=HTMLResponse)
def portal_docs_en(db: Session = Depends(get_db)) -> HTMLResponse:
    return _portal_response(db, view="docs", lang="en")


@app.get("/en/status", response_class=HTMLResponse)
def portal_status_en(db: Session = Depends(get_db)) -> HTMLResponse:
    return _portal_response(db, view="status", lang="en")


@app.get("/models/{model_id:path}", response_class=HTMLResponse)
def portal_model_detail(model_id: str, db: Session = Depends(get_db)) -> Response:
    return _model_detail_response(db, model_id=model_id, lang="zh")


@app.get("/en/models/{model_id:path}", response_class=HTMLResponse)
def portal_model_detail_en(model_id: str, db: Session = Depends(get_db)) -> Response:
    return _model_detail_response(db, model_id=model_id, lang="en")


@app.get("/integrations/{tool_slug}", response_class=HTMLResponse)
def portal_integration(tool_slug: str, db: Session = Depends(get_db)) -> Response:
    return _integration_response(db, tool_slug=tool_slug, lang="zh")


@app.get("/en/integrations/{tool_slug}", response_class=HTMLResponse)
def portal_integration_en(tool_slug: str, db: Session = Depends(get_db)) -> Response:
    return _integration_response(db, tool_slug=tool_slug, lang="en")


def _model_detail_response(db: Session, *, model_id: str, lang: str) -> Response:
    from app import seo_geo

    all_models = _serialize_public_models(db)
    target = next((m for m in all_models if m["model"] == model_id), None)
    if target is None:
        return HTMLResponse("Model not found", status_code=404)
    st = status_api.build_public_status(
        db,
        model_providers={model: meta["provider"] for model, meta in _MODEL_META.items() if "provider" in meta},
    )
    st_entry = next((m for m in st.get("models", []) if m.get("model") == model_id), None)
    html = seo_geo.render_model_detail_html(
        target,
        st_entry,
        all_models,
        lang=lang,
        base_url=settings.public_base_url,
    )
    return HTMLResponse(html, headers={"Cache-Control": "public, max-age=60, stale-while-revalidate=600"})


def _integration_response(db: Session, *, tool_slug: str, lang: str) -> Response:
    from app import seo_geo

    if tool_slug not in seo_geo.INTEGRATION_SPECS:
        return HTMLResponse("Integration guide not found", status_code=404)
    all_models = _serialize_public_models(db)
    html = seo_geo.render_integration_html(
        tool_slug,
        all_models,
        lang=lang,
        base_url=settings.public_base_url,
    )
    return HTMLResponse(html, headers={"Cache-Control": "public, max-age=300, stale-while-revalidate=600"})


@app.get("/admin", response_class=HTMLResponse)
async def admin_console() -> HTMLResponse:
    return HTMLResponse(
        ADMIN_HTML.read_text(encoding="utf-8"),
        headers={"X-Robots-Tag": "noindex, nofollow", "Cache-Control": "private, no-store"},
    )


@app.get("/provider", response_class=HTMLResponse)
async def provider_console() -> HTMLResponse:
    return HTMLResponse(
        PROVIDER_HTML.read_text(encoding="utf-8"),
        headers={"Cache-Control": "no-store, max-age=0"},
    )


@app.get("/transparency", response_class=HTMLResponse)
async def transparency_page() -> HTMLResponse:
    return HTMLResponse(
        TRANSPARENCY_HTML.read_text(encoding="utf-8"),
        headers={"Cache-Control": "no-store, max-age=0"},
    )


@app.get("/api/v1/transparency")
def transparency_audit() -> dict[str, Any]:
    """Out-of-band, zero-injection verifiable Zero-Data-Retention self-audit endpoint."""
    import os
    from sqlalchemy import inspect as sa_inspect
    from app.database import engine as db_engine

    forbidden = frozenset({
        "prompt", "prompts", "completion", "completions", "message", "messages",
        "content", "request_body", "response_body", "payload", "transcript",
    })
    cols: list[dict[str, str]] = []
    try:
        insp = sa_inspect(db_engine)
        if insp.has_table("relay_usage_logs"):
            for c in insp.get_columns("relay_usage_logs"):
                cols.append({"name": str(c["name"]), "type": str(c["type"])})
    except Exception:  # noqa: BLE001
        cols = [{"name": c.name, "type": str(c.type)} for c in RelayUsageLog.__table__.columns]

    col_names = {c["name"].lower() for c in cols}
    has_content = bool(col_names & forbidden)

    git_commit = (os.getenv("MOLIPLY_GIT_COMMIT") or os.getenv("GIT_COMMIT") or "").strip()
    if not git_commit:
        head_file = BASE_DIR / ".git" / "HEAD"
        try:
            if head_file.is_file():
                ref = head_file.read_text(encoding="utf-8").strip()
                if ref.startswith("ref: "):
                    ref_path = BASE_DIR / ".git" / ref[5:].strip()
                    if ref_path.is_file():
                        git_commit = ref_path.read_text(encoding="utf-8").strip()[:12]
                else:
                    git_commit = ref[:12]
        except OSError:
            git_commit = ""

    return {
        "zero_content_retention": not has_content,
        "zero_response_injection": True,
        "cache_affinity_mode": "salted_hmac_prefix_hash_in_memory",
        "has_content_columns": has_content,
        "usage_log_table": "relay_usage_logs",
        "usage_log_columns": cols,
        "git_commit": git_commit or "unknown",
        "repo_url": (os.getenv("MOLIPLY_REPO_URL") or "https://github.com/MuadibUsul/moliply-relay").strip(),
        "checked_at_utc": utcnow().isoformat() + "Z",
    }


@app.api_route("/robots.txt", methods=["GET", "HEAD"], response_class=PlainTextResponse)
async def robots_txt() -> PlainTextResponse:
    from app import seo_geo

    return PlainTextResponse(
        seo_geo.build_robots_txt(settings.public_base_url),
        headers={"Cache-Control": "public, max-age=3600"},
    )


@app.api_route("/sitemap.xml", methods=["GET", "HEAD"])
async def sitemap_xml(db: Session = Depends(get_db)) -> Response:
    from app import seo_geo

    today_iso = utcnow().strftime("%Y-%m-%d")
    model_ids = [str(m["model"]) for m in _serialize_public_models(db)]
    xml = seo_geo.build_sitemap_xml(settings.public_base_url, today_iso, model_ids=model_ids)
    return Response(
        content=xml,
        media_type="application/xml",
        headers={"Cache-Control": "public, max-age=3600"},
    )


@app.api_route("/llms.txt", methods=["GET", "HEAD"], response_class=PlainTextResponse)
def llms_txt(db: Session = Depends(get_db)) -> Response:
    from app import seo_geo

    md = seo_geo.build_llms_txt(settings.public_base_url, _serialize_public_models(db), full=False)
    return Response(
        content=md,
        media_type="text/markdown; charset=utf-8",
        headers={"Cache-Control": "public, max-age=300, stale-while-revalidate=600"},
    )


@app.api_route("/llms-full.txt", methods=["GET", "HEAD"], response_class=PlainTextResponse)
def llms_full_txt(db: Session = Depends(get_db)) -> Response:
    from app import seo_geo

    md = seo_geo.build_llms_txt(settings.public_base_url, _serialize_public_models(db), full=True)
    return Response(
        content=md,
        media_type="text/markdown; charset=utf-8",
        headers={"Cache-Control": "public, max-age=300, stale-while-revalidate=600"},
    )


@app.get("/healthz")
async def healthz() -> dict[str, Any]:
    return {"ok": True, "service": "moliply.com-relay"}


@app.get("/readyz")
def readyz(db: Session = Depends(get_db)) -> JSONResponse:
    return readiness.readiness_response(db)


@app.get("/v1/status")
@app.get("/api/v1/public/status")
def public_status(db: Session = Depends(get_db)) -> dict[str, Any]:
    return status_api.build_public_status(db, model_providers={model: meta["provider"] for model, meta in _MODEL_META.items() if "provider" in meta})


@app.get("/metrics", response_class=PlainTextResponse)
def metrics(db: Session = Depends(get_db)) -> PlainTextResponse:
    since = utcnow() - timedelta(hours=24)
    active_ch = db.query(func.count(RelayChannel.id)).filter(RelayChannel.status == "ACTIVE").scalar() or 0
    open_ch = db.query(func.count(RelayChannel.id)).filter(RelayChannel.status == "CIRCUIT_OPEN").scalar() or 0
    active_k = db.query(func.count(RelayApiKey.id)).filter(RelayApiKey.status == "ACTIVE").scalar() or 0
    req_24h = db.query(func.count(RelayUsageLog.id)).filter(RelayUsageLog.created_at >= since).scalar() or 0
    err_24h = db.query(func.count(RelayUsageLog.id)).filter(RelayUsageLog.created_at >= since, RelayUsageLog.status_code >= 500).scalar() or 0
    lines = [
        "# HELP moliply_relay_channels_active Active healthy upstream channels",
        "# TYPE moliply_relay_channels_active gauge",
        f"moliply_relay_channels_active {active_ch}",
        "# HELP moliply_relay_channels_circuit_open Channels currently in circuit-breaker cooldown",
        "# TYPE moliply_relay_channels_circuit_open gauge",
        f"moliply_relay_channels_circuit_open {open_ch}",
        "# HELP moliply_relay_keys_active Active customer API keys",
        "# TYPE moliply_relay_keys_active gauge",
        f"moliply_relay_keys_active {active_k}",
        "# HELP moliply_relay_requests_24h Gateway requests served over the past 24 hours",
        "# TYPE moliply_relay_requests_24h gauge",
        f"moliply_relay_requests_24h {req_24h}",
        "# HELP moliply_relay_5xx_24h Gateway 5xx responses over the past 24 hours",
        "# TYPE moliply_relay_5xx_24h gauge",
        f"moliply_relay_5xx_24h {err_24h}",
        "",
    ]
    return PlainTextResponse("\n".join(lines))


def _avatar_for_protocol(protocol: str, model_id: str) -> str:
    _, _, avatar_url, _ = model_discovery.resolve_model_avatar(model_id, protocol)
    return avatar_url


@app.get("/media/avatars/{filename}")
def serve_custom_avatar(filename: str) -> Response:
    if "/" in filename or "\\" in filename or ".." in filename:
        raise HTTPException(status_code=404, detail="Not found")
    path = model_discovery.custom_avatars_dir() / filename
    if not path.is_file() or path.suffix.lower() not in {".webp", ".png", ".jpg", ".jpeg", ".svg"}:
        raise HTTPException(status_code=404, detail="Not found")
    media_map = {
        ".webp": "image/webp",
        ".png": "image/png",
        ".jpg": "image/jpeg",
        ".jpeg": "image/jpeg",
        ".svg": "image/svg+xml",
    }
    return Response(
        content=path.read_bytes(),
        media_type=media_map.get(path.suffix.lower(), "application/octet-stream"),
        headers={"Cache-Control": "public, max-age=86400"},
    )


@app.get("/v1/pricing")
def public_pricing(response: Response, db: Session = Depends(get_db)) -> dict[str, Any]:
    response.headers["Cache-Control"] = "public, max-age=60, stale-while-revalidate=300"
    return {
        "currency": "USD",
        "unit": "per_1m_tokens",
        "api_base": settings.public_base_url.rstrip("/"),
        "models": _serialize_public_models(db),
    }


def _default_max_output_tokens(model_id: str, protocol: str) -> int:
    m = (model_id or "").strip().lower()
    if "embedding" in m:
        return 0
    if protocol == "anthropic":
        return 8192 if m.startswith("claude-3-5") else 64000
    if protocol == "gemini":
        return 65536
    if m.startswith(("gpt-6", "o3", "o4")):
        return 65536
    if m.startswith("gpt-4.1"):
        return 32768
    if m.startswith("gpt-4o"):
        return 16384
    if m in {"deepseek-chat", "deepseek-flash"}:
        return 8192
    if m.startswith(("deepseek-", "grok-", "qwen", "kimi-", "glm-")):
        return 32768
    return 16384


def _serialize_model_entry(spec: pricing.PriceSpec) -> dict[str, Any]:
    meta = _MODEL_META.get(spec.model_pattern, {})
    prov = str(meta.get("provider") or "moliply").lower()
    ctx = int(meta.get("context") or 128000)
    max_out = int(meta.get("max_output_tokens") or _default_max_output_tokens(spec.model_pattern, spec.protocol))
    tags_lower = {str(t).lower() for t in meta.get("tags") or ()}
    is_embedding = "embedding" in spec.model_pattern.lower() or "embeddings" in tags_lower
    is_reasoning = any(k in spec.model_pattern.lower() for k in ("o3", "o4", "r1", "reasoner", "opus", "sonnet", "gemini-4", "gemini-2.5-pro", "v4-pro", "grok-4.7")) or "reasoning" in tags_lower
    is_vision = (not is_embedding) and (
        spec.protocol in {"anthropic", "gemini"}
        or any(k in spec.model_pattern.lower() for k in ("gpt-4o", "gpt-4.1", "gpt-6", "vl", "kimi-k3"))
        or "multimodal" in tags_lower
        or "vision" in tags_lower
    )
    return {
        "id": spec.model_pattern,
        "object": "model",
        "type": "model",
        "display_name": spec.model_pattern,
        "created": 1735689600,
        "created_at": "2025-01-01T00:00:00Z",
        "owned_by": prov,
        "protocol": spec.protocol,
        "context_length": ctx,
        "context_window": ctx,
        "max_input_tokens": ctx,
        "max_tokens": max_out,
        "max_output_tokens": max_out,
        "max_completion_tokens": max_out,
        "capabilities": {
            "tools": not is_embedding,
            "vision": is_vision,
            "reasoning": is_reasoning,
            "prompt_caching": not is_embedding,
        },
    }


@app.get("/v1/models")
def list_models(request: Request, db: Session = Depends(get_db)) -> Response:
    k = accounting.authenticate_key(db, _extract_key(request))
    if k is None:
        proto = "anthropic" if request.headers.get("anthropic-version") else "openai"
        return JSONResponse(adapters.protocol_error_response(proto, 401, "Invalid API key", "authentication_error"), status_code=401)
    allowed_protos = {str(p).lower() for p in (k.allowed_protocols or ["anthropic", "openai", "gemini"])}
    specs = pricing._load_prices(db)
    data = []
    for p in sorted(specs, key=lambda x: (_MODEL_META.get(x.model_pattern, {}).get("rank", 99), x.model_pattern)):
        if "*" not in allowed_protos and p.protocol.lower() not in allowed_protos:
            continue
        if not risk._model_matches_acl(k.allowed_models, p.model_pattern):
            continue
        data.append(_serialize_model_entry(p))
    return JSONResponse({
        "object": "list",
        "data": data,
        "has_more": False,
        "first_id": data[0]["id"] if data else None,
        "last_id": data[-1]["id"] if data else None,
    })


@app.get("/v1/models/{model_id:path}")
def get_model_detail(model_id: str, request: Request, db: Session = Depends(get_db)) -> Response:
    k = accounting.authenticate_key(db, _extract_key(request))
    if k is None:
        proto = "anthropic" if request.headers.get("anthropic-version") else "openai"
        return JSONResponse(adapters.protocol_error_response(proto, 401, "Invalid API key", "authentication_error"), status_code=401)
    target = (model_id or "").strip().lower()
    allowed_protos = {str(p).lower() for p in (k.allowed_protocols or ["anthropic", "openai", "gemini"])}
    for spec in pricing._load_prices(db):
        if spec.model_pattern.lower() == target:
            if "*" not in allowed_protos and spec.protocol.lower() not in allowed_protos:
                break
            if not risk._model_matches_acl(k.allowed_models, spec.model_pattern):
                break
            return JSONResponse(_serialize_model_entry(spec))
    proto = "anthropic" if request.headers.get("anthropic-version") else "openai"
    return JSONResponse(adapters.protocol_error_response(proto, 404, f"Model '{model_id}' not found", "not_found_error"), status_code=404)


@app.get("/v1beta/models")
def list_gemini_models(request: Request, db: Session = Depends(get_db)) -> Response:
    k = accounting.authenticate_key(db, _extract_key(request))
    if k is None:
        return JSONResponse(adapters.protocol_error_response("gemini", 401, "Invalid API key", "UNAUTHENTICATED"), status_code=401)
    specs = [s for s in pricing._load_prices(db) if s.protocol == "gemini" and risk._model_matches_acl(k.allowed_models, s.model_pattern)]
    return JSONResponse(
        {
            "models": [
                {
                    "name": f"models/{s.model_pattern}",
                    "displayName": s.model_pattern,
                    "inputTokenLimit": _MODEL_META.get(s.model_pattern, {}).get("context", 1000000),
                    "outputTokenLimit": 65536,
                    "supportedGenerationMethods": ["generateContent", "streamGenerateContent", "countTokens"],
                }
                for s in specs
            ]
        }
    )


@app.get("/v1/me/usage")
def self_usage(request: Request, db: Session = Depends(get_db)) -> Response:
    k = accounting.authenticate_key(db, _extract_key(request))
    if k is None:
        return JSONResponse(adapters.protocol_error_response("openai", 401, "Invalid API key", "authentication_error"), status_code=401)
    agg = db.query(
        func.count(RelayUsageLog.id),
        func.coalesce(func.sum(RelayUsageLog.cache_read_tokens), 0),
        func.coalesce(func.sum(RelayUsageLog.input_tokens), 0),
        func.coalesce(func.sum(RelayUsageLog.output_tokens), 0),
    ).filter(RelayUsageLog.api_key_id == k.id).first()
    rem = max(Decimal("0"), Decimal(k.credit_limit_usd) - Decimal(k.used_usd))
    return JSONResponse(
        {
            "key_prefix": k.key_prefix,
            "label": k.label,
            "status": k.status,
            "credit_limit_usd": float(k.credit_limit_usd),
            "used_usd": float(k.used_usd),
            "reserved_usd": float(k.reserved_usd),
            "remaining_usd": float(rem),
            "rpm_limit": k.rpm_limit,
            "tpm_limit": k.tpm_limit,
            "requests_total": int(agg[0] or 0) if agg else 0,
            "cache_read_tokens_total": int(agg[1] or 0) if agg else 0,
            "input_tokens_total": int(agg[2] or 0) if agg else 0,
            "output_tokens_total": int(agg[3] or 0) if agg else 0,
        }
    )


def _resolve_playground_key(db: Session, user: RelayUser, request: Request) -> RelayApiKey | None:
    now = utcnow()
    raw_kid = (request.headers.get("x-playground-key-id") or "").strip()
    q = db.query(RelayApiKey).filter(
        RelayApiKey.owner_email == user.email,
        RelayApiKey.status == "ACTIVE",
    )
    if raw_kid.isdigit():
        row = q.filter(RelayApiKey.id == int(raw_kid)).first()
        if row is not None and (row.expires_at is None or row.expires_at > now):
            return row
        return None
    candidates = [r for r in q.order_by(RelayApiKey.id.asc()).all() if r.expires_at is None or r.expires_at > now]
    if not candidates:
        return None
    funded = next((r for r in candidates if (r.credit_limit_usd - r.used_usd - r.reserved_usd) > 0), None)
    return funded or candidates[0]


@app.post("/api/v1/workspace/playground/v1/messages")
async def playground_anthropic_messages(
    request: Request, user: RelayUser = Depends(require_user), db: Session = Depends(get_db),
) -> Response:
    key = _resolve_playground_key(db, user, request)
    if key is None:
        return JSONResponse(adapters.protocol_error_response("anthropic", 400, "No active API key found in your workspace", "no_active_key"), status_code=400)
    return await _proxy(request, db, protocol="anthropic", path="/v1/messages", authenticated_key=key)


@app.post("/api/v1/workspace/playground/v1/chat/completions")
async def playground_openai_chat(
    request: Request, user: RelayUser = Depends(require_user), db: Session = Depends(get_db),
) -> Response:
    key = _resolve_playground_key(db, user, request)
    if key is None:
        return JSONResponse(adapters.protocol_error_response("openai", 400, "No active API key found in your workspace", "no_active_key"), status_code=400)
    return await _proxy(request, db, protocol="openai", path="/v1/chat/completions", authenticated_key=key)


@app.post("/api/v1/workspace/playground/v1beta/models/{model_and_action:path}")
async def playground_gemini_gen(
    model_and_action: str, request: Request, user: RelayUser = Depends(require_user), db: Session = Depends(get_db),
) -> Response:
    if any(char in model_and_action for char in "?#%\\") or any(part in {".", ".."} for part in model_and_action.split("/")):
        return JSONResponse(adapters.protocol_error_response("gemini", 400, "Invalid Gemini model path", "invalid_request"), status_code=400)
    key = _resolve_playground_key(db, user, request)
    if key is None:
        return JSONResponse(adapters.protocol_error_response("gemini", 400, "No active API key found in your workspace", "no_active_key"), status_code=400)
    return await _proxy(
        request, db, protocol="gemini", path=f"/v1beta/models/{model_and_action}",
        model_hint=model_and_action.split(":", 1)[0], stream_hint="stream" in model_and_action.lower(),
        authenticated_key=key,
    )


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
    if any(char in model_and_action for char in "?#%\\") or any(part in {".", ".."} for part in model_and_action.split("/")):
        return JSONResponse(adapters.protocol_error_response("gemini", 400, "Invalid Gemini model path", "invalid_request"), status_code=400)
    return await _proxy(request, db, protocol="gemini", path=f"/v1beta/models/{model_and_action}", model_hint=model_and_action.split(":", 1)[0], stream_hint="stream" in model_and_action.lower())
