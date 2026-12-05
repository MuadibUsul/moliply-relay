"""SEO & GEO (Generative Engine Optimization) server-side renderer for moliply.com.

Provides:
1. Per-route server-rendered `<title>`, `<meta description>`, `<link rel="canonical">`,
   bilingual `hreflang` (`zh-CN` / `en` / `x-default`), and `<link rel="alternate" type="text/markdown">`.
2. Single-`<h1>` semantic normalization and active-view server-side unhiding so `/`, `/models`,
   `/docs`, `/status`, and `/en/*` are distinct, crawlable documents instead of soft-duplicate SPA shells.
3. Server-side pre-rendering of the live model pricing matrix (`#plaza-tbody`), developer quickstart
   snippets (`#docs-snippets-container`), and bilingual FAQs (`#faq-list`), plus `WebAPI` & `FAQPage` JSON-LD.
4. Dynamic `/llms.txt`, `/llms-full.txt`, AI-crawler-aware `/robots.txt`, and hreflang `/sitemap.xml`.
"""

from __future__ import annotations

from html import escape
import json
import re
from typing import Any

AI_SEARCH_BOTS = [
    "OAI-SearchBot",
    "ChatGPT-User",
    "GPTBot",
    "Claude-SearchBot",
    "Claude-User",
    "ClaudeBot",
    "PerplexityBot",
    "Google-Extended",
    "Applebot-Extended",
    "DuckAssistBot",
]

FAQS_DATA: dict[str, list[tuple[str, str]]] = {
    "zh": [
        (
            "MOLIPLY 与普通 OpenAI 格式转换中转站有什么本质区别？",
            "MOLIPLY 执行字节级零畸变原生协议透传（Anthropic /v1/messages、OpenAI /v1/responses 与 /v1/chat/completions、Google Gemini /v1beta），绝不把 Claude 或 Gemini 请求强转成有损 OpenAI 格式，完整保留 Extended Thinking、工具调用 Schema 与 cache_control 提示词缓存控制头。",
        ),
        (
            "0.1× Prompt Caching 与黏性会话路由是如何帮 Claude Code / Cursor 省钱的？",
            "MOLIPLY 基于用户 ID + 模型 + 消息前缀指纹计算一致性会话亲和（Sticky Routing），在缓存 TTL 窗口内将多轮编程请求稳定路由至同一上游节点，缓存命中部分按标准输入的 0.1× 计费（立省 90%），且严格剥离非重叠缓存 Token，杜绝重复扣费。",
        ),
        (
            "MOLIPLY 会存储我的代码或对话 Prompt 正文吗？",
            "绝不存储。MOLIPLY 由 Mosiken LLC 运营，严格执行零内容日志（Zero-Content Logging）策略，数据库仅记录脱敏 Token 计量、首字延迟 TTFT 与状态码，用于实时账单核对。",
        ),
        (
            "支持哪些充值与结算方式？余额会过期吗？",
            "充值时可查看当前可用的支付方式，也可以即时兑换 MOLI 预付卡密。按实际消耗 Token 扣费，账户余额永不过期，并可在 moliply.shop 与 moliply.com 间免密互通。",
        ),
        (
            "当单一上游通道遇到 429 限流或 502 抖动时会发生什么？",
            "网关内置毫秒级多跳容灾与单飞半开熔断器（Circuit Breaker）：在流式首包发出前自动解析 Retry-After 冷却并无感切换至健康备用通道，客户端无需报错重试。",
        ),
    ],
    "en": [
        (
            "How is MOLIPLY different from standard OpenAI-format proxy wrappers?",
            "MOLIPLY performs byte-accurate, zero-mutation native protocol pass-through across Anthropic (/v1/messages), OpenAI (/v1/responses & /v1/chat/completions), and Google Gemini (/v1beta). Extended Thinking blocks, tool schemas, and cache_control headers reach upstream untouched.",
        ),
        (
            "How does 0.1x Prompt Caching with Sticky Routing reduce Claude Code & Cursor costs?",
            "MOLIPLY computes a deterministic prefix fingerprint per user, model, and conversation prefix to pin multi-turn coding sessions to the same warm upstream node. Cached input tokens settle at 0.1x (90% off) with strict disjoint token accounting so cached context is never double-billed.",
        ),
        (
            "Does MOLIPLY log or store my prompts, code, or completions?",
            "Never. Operated by Mosiken LLC, MOLIPLY enforces a strict Zero-Content Logging policy: prompts and completions are never written to disk. Only token counts, TTFT latency, and HTTP status codes are recorded for transparent billing.",
        ),
        (
            "Which payment rails are supported and do credits expire?",
            "See the available methods at checkout or apply a prepaid MOLI redeem code. Pay-as-you-go credits never expire and work across every frontier model in one unified balance.",
        ),
        (
            "What happens if an upstream provider returns HTTP 429 or 502?",
            "Before streaming begins, MOLIPLY's multi-hop router trips a Retry-After-aware circuit breaker on the degraded channel and transparently dispatches your request to the next healthy upstream tier with single-flight half-open recovery.",
        ),
    ],
}

ROUTE_META: dict[str, dict[str, dict[str, str]]] = {
    "landing": {
        "zh": {
            "path": "/",
            "en_path": "/en",
            "title": "MOLIPLY by Mosiken LLC — 零畸变多模型 AI API 统一网关 (Claude · GPT · Gemini · DeepSeek)",
            "desc": "Mosiken LLC 旗下零畸变多模型 AI API 统一网关，原生直通 Anthropic /v1/messages、OpenAI 与 Gemini /v1beta，支持 0.1× Prompt Caching、黏性会话路由、4 跳熔断容灾与站内充值。",
        },
        "en": {
            "path": "/en",
            "zh_path": "/",
            "title": "MOLIPLY by Mosiken LLC — Zero-Mutation Multi-Model AI API Gateway",
            "desc": "Run Claude, GPT, Gemini, DeepSeek & Grok on one neutral, zero-mutation AI API gateway by Mosiken LLC. Native /v1/messages, /v1/responses & /v1beta pass-through with 0.1x Prompt Caching and multi-hop failover.",
        },
    },
    "models": {
        "zh": {
            "path": "/models",
            "en_path": "/en/models",
            "title": "模型广场与实时 Token 价格表 (38+ 模型 · 0.1× 缓存计费) — MOLIPLY",
            "desc": "查看 MOLIPLY 全系前沿 AI 模型实时百万 Token 费率：涵盖 Anthropic Claude、OpenAI GPT、Google Gemini、DeepSeek、Grok、Qwen 与 Kimi，支持 0.1× Prompt Caching 读取折扣。",
        },
        "en": {
            "path": "/en/models",
            "zh_path": "/models",
            "title": "Model Plaza & Per-Million Token Pricing (0.1x Cache Read) — MOLIPLY",
            "desc": "Transparent per-1M token pricing across 38+ frontier models including Anthropic Claude, OpenAI GPT, Google Gemini, DeepSeek, Grok, Qwen, and Kimi with 0.1x Prompt Caching.",
        },
    },
    "docs": {
        "zh": {
            "path": "/docs",
            "en_path": "/en/docs",
            "title": "开发者 30 秒接入文档 · Claude Code / Cursor / 原生 SDK 配置 — MOLIPLY",
            "desc": "零改代码接入 MOLIPLY 统一 AI API 网关：提供 Claude Code、Cursor、Cline、Anthropic SDK、OpenAI SDK 与 Google Gemini /v1beta 原生流式配置指南。",
        },
        "en": {
            "path": "/en/docs",
            "zh_path": "/docs",
            "title": "Developer Quickstart & Native SDK Docs (Claude Code · Cursor) — MOLIPLY",
            "desc": "30-second drop-in integration guide for Claude Code, Cursor, Cline, Anthropic SDK, OpenAI SDK, and Google Gemini /v1beta native streaming on MOLIPLY.",
        },
    },
    "status": {
        "zh": {
            "path": "/status",
            "en_path": "/en/status",
            "title": "网关实时服务状态与首字延迟 TTFT 监控 — MOLIPLY",
            "desc": "实时观测 MOLIPLY AI API 网关过去 24 小时请求可用率、Anthropic / OpenAI / Gemini 三协议健康状态及各主力模型平均首字延迟（TTFT）。",
        },
        "en": {
            "path": "/en/status",
            "zh_path": "/status",
            "title": "Live AI Gateway Status, Uptime & TTFT Telemetry — MOLIPLY",
            "desc": "Real-time 24-hour availability, protocol health, and average / P95 Time-To-First-Token (TTFT) latency across Anthropic, OpenAI, and Gemini pools on MOLIPLY.",
        },
    },
    "workspace": {
        "zh": {
            "path": "/workspace",
            "en_path": "/workspace",
            "title": "开发者控制台 — MOLIPLY",
            "desc": "管理 MOLIPLY API 密钥、实时调用账单、BYOK 托管与在线流式演练场。",
        },
        "en": {
            "path": "/workspace",
            "zh_path": "/workspace",
            "title": "Developer Workspace — MOLIPLY",
            "desc": "Manage MOLIPLY API keys, real-time token billing ledger, encrypted BYOK keys, and streaming playground.",
        },
    },
}


def _build_ssr_models_tbody(models: list[dict[str, Any]]) -> str:
    rows: list[str] = []
    for idx, m in enumerate(models, 1):
        ctx_k = f"{int(m.get('context_length', 128000)) // 1000}K"
        inp = f"${float(m.get('input_per_1m', 0)):.2f}"
        out = f"${float(m.get('output_per_1m', 0)):.2f}"
        cread = f"${float(m.get('cache_read_per_1m', 0)):.3f}".rstrip("0").rstrip(".")
        if cread == "$":
            cread = "$0"
        rows.append(
            f"<tr>"
            f"<td class=\"label-mono\">{idx}</td>"
            f"<td style=\"font-family:var(--mono);font-weight:500\">{escape(str(m['model']))}</td>"
            f"<td>{escape(str(m.get('provider', '')))}</td>"
            f"<td class=\"label-mono\">{escape(str(m.get('protocol', '')))}</td>"
            f"<td class=\"label-mono\">{ctx_k}</td>"
            f"<td class=\"label-mono\">{inp}</td>"
            f"<td class=\"label-mono\">{out}</td>"
            f"<td class=\"label-mono\">{cread}</td>"
            f"<td><a href=\"/workspace\" class=\"label-mono\">Playground →</a></td>"
            f"</tr>"
        )
    return "".join(rows)


def _build_ssr_docs_html(base_url: str, lang: str) -> str:
    zh = lang == "zh"
    host = base_url.rstrip("/")
    blocks = [
        (
            "1. Claude Code CLI（原生 Anthropic 协议 + 0.1× Prompt Caching）"
            if zh
            else "1. Claude Code CLI (Native Anthropic /v1/messages + 0.1x Prompt Caching)",
            f'export ANTHROPIC_BASE_URL="{host}"\nexport ANTHROPIC_AUTH_TOKEN="sk-moliply-YOUR_KEY"\nclaude',
        ),
        (
            "2. OpenAI Python / TypeScript SDK & Cursor（原生 /v1/chat/completions & /v1/responses）"
            if zh
            else "2. OpenAI SDK & Cursor IDE (/v1/chat/completions & /v1/responses)",
            f'from openai import OpenAI\n\nclient = OpenAI(\n    base_url="{host}/v1",\n    api_key="sk-moliply-YOUR_KEY",\n)\nresp = client.chat.completions.create(\n    model="gpt-5",\n    messages=[{{"role": "user", "content": "Hello from MOLIPLY"}}],\n)',
        ),
        (
            "3. Google Gemini 原生 /v1beta 流式接口"
            if zh
            else "3. Google Gemini Native /v1beta Streaming Endpoint",
            f'curl "{host}/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse" \\\n  -H "x-goog-api-key: sk-moliply-YOUR_KEY" \\\n  -H "Content-Type: application/json" \\\n  -d \'{{"contents":[{{"parts":[{{"text":"Explain sticky prompt caching"}}]}}]\'',
        ),
    ]
    return "".join(
        f'<article class="panel-card"><h2 class="card-title" style="margin-bottom:10px">{escape(title)}</h2>'
        f'<pre style="overflow-x:auto;padding:14px;border-radius:14px;background:#041726;color:#E0F2FE;font-family:var(--mono);font-size:12.5px;line-height:1.55"><code>{escape(code)}</code></pre></article>'
        for title, code in blocks
    )


def _build_ssr_faq_html(lang: str) -> str:
    items = FAQS_DATA["en" if lang == "en" else "zh"]
    out: list[str] = []
    for idx, (q, a) in enumerate(items):
        open_cls = " open" if idx == 0 else ""
        out.append(
            f'<div class="faq-row{open_cls}">'
            f'<button class="faq-btn" onclick="this.parentElement.classList.toggle(\'open\')">'
            f"<span>{escape(q)}</span><span class=\"faq-plus\">+</span></button>"
            f'<div class="faq-body"><div class="faq-inner"><p>{escape(a)}</p></div></div>'
            f"</div>"
        )
    return "".join(out)


def _normalize_single_h1(html: str, active_view: str) -> str:
    """Keep ONLY the active view's main heading as `<h1>`; demote inactive view headings to `<h2>`."""
    view_h1_ids = {
        "landing": "hero-title",
        "models": "plz-title",
        "docs": "doc-title",
        "status": "st-title",
        "workspace": "ws-act-h1",
    }
    keep_id = view_h1_ids.get(active_view, "hero-title")

    def _repl(match: re.Match[str]) -> str:
        attrs, inner = match.group(1), match.group(2)
        if f'id="{keep_id}"' in attrs:
            return match.group(0)
        return f"<h2{attrs}>{inner}</h2>"

    return re.sub(r"<h1([^>]*)>(.*?)</h1>", _repl, html, flags=re.S)


def _activate_view_ssr(html: str, active_view: str) -> str:
    """Ensure the requested route's `<main>` / `<section>` is visible in initial SSR HTML."""
    if active_view == "landing":
        return html
    html = html.replace('<main id="view-landing">', '<main id="view-landing" class="hidden">', 1)
    target_map = {
        "models": ('<section id="view-models" class="plaza-wrap hidden">', '<section id="view-models" class="plaza-wrap">'),
        "docs": ('<section id="view-docs" class="plaza-wrap hidden">', '<section id="view-docs" class="plaza-wrap">'),
        "status": ('<section id="view-status" class="plaza-wrap hidden">', '<section id="view-status" class="plaza-wrap">'),
        "workspace": ('<section id="view-workspace" class="ws-layout hidden">', '<section id="view-workspace" class="ws-layout">'),
    }
    if active_view in target_map:
        old, new = target_map[active_view]
        html = html.replace(old, new, 1)
    if active_view == "models":
        html = html.replace(
            '<div id="plaza-table-box" class="panel-card tone-inverse hidden"',
            '<div id="plaza-table-box" class="panel-card tone-inverse"',
            1,
        )
    return html


def render_portal_html(
    raw_html: str,
    models: list[dict[str, Any]],
    *,
    view: str = "landing",
    lang: str = "zh",
    base_url: str = "https://moliply.com",
) -> str:
    norm_lang = "en" if lang == "en" else "zh"
    norm_view = view if view in ROUTE_META else "landing"
    base = base_url.rstrip("/")
    meta = ROUTE_META[norm_view][norm_lang]

    zh_url = f"{base}{ROUTE_META[norm_view]['zh']['path']}"
    en_url = f"{base}{ROUTE_META[norm_view]['en']['path']}"
    canonical_url = en_url if norm_lang == "en" else zh_url

    html = raw_html
    html = html.replace(
        '<html lang="zh-CN" data-theme="light">',
        f'<html lang="{"en" if norm_lang == "en" else "zh-CN"}" data-theme="light">',
        1,
    )

    # Replace static title & meta description/og tags with route-specific SEO/GEO metadata + hreflang + JSON-LD
    robots_tag = (
        '<meta name="robots" content="noindex,nofollow" />'
        if norm_view == "workspace"
        else '<meta name="robots" content="index,follow,max-snippet:-1,max-image-preview:large" />'
    )
    hreflang_tags = (
        ""
        if norm_view == "workspace"
        else (
            f'\n  <link rel="canonical" href="{escape(canonical_url)}" />'
            f'\n  <link rel="alternate" hreflang="zh-CN" href="{escape(zh_url)}" />'
            f'\n  <link rel="alternate" hreflang="en" href="{escape(en_url)}" />'
            f'\n  <link rel="alternate" hreflang="x-default" href="{escape(zh_url)}" />'
            f'\n  <link rel="alternate" type="text/markdown" href="{escape(base)}/llms.txt" title="MOLIPLY AI Gateway LLMs Context" />'
            f'\n  <link rel="alternate" type="text/markdown" href="{escape(base)}/llms-full.txt" title="MOLIPLY Full Model Pricing & API Reference" />'
        )
    )

    structured_graph: list[dict[str, Any]] = [
        {
            "@context": "https://schema.org",
            "@type": "Organization",
            "@id": f"{base}/#organization",
            "name": "MOLIPLY",
            "legalName": "Mosiken LLC",
            "parentOrganization": {"@type": "Organization", "name": "Mosiken LLC"},
            "url": base,
            "sameAs": ["https://moliply.shop", "https://github.com/MuadibUsul"],
        },
        {
            "@context": "https://schema.org",
            "@type": "WebAPI",
            "@id": f"{base}/#webapi",
            "name": "MOLIPLY Multi-Model AI API Gateway",
            "description": meta["desc"],
            "documentation": f"{base}/docs",
            "termsOfService": "https://moliply.shop/help#terms",
            "provider": {"@id": f"{base}/#organization"},
        },
    ]
    if norm_view in {"landing", "docs"}:
        structured_graph.append(
            {
                "@context": "https://schema.org",
                "@type": "FAQPage",
                "mainEntity": [
                    {
                        "@type": "Question",
                        "name": q,
                        "acceptedAnswer": {"@type": "Answer", "text": a},
                    }
                    for q, a in FAQS_DATA[norm_lang]
                ],
            }
        )

    ld_scripts = "\n  ".join(
        f'<script type="application/ld+json">{json.dumps(obj, ensure_ascii=False)}</script>'
        for obj in structured_graph
    )
    init_script = (
        f'<script>window.__MOLIPLY_INIT_LANG__={json.dumps(norm_lang)};'
        f"window.__MOLIPLY_INIT_VIEW__={json.dumps(norm_view)};</script>"
    )

    new_head_block = (
        f"  <title>{escape(meta['title'])}</title>\n"
        f'  <meta name="description" content="{escape(meta["desc"])}" />\n'
        f"  {robots_tag}"
        f"{hreflang_tags}\n"
        f'  <meta property="og:title" content="{escape(meta["title"])}" />\n'
        f'  <meta property="og:description" content="{escape(meta["desc"])}" />\n'
        f'  <meta property="og:url" content="{escape(canonical_url)}" />\n'
        f'  <meta property="og:image" content="{escape(base)}/static/characters/hero-banner.webp" />\n'
        f'  <meta property="og:site_name" content="MOLIPLY" />\n'
        f'  <meta property="og:type" content="website" />\n'
        f'  <meta name="twitter:card" content="summary_large_image" />\n'
        f'  <meta name="twitter:title" content="{escape(meta["title"])}" />\n'
        f'  <meta name="twitter:description" content="{escape(meta["desc"])}" />\n'
        f'  <meta name="twitter:image" content="{escape(base)}/static/characters/hero-banner.webp" />\n'
        f'  <meta name="author" content="Mosiken LLC" />\n'
        f"  {ld_scripts}\n"
        f"  {init_script}"
    )

    html = re.sub(
        r"  <title>.*?</script>",
        lambda _m: new_head_block,
        html,
        count=1,
        flags=re.S,
    )

    if norm_lang == "en":
        html = html.replace(
            'id="hero-sub">在一个中立、零畸变的统一平台上运行全部 AI 负载 — 原生透传 Anthropic、OpenAI 与 Gemini 协议，内置 0.1× 提示词缓存与自动容灾。</p>',
            'id="hero-sub">Run every AI workload on one neutral, zero-mutation gateway — native Anthropic, OpenAI, and Gemini pass-through with 0.1× Prompt Caching and automatic failover.</p>',
            1,
        )
        html = html.replace(
            'id="plz-title">全系前沿与生产兼容模型库</h1>',
            'id="plz-title">Full Frontier &amp; Compatible Model Catalog</h1>',
            1,
        )
        html = html.replace(
            'id="doc-title">零改代码生产接入指南</h1>',
            'id="doc-title">Zero-Code-Change Integration Guide</h1>',
            1,
        )
        html = html.replace(
            'id="st-title">网关实时服务状态</h1>',
            'id="st-title">Live Gateway Service Status</h1>',
            1,
        )

    # Inject SSR model pricing table, quickstart docs, and FAQ answers for non-JS & AI RAG crawlers
    if models:
        html = html.replace(
            '<tbody id="plaza-tbody"></tbody>',
            f'<tbody id="plaza-tbody">{_build_ssr_models_tbody(models)}</tbody>',
            1,
        )
    html = html.replace(
        '<div id="docs-snippets-container" style="display:flex;flex-direction:column;gap:18px"></div>',
        f'<div id="docs-snippets-container" style="display:flex;flex-direction:column;gap:18px">{_build_ssr_docs_html(base, norm_lang)}</div>',
        1,
    )
    html = html.replace(
        '<div id="faq-list"></div>',
        f'<div id="faq-list">{_build_ssr_faq_html(norm_lang)}</div>',
        1,
    )

    html = _activate_view_ssr(html, norm_view)
    html = _normalize_single_h1(html, norm_view)
    return html


INTEGRATION_SPECS: dict[str, dict[str, Any]] = {
    "claude-code": {
        "name": "Claude Code CLI",
        "protocol": "anthropic",
        "zh": {
            "title": "Claude Code 国内中转接入指南 (原生 /v1/messages · 0.1× Prompt Caching) — MOLIPLY",
            "h1": "Claude Code 零改代码接入 MOLIPLY 统一网关",
            "desc": "只需 2 行环境变量将 Claude Code CLI 接入 MOLIPLY：完整保留 Anthropic cache_control 0.1× 缓存折扣、Extended Thinking 与黏性会话路由，输入 Token 成本最高立省 90%。",
            "summary": "Claude Code 重度多轮对话会在每次工具调用时重复发送项目上下文。MOLIPLY 通过会话前缀指纹黏性路由锁定同一上游节点，并按官方 0.1× 费率结算缓存命中 Token，避免普通中转站缓存失效与重复扣费。",
        },
        "en": {
            "title": "Claude Code Proxy & 0.1x Prompt Caching Setup Guide — MOLIPLY",
            "h1": "Drop-In MOLIPLY Gateway Setup for Claude Code CLI",
            "desc": "Configure Claude Code CLI in 2 environment variables on MOLIPLY: native /v1/messages pass-through preserving 0.1x Prompt Caching, Extended Thinking, and prefix-sticky routing.",
            "summary": "Claude Code resends repository context on every agent turn. MOLIPLY pins multi-turn sessions to the same warm upstream node via prefix-hash stickiness and bills cache hits at 0.1x (90% off) with zero schema mutation.",
        },
        "snippet": 'export ANTHROPIC_BASE_URL="{base}"\nexport ANTHROPIC_AUTH_TOKEN="sk-moliply-YOUR_KEY"\nclaude',
    },
    "cursor": {
        "name": "Cursor IDE",
        "protocol": "openai",
        "zh": {
            "title": "Cursor 自定义 API Key 中转接入教程 (支持 Claude / GPT / DeepSeek) — MOLIPLY",
            "h1": "Cursor IDE 接入 MOLIPLY 多模型 API 中转网关",
            "desc": "在 Cursor Settings → Models 中填写 MOLIPLY Base URL 与 sk-moliply 密钥，一站式调用 Claude Sonnet、GPT 与 DeepSeek，支持按量计费永不过期与自动容灾。",
            "summary": "当 Cursor 自带高速额度耗尽或需要按实际 Token 透明结算时，可在 Cursor Override OpenAI Base URL 填入 https://moliply.com/v1，同一余额池畅行切换全部旗舰模型。",
        },
        "en": {
            "title": "Cursor IDE Custom Base URL & Multi-Model API Guide — MOLIPLY",
            "h1": "Connect Cursor IDE to MOLIPLY Multi-Model Gateway",
            "desc": "Configure Cursor Override OpenAI Base URL with MOLIPLY (https://moliply.com/v1) to unlock Claude, GPT, Gemini, and DeepSeek on one pay-as-you-go balance with 4-hop failover.",
            "summary": "Point Cursor's custom API endpoint to https://moliply.com/v1 using your sk-moliply key. Credits never expire, and 429/502 upstream spikes automatically fail over without interrupting your editor.",
        },
        "snippet": 'Base URL: {base}/v1\nAPI Key:  sk-moliply-YOUR_KEY\nModels:   claude-sonnet-5-5, gpt-6.2-sol, deepseek-v4-pro',
    },
    "cline": {
        "name": "Cline / Roo Code",
        "protocol": "anthropic",
        "zh": {
            "title": "Cline & Roo Code 接入 Anthropic 原生缓存中转配置 — MOLIPLY",
            "h1": "Cline / Roo Code 零畸变接入 MOLIPLY 网关",
            "desc": "在 VS Code Cline 或 Roo Code 中选择 Anthropic 提供商并设置自定义 Base URL 为 https://moliply.com，原生支持 Prompt Caching 0.1× 计费与 Tool Use。",
            "summary": "Cline 与 Roo Code 的长周期自动编码依赖稳定的 Tool Use 与 Prompt Caching。选择 Anthropic 协议直连 https://moliply.com，可完整保留 cache_control 与思维链字段。",
        },
        "en": {
            "title": "Cline & Roo Code Native Anthropic Caching Setup — MOLIPLY",
            "h1": "Configure Cline & Roo Code with MOLIPLY Native Anthropic Endpoint",
            "desc": "Select Anthropic provider in Cline / Roo Code and set Base URL to https://moliply.com for byte-accurate tool schemas, Extended Thinking, and 0.1x Prompt Caching.",
            "summary": "Autonomous VS Code agents like Cline and Roo Code require strict tool-call schema fidelity. Using MOLIPLY's native Anthropic endpoint avoids lossy OpenAI translation and slashes input cost by up to 90%.",
        },
        "snippet": 'API Provider: Anthropic\nUse custom base URL: {base}\nAnthropic API Key:   sk-moliply-YOUR_KEY\nEnable Prompt Caching: Checked (0.1x read rate)',
    },
    "openai-sdk": {
        "name": "OpenAI Python & TypeScript SDK",
        "protocol": "openai",
        "zh": {
            "title": "OpenAI SDK (/v1/responses & /v1/chat/completions) 接入文档 — MOLIPLY",
            "h1": "OpenAI 官方 SDK 零改代码接入 MOLIPLY",
            "desc": "仅需替换 base_url 为 https://moliply.com/v1，即可用官方 OpenAI Python / Node SDK 调用 GPT、DeepSeek、Grok、Qwen 与 Embeddings 接口。",
            "summary": "MOLIPLY 完整兼容 /v1/chat/completions、/v1/responses 与 /v1/embeddings，支持流式 SSE、JSON Schema 结构化输出与自动 include_usage 精确核算。",
        },
        "en": {
            "title": "OpenAI Python & JS SDK Drop-In Integration (/v1/responses) — MOLIPLY",
            "h1": "Zero-Code-Change OpenAI SDK Integration on MOLIPLY",
            "desc": "Swap base_url to https://moliply.com/v1 in the official OpenAI Python or TypeScript SDK to access GPT, DeepSeek, Grok, and Embeddings with multi-hop failover.",
            "summary": "MOLIPLY supports /v1/chat/completions, /v1/responses, and /v1/embeddings natively, preserving structured outputs, streaming SSE, and exact token accounting.",
        },
        "snippet": 'from openai import OpenAI\n\nclient = OpenAI(\n    base_url="{base}/v1",\n    api_key="sk-moliply-YOUR_KEY",\n)\nresp = client.chat.completions.create(\n    model="gpt-6.2-sol",\n    messages=[{"role": "user", "content": "Hello MOLIPLY"}],\n)',
    },
    "gemini-api": {
        "name": "Google Gemini Native /v1beta",
        "protocol": "gemini",
        "zh": {
            "title": "Google Gemini 原生 /v1beta 流式 API 接入指南 (2M 上下文) — MOLIPLY",
            "h1": "Google Gemini 原生 /v1beta 协议直通 MOLIPLY",
            "desc": "直接通过 /v1beta/models/{model}:streamGenerateContent 调用 Gemini 4 与 Gemini 2.5 Pro，完整保留 2M 上下文、Thinking 思考链与缓存分离计费。",
            "summary": "无需强转 OpenAI 格式，直接兼容 Google GenAI 官方 SDK 与原生 /v1beta 端点，自动从 promptTokenCount 剥离已缓存 Token，绝不重复扣费。",
        },
        "en": {
            "title": "Google Gemini Native /v1beta Streaming API Guide (2M Context) — MOLIPLY",
            "h1": "Native Google Gemini /v1beta Pass-Through on MOLIPLY",
            "desc": "Call Gemini 4 and Gemini 2.5 Pro directly via /v1beta/models/{model}:streamGenerateContent with 2M context, native thinking tokens, and disjoint cache accounting.",
            "summary": "Keep Google's native /v1beta framing untouched instead of lossy OpenAI wrappers. MOLIPLY cleanly separates cached prompt tokens so cached context is never double-billed.",
        },
        "snippet": 'curl "{base}/v1beta/models/gemini-2.5-pro:streamGenerateContent?alt=sse" \\\n  -H "x-goog-api-key: sk-moliply-YOUR_KEY" \\\n  -H "Content-Type: application/json" \\\n  -d \'{"contents":[{"parts":[{"text":"Hello Gemini on MOLIPLY"}]}]}\'',
    },
}


def build_robots_txt(base_url: str) -> str:
    base = base_url.rstrip("/")
    lines = [
        "User-agent: *",
        "Allow: /",
        "Disallow: /admin",
        "Disallow: /api/",
        "Disallow: /internal/",
        "Disallow: /workspace",
        "",
    ]
    for bot in AI_SEARCH_BOTS:
        lines.extend(
            [
                f"User-agent: {bot}",
                "Allow: /",
                "Allow: /llms.txt",
                "Allow: /llms-full.txt",
                "Allow: /v1/pricing",
                "Allow: /v1/status",
                "Disallow: /admin",
                "Disallow: /api/",
                "Disallow: /internal/",
                "Disallow: /workspace",
                "",
            ]
        )
    lines.append(f"Sitemap: {base}/sitemap.xml")
    return "\n".join(lines) + "\n"


def build_sitemap_xml(
    base_url: str,
    today_iso: str,
    model_ids: list[str] | None = None,
) -> str:
    base = base_url.rstrip("/")
    pairs: list[tuple[str, str, str, str]] = [
        ("/", "/en", "1.0", "daily"),
        ("/models", "/en/models", "0.92", "daily"),
        ("/docs", "/en/docs", "0.90", "weekly"),
        ("/status", "/en/status", "0.75", "hourly"),
    ]
    for tool_slug in INTEGRATION_SPECS:
        pairs.append((f"/integrations/{tool_slug}", f"/en/integrations/{tool_slug}", "0.86", "weekly"))
    for mid in model_ids or []:
        pairs.append((f"/models/{mid}", f"/en/models/{mid}", "0.80", "daily"))

    url_nodes: list[str] = []
    for zh_p, en_p, prio, freq in pairs:
        zh_full = f"{base}{zh_p}"
        en_full = f"{base}{en_p}"
        for loc in (zh_full, en_full):
            url_nodes.append(
                f"<url>"
                f"<loc>{escape(loc)}</loc>"
                f"<lastmod>{escape(today_iso)}</lastmod>"
                f"<changefreq>{freq}</changefreq>"
                f"<priority>{prio}</priority>"
                f'<xhtml:link rel="alternate" hreflang="zh-CN" href="{escape(zh_full)}"/>'
                f'<xhtml:link rel="alternate" hreflang="en" href="{escape(en_full)}"/>'
                f'<xhtml:link rel="alternate" hreflang="x-default" href="{escape(zh_full)}"/>'
                f"</url>"
            )
    return (
        '<?xml version="1.0" encoding="UTF-8"?>'
        '<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9" '
        'xmlns:xhtml="http://www.w3.org/1999/xhtml">'
        + "".join(url_nodes)
        + "</urlset>"
    )


def build_llms_txt(base_url: str, models: list[dict[str, Any]], *, full: bool = False) -> str:
    base = base_url.rstrip("/")
    top_models = models if full else models[:16]
    table_lines = [
        "| Model ID | Provider | Protocol | Context | Input ($/1M) | Output ($/1M) | Cache Read ($/1M, 0.1x) |",
        "| :--- | :--- | :--- | :---: | :---: | :---: | :---: |",
    ]
    for m in top_models:
        ctx = f"{int(m.get('context_length', 128000)) // 1000}K"
        table_lines.append(
            f"| `{m['model']}` | {m.get('provider', '')} | `{m.get('protocol', '')}` | {ctx} | "
            f"${float(m.get('input_per_1m', 0)):.2f} | ${float(m.get('output_per_1m', 0)):.2f} | "
            f"${float(m.get('cache_read_per_1m', 0)):.3f} |"
        )

    lines = [
        f"# MOLIPLY Unified AI API Gateway ({base})",
        "",
        "> **MOLIPLY** (operated by **Mosiken LLC**) is a neutral, zero-mutation multi-model AI API gateway providing native protocol pass-through for Anthropic Claude (`/v1/messages`), OpenAI GPT (`/v1/responses`, `/v1/chat/completions`, `/v1/embeddings`), Google Gemini (`/v1beta/models/*`), DeepSeek, Grok, Qwen, Kimi, and GLM — with **0.1× Prompt Caching**, deterministic **Sticky Session Routing**, **4-hop circuit-breaker failover**, and **Zero-Content Logging** privacy.",
        "",
        "## Core Architectural Facts",
        "- **Zero Schema Mutation (`0 ms` translation overhead)**: Native Anthropic, OpenAI, and Gemini endpoints preserve Extended Thinking blocks, tool-use schemas, and `cache_control` headers byte-for-byte.",
        "- **0.1× Prompt Caching + Prefix Sticky Routing**: Multi-turn agent workloads (Claude Code, Cursor, Cline, Roo Code) are pinned to warm upstream nodes via prefix-hash affinity; cached reads bill at **10%** of base input cost with strict disjoint token accounting.",
        "- **High-Availability Multi-Hop Failover**: Automatic pre-stream retry on HTTP `429` / `500` / `502` / `503` / `529` with `Retry-After` awareness and single-flight half-open circuit recovery.",
        "- **Hybrid BYOK (`$0` Gateway Markup)**: Store AES-256-GCM encrypted upstream API keys with optional automatic fallback to the MOLIPLY pool on rate limits.",
        "- **Billing (Credits Never Expire)**: Sign in to see available checkout methods or apply a prepaid `MOLI-...` redeem code (cross-compatible with [https://moliply.shop](https://moliply.shop)).",
        "",
        "## Canonical Endpoints & Machine-Readable Feeds",
        f"- [Gateway Landing (ZH)]({base}/) | [Gateway Landing (EN)]({base}/en)",
        f"- [Model Plaza & Pricing]({base}/models) | [English Model Plaza]({base}/en/models)",
        f"- [30-Second Quickstart Docs]({base}/docs) | [English Quickstart Docs]({base}/en/docs)",
        f"- [Live Gateway Status & TTFT]({base}/status) | [JSON Status Feed]({base}/v1/status)",
        f"- [Live JSON Per-1M Pricing API]({base}/v1/pricing)",
        f"- [Full LLMs Reference (`llms-full.txt`)]({base}/llms-full.txt)",
        "- [Sister Storefront (Subscriptions & Redeem Codes)](https://moliply.shop/llms.txt)",
        "",
        f"## Live Per-1M Token Pricing ({len(top_models)} of {len(models)} Models)",
        *table_lines,
    ]

    if full:
        lines.extend(
            [
                "",
                "## Drop-In Quickstart Configurations",
                "### 1. Claude Code CLI",
                "```bash",
                f'export ANTHROPIC_BASE_URL="{base}"',
                'export ANTHROPIC_AUTH_TOKEN="sk-moliply-YOUR_KEY"',
                "claude",
                "```",
                "### 2. Cursor / Cline / OpenAI SDK",
                "```python",
                "from openai import OpenAI",
                f'client = OpenAI(base_url="{base}/v1", api_key="sk-moliply-YOUR_KEY")',
                "```",
                "### 3. Google Gemini Native `/v1beta`",
                "```bash",
                f'curl "{base}/v1beta/models/gemini-2.5-pro:generateContent" -H "x-goog-api-key: sk-moliply-YOUR_KEY"',
                "```",
                "",
                "## Frequently Asked Questions (ZH / EN)",
                *[f"- **{q}** — {a}" for q, a in FAQS_DATA["zh"]],
                *[f"- **{q}** — {a}" for q, a in FAQS_DATA["en"]],
            ]
        )

    lines.extend(
        [
            "",
            "## Legal Entity",
            "- Operated by **Mosiken LLC**.",
            f"- Primary Domains: `{base}` (AI API Gateway) & `https://moliply.shop` (Digital Subscriptions & Fulfillment).",
            "",
        ]
    )
    return "\n".join(lines)


def _subpage_shell(
    *,
    lang: str,
    title: str,
    desc: str,
    canonical_url: str,
    zh_url: str,
    en_url: str,
    base_url: str,
    breadcrumbs: list[tuple[str, str]],
    json_lds: list[dict[str, Any]],
    body_html: str,
) -> str:
    zh = lang != "en"
    base = base_url.rstrip("/")
    ld_scripts = "\n  ".join(
        f'<script type="application/ld+json">{json.dumps(obj, ensure_ascii=False)}</script>'
        for obj in json_lds
    )
    crumb_html = " / ".join(
        f'<a href="{escape(href)}">{escape(label)}</a>' for label, href in breadcrumbs[:-1]
    ) + f' / <span>{escape(breadcrumbs[-1][0])}</span>'
    alt_lang_url = en_url if zh else zh_url
    alt_lang_label = "EN" if zh else "中文"

    return f"""<!doctype html>
<html lang="{"zh-CN" if zh else "en"}" data-theme="light">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width,initial-scale=1" />
  <title>{escape(title)}</title>
  <meta name="description" content="{escape(desc)}" />
  <meta name="robots" content="index,follow,max-snippet:-1,max-image-preview:large" />
  <link rel="canonical" href="{escape(canonical_url)}" />
  <link rel="alternate" hreflang="zh-CN" href="{escape(zh_url)}" />
  <link rel="alternate" hreflang="en" href="{escape(en_url)}" />
  <link rel="alternate" hreflang="x-default" href="{escape(zh_url)}" />
  <link rel="alternate" type="text/markdown" href="{escape(base)}/llms.txt" title="MOLIPLY LLMs Context" />
  <link rel="alternate" type="text/markdown" href="{escape(base)}/llms-full.txt" title="MOLIPLY Full Reference" />
  <meta property="og:title" content="{escape(title)}" />
  <meta property="og:description" content="{escape(desc)}" />
  <meta property="og:url" content="{escape(canonical_url)}" />
  <meta property="og:image" content="{escape(base)}/static/characters/hero-banner.webp" />
  <meta property="og:site_name" content="MOLIPLY" />
  <meta property="og:type" content="website" />
  <meta name="twitter:card" content="summary_large_image" />
  <meta name="twitter:title" content="{escape(title)}" />
  <meta name="twitter:description" content="{escape(desc)}" />
  <meta name="twitter:image" content="{escape(base)}/static/characters/hero-banner.webp" />
  <meta name="author" content="Mosiken LLC" />
  {ld_scripts}
  <style>
    :root {{ --page:#E6F4F9; --panel:#F5FCFF; --panel-2:#D8EEF7; --ink:#062338; --ink-2:#2E5670; --ink-3:#517A95; --line:#BCE0EE; --accent:#072D47; --accent-ink:#F4FBFF; --good:#059669; --font:'Outfit','PingFang SC','Noto Sans SC',system-ui,sans-serif; --mono:'JetBrains Mono',ui-monospace,Menlo,monospace; }}
    * {{ box-sizing:border-box; margin:0; padding:0; }}
    body {{ background:var(--page); color:var(--ink); font:400 15px/1.65 var(--font); }}
    a {{ color:inherit; text-decoration:none; }}
    .nav {{ max-width:1160px; margin:18px auto 0; padding:12px 22px; display:flex; align-items:center; justify-content:space-between; gap:14px; background:rgba(245,252,255,.88); border:1px solid var(--line); border-radius:999px; }}
    .brand {{ display:flex; align-items:center; gap:9px; font-weight:700; letter-spacing:.04em; }}
    .nav-links {{ display:flex; gap:16px; font-size:13.5px; color:var(--ink-2); flex-wrap:wrap; }}
    .nav-links a:hover {{ color:var(--ink); }}
    .btn {{ display:inline-flex; align-items:center; gap:6px; padding:8px 16px; border-radius:999px; background:var(--accent); color:var(--accent-ink); font-size:13px; font-weight:500; }}
    .btn-line {{ background:transparent; color:var(--ink); border:1px solid var(--line); }}
    .wrap {{ max-width:1160px; margin:0 auto; padding:28px 20px 64px; }}
    .crumb {{ font-family:var(--mono); font-size:12px; color:var(--ink-3); margin-bottom:14px; }}
    .crumb a:hover {{ color:var(--ink); text-decoration:underline; }}
    .hero {{ background:var(--panel); border:1px solid var(--line); border-radius:28px; padding:32px; margin-bottom:22px; }}
    h1 {{ font-size:clamp(26px,4vw,40px); line-height:1.18; letter-spacing:-0.02em; margin:8px 0 12px; }}
    .lead {{ font-size:16px; color:var(--ink-2); max-width:72ch; }}
    .grid-4 {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(210px,1fr)); gap:14px; margin:20px 0; }}
    .kpi {{ background:var(--panel); border:1px solid var(--line); border-radius:20px; padding:18px; }}
    .kpi span {{ font-family:var(--mono); font-size:11px; color:var(--ink-3); text-transform:uppercase; }}
    .kpi b {{ display:block; font-size:26px; margin-top:4px; font-family:var(--mono); }}
    .card {{ background:var(--panel); border:1px solid var(--line); border-radius:24px; padding:24px; margin-bottom:18px; }}
    h2 {{ font-size:20px; margin-bottom:12px; }}
    pre {{ overflow-x:auto; padding:16px; border-radius:16px; background:#041726; color:#E0F2FE; font:400 13px/1.6 var(--mono); }}
    table {{ width:100%; border-collapse:collapse; font-size:13.5px; }}
    th,td {{ text-align:left; padding:10px 12px; border-bottom:1px solid var(--line); }}
    th {{ font-family:var(--mono); font-size:11.5px; color:var(--ink-3); }}
    .mono {{ font-family:var(--mono); }}
    .pill {{ display:inline-block; padding:3px 10px; border-radius:999px; background:var(--panel-2); border:1px solid var(--line); font-family:var(--mono); font-size:11.5px; color:var(--ink-2); margin-right:6px; }}
    .ft {{ max-width:1160px; margin:24px auto 40px; padding:18px 22px; border-top:1px solid var(--line); display:flex; justify-content:space-between; flex-wrap:wrap; gap:12px; font-family:var(--mono); font-size:11.5px; color:var(--ink-3); }}
  </style>
</head>
<body>
  <header class="nav">
    <a class="brand" href="{escape(base)}{'/en' if not zh else '/'}">
      <svg width="18" height="18" viewBox="0 0 24 24" fill="currentColor"><path d="M3 7.5 7.5 3h3.2L3 10.7V7.5zm0 6.2L13.7 3h3.2L3 16.9v-3.2zM4.8 21 21 4.8V8L8 21H4.8zm6.2 0L21 11v3.2L14.2 21H11zm6.3 0L21 17.3V21h-3.7z"/></svg>
      <span>MOLIPLY</span>
    </a>
    <nav class="nav-links">
      <a href="{escape(base)}{'/en/models' if not zh else '/models'}">{'模型广场' if zh else 'Model Plaza'}</a>
      <a href="{escape(base)}{'/en/docs' if not zh else '/docs'}">{'接入文档' if zh else 'Docs'}</a>
      <a href="{escape(base)}{'/en/integrations/claude-code' if not zh else '/integrations/claude-code'}">Claude Code</a>
      <a href="{escape(base)}{'/en/status' if not zh else '/status'}">{'服务状态' if zh else 'Status'}</a>
      <a href="https://moliply.shop" target="_blank" rel="noopener">{'数字商城' if zh else 'Storefront'}</a>
    </nav>
    <div style="display:flex;gap:8px">
      <a class="btn btn-line" href="{escape(alt_lang_url)}">{alt_lang_label}</a>
      <a class="btn" href="{escape(base)}/workspace">{'控制台' if zh else 'Workspace'} →</a>
    </div>
  </header>
  <main class="wrap">
    <div class="crumb">{crumb_html}</div>
    {body_html}
  </main>
  <footer class="ft">
    <span>© 2026 MOSIKEN LLC · MOLIPLY ZERO-CONTENT LOGGING AI GATEWAY</span>
    <span><a href="{escape(base)}/llms.txt">llms.txt</a> · <a href="{escape(base)}/v1/pricing">pricing.json</a> · <a href="https://moliply.shop">moliply.shop</a></span>
  </footer>
</body>
</html>"""


def render_model_detail_html(
    model: dict[str, Any],
    status_entry: dict[str, Any] | None,
    all_models: list[dict[str, Any]],
    *,
    lang: str = "zh",
    base_url: str = "https://moliply.com",
) -> str:
    zh = lang != "en"
    base = base_url.rstrip("/")
    mid = str(model["model"])
    provider = str(model.get("provider", ""))
    protocol = str(model.get("protocol", "openai"))
    ctx_k = f"{int(model.get('context_length', 128000)) // 1000}K"
    inp = float(model.get("input_per_1m", 0))
    out = float(model.get("output_per_1m", 0))
    cwrite = float(model.get("cache_write_per_1m", 0))
    cread = float(model.get("cache_read_per_1m", 0))

    # 10M tokens/month estimate (8M input, 2M output): 0% cache vs 80% cache hit
    cost_no_cache = 8 * inp + 2 * out
    cost_80_cache = (8 * 0.2 * inp) + (8 * 0.8 * cread) + 2 * out
    avail = (
        f"{float(status_entry['availability_24h_pct']):.2f}%"
        if status_entry and status_entry.get("availability_24h_pct") is not None
        else ("待请求采样" if zh else "Ready")
    )
    ttft = (
        f"{int(status_entry['avg_ttft_ms'])} ms"
        if status_entry and status_entry.get("avg_ttft_ms")
        else "Native SSE"
    )

    if protocol == "anthropic":
        endpoint = "/v1/messages"
        snippet = (
            f'export ANTHROPIC_BASE_URL="{base}"\n'
            f'export ANTHROPIC_AUTH_TOKEN="sk-moliply-YOUR_KEY"\n\n'
            f'curl "{base}/v1/messages" \\\n'
            f'  -H "x-api-key: sk-moliply-YOUR_KEY" -H "anthropic-version: 2023-06-01" \\\n'
            f'  -H "Content-Type: application/json" \\\n'
            f'  -d \'{{"model":"{mid}","max_tokens":1024,"messages":[{{"role":"user","content":"Hello"}}]}}\''
        )
    elif protocol == "gemini":
        endpoint = f"/v1beta/models/{mid}:streamGenerateContent"
        snippet = (
            f'curl "{base}/v1beta/models/{mid}:streamGenerateContent?alt=sse" \\\n'
            f'  -H "x-goog-api-key: sk-moliply-YOUR_KEY" -H "Content-Type: application/json" \\\n'
            f'  -d \'{{"contents":[{{"parts":[{{"text":"Hello"}}]}}]}}\''
        )
    else:
        endpoint = "/v1/chat/completions"
        snippet = (
            f'from openai import OpenAI\n\nclient = OpenAI(base_url="{base}/v1", api_key="sk-moliply-YOUR_KEY")\n'
            f'resp = client.chat.completions.create(model="{mid}", messages=[{{"role": "user", "content": "Hello"}}])'
        )

    zh_url = f"{base}/models/{mid}"
    en_url = f"{base}/en/models/{mid}"
    canonical = en_url if not zh else zh_url
    title = (
        f"{mid} API 价格与实时状态（输入 ${inp:.2f} / 缓存 ${cread:.3f}）— MOLIPLY"
        if zh
        else f"{mid} API Pricing & Live TTFT (${inp:.2f}/1M · 0.1x Cache) — MOLIPLY"
    )
    desc = (
        f"MOLIPLY（Mosiken LLC）{mid} ({provider}) 原生 {endpoint} 透传接口：输入 ${inp:.2f}/1M，输出 ${out:.2f}/1M，0.1× Prompt Caching 读取 ${cread:.3f}/1M，支持 {ctx_k} 上下文与多级熔断容灾。"
        if zh
        else f"Native {endpoint} pass-through for {mid} ({provider}) on MOLIPLY by Mosiken LLC: ${inp:.2f}/1M input, ${out:.2f}/1M output, ${cread:.3f}/1M 0.1x Prompt Cache read, {ctx_k} context."
    )
    summary = str(model.get("description_zh" if zh else "description") or desc)

    peers = [m for m in all_models if m["model"] != mid and m.get("provider") == provider][:4]
    peer_links = "".join(
        f'<a class="pill" href="{escape(base)}{"/en" if not zh else ""}/models/{escape(str(p["model"]))}">{escape(str(p["model"]))}</a>'
        for p in peers
    )

    body_html = f"""
    <section class="hero">
      <div class="mono" style="font-size:12px;color:var(--ink-3)">{escape(provider.upper())} · {escape(protocol.upper())} · {escape(ctx_k)} CONTEXT</div>
      <h1>{escape(mid)} {'API 接入与实时费率' if zh else 'API Pricing & Native Endpoint'}</h1>
      <p class="lead">{escape(summary)}</p>
      <div style="margin-top:16px;display:flex;gap:10px;flex-wrap:wrap">
        <a class="btn" href="{escape(base)}/workspace">{'立即获取 sk-moliply 密钥' if zh else 'Get sk-moliply Key'} →</a>
        <a class="btn btn-line" href="https://moliply.shop/products/category/digital" target="_blank" rel="noopener">{'微信 / 支付宝 / Stripe 充值算力' if zh else 'Top Up via Card / USDT'} ↗</a>
      </div>
    </section>

    <section class="grid-4">
      <div class="kpi"><span>{'输入单价 / 1M TOKENS' if zh else 'INPUT / 1M TOKENS'}</span><b>${inp:.2f}</b></div>
      <div class="kpi"><span>{'输出单价 / 1M TOKENS' if zh else 'OUTPUT / 1M TOKENS'}</span><b>${out:.2f}</b></div>
      <div class="kpi"><span>{'0.1× 缓存读取 / 1M' if zh else '0.1X CACHE READ / 1M'}</span><b style="color:var(--good)">${cread:.3f}</b></div>
      <div class="kpi"><span>{'24H 可用率 / 首字 TTFT' if zh else '24H UPTIME / AVG TTFT'}</span><b>{escape(avail)}</b><span style="display:block;margin-top:4px">{escape(ttft)}</span></div>
    </section>

    <section class="card">
      <h2>{'真实费率与 Prompt Caching 成本对比（以每月 1,000 万 Token 为例）' if zh else 'Token Pricing & 10M-Token Monthly Cache Savings'}</h2>
      <table>
        <thead><tr><th>{'计费维度' if zh else 'Billing Dimension'}</th><th>{'单价 / 数值' if zh else 'Rate / Value'}</th><th>{'说明' if zh else 'Notes'}</th></tr></thead>
        <tbody>
          <tr><td>{'原生协议端点' if zh else 'Native Endpoint'}</td><td class="mono">{escape(endpoint)}</td><td>{'字节级零畸变透传，不改写思考链与工具参数' if zh else 'Byte-accurate pass-through with zero schema mutation'}</td></tr>
          <tr><td>{'缓存写入 (Cache Write)' if zh else 'Cache Write'}</td><td class="mono">${cwrite:.3f} / 1M</td><td>{'支持 5 分钟与 1 小时 TTL 提示词缓存写入' if zh else 'Supports 5m & 1h ephemeral cache creation'}</td></tr>
          <tr><td>{'无缓存月度成本 (8M 入 / 2M 出)' if zh else 'Uncached 10M/mo (8M in / 2M out)'}</td><td class="mono">${cost_no_cache:.2f}</td><td>{'标准按量基准' if zh else 'Standard uncached baseline'}</td></tr>
          <tr><td>{'80% 缓存命中月度成本' if zh else 'With 80% Cache Hit Rate'}</td><td class="mono" style="color:var(--good)">${cost_80_cache:.2f}</td><td>{'开启黏性会话路由后典型 Agent 实测成本' if zh else 'Typical multi-turn Claude Code / Cursor agent spend'}</td></tr>
        </tbody>
      </table>
    </section>

    <section class="card">
      <h2>{'快速接入代码示例' if zh else 'Drop-In Code Snippet'}</h2>
      <pre><code>{escape(snippet)}</code></pre>
    </section>

    {f'<section class="card"><h2>{"同厂商更多模型" if zh else "More Models from " + escape(provider)}</h2><div>{peer_links}</div></section>' if peer_links else ''}
    """

    json_lds = [
        {
            "@context": "https://schema.org",
            "@type": "WebAPI",
            "name": f"MOLIPLY {mid} API",
            "description": desc,
            "documentation": f"{base}/docs",
            "provider": {"@type": "Organization", "name": "MOLIPLY", "legalName": "Mosiken LLC"},
        },
        {
            "@context": "https://schema.org",
            "@type": "BreadcrumbList",
            "itemListElement": [
                {"@type": "ListItem", "position": 1, "name": "MOLIPLY", "item": f"{base}{'/en' if not zh else '/'}"},
                {"@type": "ListItem", "position": 2, "name": "Models" if not zh else "模型广场", "item": f"{base}{'/en/models' if not zh else '/models'}"},
                {"@type": "ListItem", "position": 3, "name": mid, "item": canonical},
            ],
        },
    ]

    return _subpage_shell(
        lang=lang,
        title=title,
        desc=desc,
        canonical_url=canonical,
        zh_url=zh_url,
        en_url=en_url,
        base_url=base,
        breadcrumbs=[("MOLIPLY", f"{base}{'/en' if not zh else '/'}"), ("Models" if not zh else "模型广场", f"{base}{'/en/models' if not zh else '/models'}"), (mid, canonical)],
        json_lds=json_lds,
        body_html=body_html,
    )


def render_integration_html(
    tool_slug: str,
    models: list[dict[str, Any]],
    *,
    lang: str = "zh",
    base_url: str = "https://moliply.com",
) -> str:
    spec = INTEGRATION_SPECS[tool_slug]
    zh = lang != "en"
    base = base_url.rstrip("/")
    loc = spec["zh" if zh else "en"]
    zh_url = f"{base}/integrations/{tool_slug}"
    en_url = f"{base}/en/integrations/{tool_slug}"
    canonical = en_url if not zh else zh_url

    proto = spec["protocol"]
    matched = [m for m in models if m.get("protocol") == proto][:6]
    rows = "".join(
        f'<tr><td class="mono"><a href="{escape(base)}{"/en" if not zh else ""}/models/{escape(str(m["model"]))}">{escape(str(m["model"]))}</a></td>'
        f'<td class="mono">${float(m.get("input_per_1m", 0)):.2f}</td>'
        f'<td class="mono">${float(m.get("output_per_1m", 0)):.2f}</td>'
        f'<td class="mono" style="color:var(--good)">${float(m.get("cache_read_per_1m", 0)):.3f}</td></tr>'
        for m in matched
    )
    snippet = spec["snippet"].format(base=base)

    body_html = f"""
    <section class="hero">
      <div class="mono" style="font-size:12px;color:var(--ink-3)">INTEGRATION GUIDE · {escape(spec['name'].upper())}</div>
      <h1>{escape(loc['h1'])}</h1>
      <p class="lead">{escape(loc['summary'])}</p>
      <div style="margin-top:16px;display:flex;gap:10px;flex-wrap:wrap">
        <a class="btn" href="{escape(base)}/workspace">{'签发 sk-moliply 密钥' if zh else 'Create API Key'} →</a>
        <a class="btn btn-line" href="{escape(base)}{'/en/docs' if not zh else '/docs'}">{'查看完整接入文档' if zh else 'Full Quickstart Docs'}</a>
      </div>
    </section>

    <section class="card">
      <h2>{'复制下方配置即可生效' if zh else 'Drop-In Configuration'}</h2>
      <pre><code>{escape(snippet)}</code></pre>
    </section>

    <section class="card">
      <h2>{'推荐配合使用的原生模型与 0.1× 缓存单价' if zh else 'Recommended Models & 0.1x Cache Rates'}</h2>
      <table>
        <thead><tr><th>Model ID</th><th>Input / 1M</th><th>Output / 1M</th><th>0.1× Cache Read</th></tr></thead>
        <tbody>{rows}</tbody>
      </table>
    </section>
    """

    json_lds = [
        {
            "@context": "https://schema.org",
            "@type": "HowTo",
            "name": loc["h1"],
            "description": loc["desc"],
            "step": [
                {"@type": "HowToStep", "position": 1, "name": "Create MOLIPLY API Key", "text": f"Sign in at {base}/workspace to mint an sk-moliply-... key."},
                {"@type": "HowToStep", "position": 2, "name": "Set Base URL", "text": f"Configure {spec['name']} to point to {base}."},
            ],
        },
        {
            "@context": "https://schema.org",
            "@type": "BreadcrumbList",
            "itemListElement": [
                {"@type": "ListItem", "position": 1, "name": "MOLIPLY", "item": f"{base}{'/en' if not zh else '/'}"},
                {"@type": "ListItem", "position": 2, "name": "Docs" if not zh else "接入文档", "item": f"{base}{'/en/docs' if not zh else '/docs'}"},
                {"@type": "ListItem", "position": 3, "name": spec["name"], "item": canonical},
            ],
        },
    ]

    return _subpage_shell(
        lang=lang,
        title=loc["title"],
        desc=loc["desc"],
        canonical_url=canonical,
        zh_url=zh_url,
        en_url=en_url,
        base_url=base,
        breadcrumbs=[("MOLIPLY", f"{base}{'/en' if not zh else '/'}"), ("Docs" if not zh else "接入文档", f"{base}{'/en/docs' if not zh else '/docs'}"), (spec["name"], canonical)],
        json_lds=json_lds,
        body_html=body_html,
    )

