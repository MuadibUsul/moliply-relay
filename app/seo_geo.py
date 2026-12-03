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
            "支持微信支付、支付宝、Stripe 国际银行卡（USD）、USDT 加密货币以及 MOLI 预付卡密即时兑换；按实际消耗 Token 扣费，账户余额永不过期，并可在 moliply.shop 与 moliply.com 间免密互通。",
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
            "You can top up via Stripe Card / Apple Pay (USD), USDT, WeChat Pay, Alipay, or prepaid MOLI redeem codes. Pay-as-you-go credits never expire and work across every frontier model in one unified balance.",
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
            "desc": "Mosiken LLC 旗下零畸变多模型 AI API 统一网关：原生直通 Anthropic /v1/messages、OpenAI 与 Gemini /v1beta，支持 0.1× Prompt Caching、黏性会话路由、4 跳熔断容灾与微信/支付宝/Stripe/USDT 即时充值。",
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
            "sameAs": ["https://moliply.shop"],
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


def build_sitemap_xml(base_url: str, today_iso: str) -> str:
    base = base_url.rstrip("/")
    pairs = [
        ("/", "/en", "1.0", "daily"),
        ("/models", "/en/models", "0.92", "daily"),
        ("/docs", "/en/docs", "0.90", "weekly"),
        ("/status", "/en/status", "0.75", "hourly"),
    ]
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
        "- **5 Instant Billing Rails (Credits Never Expire)**: WeChat Pay, Alipay, Stripe Card / Apple Pay (USD), USDT, and prepaid `MOLI-...` redeem codes (cross-compatible with [https://moliply.shop](https://moliply.shop)).",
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
