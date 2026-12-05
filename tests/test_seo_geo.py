"""SEO & GEO (Generative Engine Optimization) verification suite for moliply.com."""

from __future__ import annotations

import re

from fastapi.testclient import TestClient

from app.main import app


def test_per_route_unique_meta_canonicals_single_h1_and_ssr_content() -> None:
    with TestClient(app) as client:
        routes = ["/", "/models", "/docs", "/status"]
        titles: set[str] = set()
        canonicals: set[str] = set()

        for path in routes:
            r = client.get(path)
            assert r.status_code == 200
            assert "max-age=60" in r.headers.get("cache-control", "")
            html = r.text

            title_m = re.findall(r"<title>(.*?)</title>", html, re.S)
            assert len(title_m) == 1
            titles.add(title_m[0])

            canon_m = re.findall(r'<link rel="canonical" href="(.*?)"', html)
            assert len(canon_m) == 1
            assert canon_m[0].endswith(path)
            canonicals.add(canon_m[0])

            # Every public route must have exactly ONE <h1>
            h1s = re.findall(r"<h1\b[^>]*>.*?</h1>", html, re.S)
            assert len(h1s) == 1, f"{path} expected 1 <h1>, got {len(h1s)}"

            # SSR FAQ & SSR model rows must be populated in raw HTML
            assert '<div id="faq-list"></div>' not in html
            assert "Zero-Content" in html or "零内容日志" in html
            assert '<tbody id="plaza-tbody"></tbody>' not in html

        assert len(titles) == 4
        assert len(canonicals) == 4

        # /models must unhide #view-models in raw HTML
        models_html = client.get("/models").text
        assert '<section id="view-models" class="plaza-wrap">' in models_html
        assert '<main id="view-landing" class="hidden">' in models_html

        # /docs must unhide #view-docs and pre-render SDK snippets in raw HTML
        docs_html = client.get("/docs").text
        assert '<section id="view-docs" class="plaza-wrap">' in docs_html
        assert "ANTHROPIC_BASE_URL" in docs_html


def test_bilingual_en_routes_hreflang_workspace_noindex_and_llms_txt() -> None:
    with TestClient(app) as client:
        en_home = client.get("/en")
        assert en_home.status_code == 200
        assert '<html lang="en"' in en_home.text
        assert 'hreflang="zh-CN"' in en_home.text
        assert 'hreflang="en"' in en_home.text
        assert 'hreflang="x-default"' in en_home.text

        en_models = client.get("/en/models")
        assert en_models.status_code == 200
        assert "Model Plaza" in en_models.text
        assert len(re.findall(r"<h1\b[^>]*>.*?</h1>", en_models.text, re.S)) == 1

        ws = client.get("/workspace")
        assert ws.status_code == 200
        assert "noindex" in ws.headers.get("x-robots-tag", "")
        assert 'content="noindex,nofollow"' in ws.text

        sitemap = client.get("/sitemap.xml").text
        assert "/workspace" not in sitemap
        assert "/en/models" in sitemap
        assert "xhtml:link" in sitemap

        robots = client.get("/robots.txt").text
        for bot in ("OAI-SearchBot", "GPTBot", "ClaudeBot", "PerplexityBot", "Google-Extended"):
            assert f"User-agent: {bot}" in robots
        assert "Disallow: /workspace" in robots

        llms = client.get("/llms.txt")
        assert llms.status_code == 200
        assert "text/markdown" in llms.headers.get("content-type", "")
        assert "Mosiken LLC" in llms.text
        assert "| Model ID |" in llms.text

        llms_full = client.get("/llms-full.txt")
        assert llms_full.status_code == 200
        assert "ANTHROPIC_BASE_URL" in llms_full.text

        for seo_path in ("/sitemap.xml", "/robots.txt", "/llms.txt", "/llms-full.txt"):
            assert client.head(seo_path).status_code == 200


def test_programmatic_model_and_integration_pages_with_sitemap() -> None:
    with TestClient(app) as client:
        m_zh = client.get("/models/claude-sonnet-5-5")
        assert m_zh.status_code == 200
        assert "claude-sonnet-5-5" in m_zh.text
        assert "0.1" in m_zh.text
        assert len(re.findall(r"<h1\b[^>]*>.*?</h1>", m_zh.text, re.S)) == 1
        assert 'hreflang="en"' in m_zh.text

        m_en = client.get("/en/models/claude-sonnet-5-5")
        assert m_en.status_code == 200
        assert '<html lang="en"' in m_en.text
        assert "10M-Token Monthly Cache Savings" in m_en.text

        assert client.get("/models/does-not-exist-xyz").status_code == 404

        int_zh = client.get("/integrations/claude-code")
        assert int_zh.status_code == 200
        assert "ANTHROPIC_BASE_URL" in int_zh.text
        assert len(re.findall(r"<h1\b[^>]*>.*?</h1>", int_zh.text, re.S)) == 1

        int_en = client.get("/en/integrations/cursor")
        assert int_en.status_code == 200
        assert "Cursor IDE" in int_en.text

        sitemap = client.get("/sitemap.xml").text
        assert "/models/claude-sonnet-5-5" in sitemap
        assert "/en/models/claude-sonnet-5-5" in sitemap
        assert "/integrations/claude-code" in sitemap
        assert "/en/integrations/claude-code" in sitemap
