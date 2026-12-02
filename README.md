# MOLIPLY.COM — Production Multi-Model AI API Gateway & Workspace

Independent, zero-mutation commercial AI API gateway (`https://moliply.com` / `https://api.moliply.com`) built with FastAPI, SQLAlchemy 2.0, Redis/Lua distributed state, and a bilingual Shallow-Water Editorial customer workspace.

## Core Production Capabilities
- **Native Zero-Mutation Pass-Through**:
  - **Anthropic** (`/v1/messages`, `/v1/messages/count_tokens`) — preserves Prompt Caching (`0.1×` read / `1.25×` 5m write / `2.0×` 1h write), Extended Thinking, and Tool Use.
  - **OpenAI** (`/v1/chat/completions`, `/v1/responses`, `/v1/embeddings`, `/v1/models`) — auto-injects `stream_options.include_usage=true` and normalizes disjoint cached tokens.
  - **Google Gemini** (`/v1beta/models/*`, `GET /v1beta/models`) — native streaming and thoughts token accounting.
- **High-Availability Sticky Routing & Pool Isolation**:
  - 4 built-in isolation tiers (`default`, `official-high-stability`, `budget-pool`, `enterprise`), prefix-hash session affinity (`session_fp`), single-flight Half-Open circuit breaker, and active background health patrol.
- **100% Real-Data Customer Workspace (`/workspace`, `/models`, `/docs`, `/status`)**:
  - Email + OAuth2 + Turnstile anti-abuse auth, API key issuance, lossless secret rotation, sub-key quota splitting/transfers, per-key RPM/TPM & model whitelists, AES-256-GCM Customer BYOK (`$0` gateway fee + pool fallback), CSV ledger export, and 3-protocol SSE Streaming Playground.
- **5-Rail Commercial Billing + Instant Redeem Codes**:
  - Signed Stripe Checkout (USD), signed Epay WeChat/Alipay (CNY), USDT wallet checkout, **Prepaid Redeem & Campaign Codes (`MOLI-XXXX-...`)**, and `moliply.shop` internal bridge (`/internal/*`).
- **Executive Admin Cockpit (`/admin`)**:
  - 1-click upstream provider templates, `model_map` remapping, order confirmation, batch redeem-code generator, new-user trial bonus toggle, user group assignment, live model pricing overrides, daily financial reconciliation, and production readiness diagnostics.

## Quick Start (Local Development)
```bash
python -m venv .venv
.venv/Scripts/activate  # Linux/macOS: source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8090
```

## Production Launch (`moliply.com`)
```bash
# 1. Generate .env with fresh 256-bit cryptographic secrets & strong admin password:
python3 scripts/preflight_check.py --init-env

# 2. Edit .env to set PUBLIC_BASE_URL (and optional Stripe / Epay / OAuth / S3 keys)
# 3. Build and launch Redis + Gateway containers (persisted in Docker /data volume):
docker compose up -d --build

# 4. Verify readiness:
docker exec moliply-relay-relay-1 python scripts/preflight_check.py
```
Then add `deploy/Caddyfile.snippet` to `/opt/caddy/sites-enabled/40-moliply-relay.caddy` and reload Caddy.
