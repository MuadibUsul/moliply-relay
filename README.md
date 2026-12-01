# MOLIPLY.COM — Standalone AI Model Routing & Transparent Relay Platform

Independent, zero-mutation AI API gateway (`https://moliply.com` / `https://api.moliply.com`) designed in the **Illoca Architectural Blueprint × AI Gijinka** visual language.

## Architecture
- **Native Zero-Mutation Pass-Through**:
  - Anthropic (`/v1/messages`, `/v1/messages/count_tokens`) — preserves Prompt Caching (0.1x read / 1.25x write), Extended Thinking, Tool Use.
  - OpenAI (`/v1/chat/completions`, `/v1/responses`, `/v1/embeddings`, `/v1/models`).
  - Google Gemini (`/v1beta/models/*`).
- **Dual-Mode Upstream Pool**: Commercial API Keys (`api_key`), OAuth Subscription Reverse-Proxy (`oauth_token` with single-flight refresh lock & `AUTH_EXPIRED` alerts), and CCE Pool Bridge (`cce_pool`), each with isolated sticky egress proxy, `max_concurrency`, `rpm_limit`, sticky session affinity, and 3-failure circuit breaker.
- **Customer Portal (`https://moliply.com/`)**: Email Register/Login, Google & GitHub OAuth2, Models Directory with AI Gijinka portraits & interactive Cost Calculator, Streaming SSE Playground, Self-Service Sub-Key Split & Instant Revoke, Zero-Content Activity Ledger, and built-in Admin Console.
- **Storefront Bridge (`/internal/keys/*`)**: Clean internal API authenticated by `RELAY_INTERNAL_SECRET` so `moliply.shop` can auto-mint API keys on order payment and revoke them on refund.

## Quick Start (Local)
```bash
python -m venv .venv
.venv/Scripts/activate  # or source .venv/bin/activate
pip install -r requirements.txt
uvicorn app.main:app --reload --port 8090
```

## Production Deploy (`moliply.com`)
```bash
cp .env.example .env
# Edit .env with POSTGRES_PASSWORD, MASTER_AES_KEY, ADMIN_PASSWORD, RELAY_INTERNAL_SECRET
docker compose up -d --build
```
Then append `deploy/Caddyfile.snippet` to `/opt/caddy/sites-enabled/40-moliply-relay.caddy` and reload Caddy.
