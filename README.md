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
uvicorn app.main:app --reload --port 8090 --no-access-log
```

## Production Launch (`moliply.com`)
```bash
# 1. Generate .env with fresh 256-bit cryptographic secrets & strong admin password:
python3 scripts/preflight_check.py --init-env

# 2. Edit .env to set PUBLIC_BASE_URL (and optional Stripe / Epay / OAuth / S3 keys)
# 3. Build and launch Redis + Gateway containers (persisted in Docker /data volume):
docker compose up -d --build --wait

# 4. Verify readiness:
docker exec moliply-relay-relay-1 python scripts/preflight_check.py
```
Then add `deploy/Caddyfile.snippet` to `/opt/caddy/sites-enabled/40-moliply-relay.caddy` and reload Caddy.

Before upgrading from Redis-based credit reservations, drain and stop all old relay workers, then take a database backup. The migration releases unmatched legacy holds, so start the new image after the old workers have stopped. Verify `/healthz` for process liveness and `/readyz` for the database, migration revision and configured Redis. GitHub Actions runs the test suite and checks a disposable Compose deployment. The rollout encrypts pending order deliveries and clears stored copies of keys already returned by redemption. For a pending key on an older image after rollback, use a fresh key.

Metered generation requests use a default maximum of 1,024 output tokens if the caller omits a limit. Explicit supported limits are included in the pre-authorization. Input tokens remain an estimate until the upstream sends usage, and settlement uses the actual usage reported by the provider.

## Commercial upstreams and subscription API credits

The **官方 API 号池** form in `/admin` → 上游渠道池 imports Claude, OpenAI, or Gemini project API keys. Select one provider and one relay group, then paste one key per line. The gateway checks each key against the provider's model catalog and saves the successful entries encrypted. New entries are paused unless you choose to enable them. Each entry's daily budget applies to that channel. For an inference check, enable the channel in a private test group and send a native API request using a relay key for that group.

In `/admin` → 渠道, create one channel per upstream protocol. New channels grant access to their own group by default. Configure shared access under **额外可访问的分组** or set a fallback group in the group policy. Review existing channels' sharing settings before offering an isolated plan. Within each group, use priority `10` for a primary channel and `50` for a fallback.

| Channel | Group | Configuration |
| --- | --- | --- |
| Anthropic / OpenAI direct | `official-high-stability` or `enterprise` | Use a dedicated commercial project API key and list only the models enabled on that project. |
| DeepSeek / Alibaba Model Studio | `default` or `budget-pool` | Select the provider template and enter the regional API key. Verify the model ID and API path against the provider's documentation. |
| OpenRouter | The group it backs up | Choose the OpenAI or Claude Messages template, enter an OpenRouter API key, and map each exposed model to its exact OpenRouter model ID. The Messages template handles `/v1/messages`; use a channel that supports `/v1/messages/count_tokens` for token counting. |

When mapping model IDs, configure the public price and the upstream rate in the model pricing table so the customer's rate stays consistent across failover. Use the channel cost multiplier for contracted discounts.

Eligible [Claude](https://support.claude.com/en/articles/17154008-monthly-api-credits-for-max-ultra-and-team-plans), [ChatGPT](https://help.openai.com/en/articles/20001626-api-credits-benefit-for-eligible-chatgpt-subscriptions), and [Google AI](https://developers.google.com/profile/help/benefits?hl=en) plans can grant API or cloud credits through the provider's billing program. Use the linked organization or project API key for eligible workloads and check its credit balance in the provider's billing console. For customer traffic, use API projects with terms covering the intended service.

### Approved ChatGPT subscription authorization

Set `CHATGPT_SUBSCRIPTION_CLIENT_ID` to the registered partner client with ChatGPT plan usage enabled. Set `CHATGPT_SUBSCRIPTION_TOKEN_AUTH_METHOD` to the method registered for that client, `none` or `client_secret_basic`. Set `CHATGPT_SUBSCRIPTION_CLIENT_SECRET` for the latter. Register the exact callback URL formed by `PUBLIC_BASE_URL` and `/api/v1/subscription-oauth/openai/callback`. Requests must start from the canonical public domain so the callback can receive its browser cookie. The connector uses the official web sign-in and Responses API requirements. [Website sign-in](https://developers.openai.com/siwc/website) · [Plan usage](https://developers.openai.com/siwc/token-sharing-open-source/models-and-inference)

Set `CHATGPT_SUBSCRIPTION_GROUP_SLUG` to an existing authorized relay group. The default is `owner-subscriptions`. In `/admin` → 上游渠道池 → 订阅号池, sign in with the account you want to attach. New channels are paused after binding. Use the channel list to enable them for the assigned group or disconnect an account and remove its stored tokens. Strip callback query strings from any proxy access logs.

The configured group uses ChatGPT plan authorization for native `/v1/responses` requests with an input array, `stream: true`, and `store: false`. [Supported request fields](https://developers.openai.com/siwc/token-sharing-open-source/preview-limitations)

### Pooled plan accounts (`SUBSCRIPTION_POOL_ENABLED`)

The single-account path above binds one plan account per channel. For a pool, set `SUBSCRIPTION_POOL_ENABLED=true`: one channel per provider carries every account, and a plan-quota 429 now swaps to the next account instead of reaching the caller. The whole pool has to be drained before a 429 is returned, and that 429 carries the soonest window reset as `Retry-After`. Design and rollout plan: [docs/SUBSCRIPTION_POOL_ARCHITECTURE.md](docs/SUBSCRIPTION_POOL_ARCHITECTURE.md).

Suspension probability decides how strictly traffic is shaped; the cost of losing one account decides how much the address is worth.

| Account | Third-party scheduling allowed | Tier | Egress | Accounts per address | Session |
| --- | --- | --- | --- | --- | --- |
| Claude | tolerated | A | dedicated static residential | 1 | permanent |
| Codex | yes (Sign in with ChatGPT) | B | rotating gateway | 1 (per session token) | 24h |
| Antigravity | no — preview, unsupported | A- | rotating gateway | 1 (per session token) | 24h |
| Gemini CLI | tolerated | C | rotating gateway | 3 | 6h |

Claude and Antigravity carry the same suspension risk for opposite reasons — resale is tolerated rather than sanctioned, and Antigravity is not sanctioned at all — so both get tier A strictness. Only Claude gets paid-for static addresses, because a burned Max account costs money while a burned Antigravity account is replaced from supply.

Concurrency is 1 per account by default, an address is never re-rolled mid-conversation, and two live accounts never share an address. New accounts run for a week before promotion; only a measured ban rate should justify the expensive static tier. Idle accounts release their address after `PROXY_IDLE_RECLAIM_DAYS` (default 21).

Import (`/admin` → 订阅号池) claims the egress slot automatically and reports `egress_tier_full` when the tier is exhausted, so a pool is never silently placed on the server IP. A line may carry its own proxy (`<refresh_token>|<project>|<proxy_url>`; for Gemini the middle field is the project), which becomes a dedicated static node, and may be prefixed with a variant (`antigravity@<refresh_token>|<project>`) which picks both the OAuth client and the egress tier. Re-importing the same account keeps its address. `SUBSCRIPTION_POOL_ENABLED=false` falls back to the old per-account channels, and pool channels win over legacy ones while both exist in a group.

`WARM_ENABLED=true` sends one minimal inference turn per idle account every `WARM_INTERVAL_SECONDS` so grants and addresses stay warm.

### Claude and Gemini subscription authorization

Claude and Gemini plan usage rides the vendors' own CLI OAuth clients, so no callback URL has to be registered and nothing needs partner approval. `ANTHROPIC_SUBSCRIPTION_CLIENT_ID` and `GEMINI_SUBSCRIPTION_CLIENT_ID`/`GEMINI_SUBSCRIPTION_CLIENT_SECRET` are prefilled with the published CLI values; override them only if a vendor rotates them. Each provider is confined to its own group via `ANTHROPIC_SUBSCRIPTION_GROUP_SLUG` and `GEMINI_SUBSCRIPTION_GROUP_SLUG`, both defaulting to `owner-subscriptions`.

Both flows are started from `/admin` → 上游渠道池 → 订阅号池 and hand back an authorization code instead of a callback: the Claude link ends with `code#state` and must be pasted with the `#`, the Google link shows a plain code. The gateway exchanges the code, discovers the account (and, for Gemini, its Code Assist project), then stores the tokens encrypted and leaves the new channel paused. Re-authorizing the same account updates its existing channel and keeps its budgets.

Bound channels serve native traffic for their protocol (`/v1/messages` for Claude, `generateContent`/`streamGenerateContent` for Gemini). The gateway adds the CLI identity block, the OAuth beta header, or the Code Assist envelope itself, then unwraps the upstream response so callers see the ordinary API shape. A quota response pauses only the account that answered; the caller keeps its pin and retries after the provider's `Retry-After`.

### Running a large account pool

Account pools are fingerprinted by egress IP, so every subscription channel can carry its own `proxy_url` (http, https, socks5). Requests and token refreshes both ride that proxy, and plan traffic never picks up ambient `HTTPS_PROXY` values. `httpx[socks]` is required for socks proxies; the admin diagnostics warn when `socksio` is missing.

Binding many accounts one browser at a time does not scale, so the subscription panel also accepts bulk `refresh token` imports: paste one token per line, the gateway validates each against the provider's token endpoint, resolves the account (and Code Assist project), and stores it through the same path as a browser binding. Imported accounts start paused exactly like bound ones, re-importing the same account updates it in place, and per-line failures come back as `{line, code}` without aborting the batch. For Gemini a line may be written `<refresh_token>|<project>` to skip project discovery.

### Transparency and prompt-cache affinity

A bound plan account only speaks its own protocol, but callers should not have to know that. `POST /v1/chat/completions` in a subscription group is translated to `/v1/responses`, streamed, and translated back — role chunks, tool calls, finish reasons and usage all come back in Chat Completions shape, and the stream still ends with `data: [DONE]`. Plan-unsupported fields (`temperature`, `top_p`, `user`, hosted tools, …) are dropped instead of rejected, `system` messages are folded into `instructions`, and `stream`/`store` are forced. Callers that already send `/v1/responses` are unaffected.

Cache affinity is what makes plan quota go far, so three things keep a session's prefix identical: every plan call carries a `prompt_cache_key` derived from the API key plus the session fingerprint, Claude requests mark the identity + system prefix with a `cache_control` breakpoint, and the Gemini envelope carries the session id. Managed sticky keys are namespaced per session (`<provider>-plan:<fingerprint>`), so concurrent conversations spread across accounts instead of piling onto one.

Selection samples large pools instead of pricing every account: `SELECTION_CANDIDATE_LIMIT` (default 200, `0` disables) keeps the best priority tier whole, samples the rest, and always retains the caller's pinned channel. The admin channel list is paged (`page`, `page_size`); `page_size=0` keeps the legacy full response.

For automatic card payments, set `STRIPE_SECRET_KEY` and `STRIPE_WEBHOOK_SECRET` and register `/api/v1/billing/webhook/stripe` for `checkout.session.completed` and `checkout.session.async_payment_succeeded`. To show WeChat Pay and Alipay again, set `EPAY_CHECKOUT_ENABLED=true` and configure `EPAY_URL`, `EPAY_PID`, and `EPAY_KEY`. Keep the existing Epay signing configuration to receive callbacks for earlier orders. Verify visible methods via `/api/v1/billing/methods`. Configure trial credit and redeem codes under `/admin` → 订单 & 卡密营销.

### Wise Business payments

Set `WISE_PAYMENT_LINK` to the merchant's permanent Wise Business link, `https://wise.com/pay/business/<merchant>`. The checkout link pre-fills the USD amount and order number. To use a reusable fixed-amount Wise link (`https://wise.com/pay/r/<link>`), also set `WISE_FIXED_AMOUNT_USD` to the exact charge shown on Wise. The checkout locks the amount for this method. The customer pays on Wise and enters the payment reference on the order. In `/admin` → 订单 & 卡密营销, match the order to the settled transaction in Wise and confirm the verified transaction ID and gross USD amount before Wise fees. The order then credits the customer's balance. [Wise website payment links](https://wise.com/help/articles/5qGvWQuTiX0RSSvxWvKcBC/how-to-use-your-open-link-to-get-paid-through-your-website) · [Reusable payment links](https://wise.com/help/articles/4qr3kkvIQlHNiD8BegEB4u/getting-paid-to-your-wise-business-by-payment-link)

Use the Wise review queue to find pending orders with customer references. Search by exact order number to find an older or cancelled order. Cancel orders that have no matching payment. If a cancelled order has a verified Wise payment, staff can still reconcile it with the same transaction ID and amount checks.

## Operating dashboard

The admin overview shows 7-, 30-, and 90-day windows using UTC dates. Recharge cash is based on paid top-up orders. Usage charges come from the API ledger and may include promotional credits. Estimated gross profit deducts estimated upstream spend from usage charges. Estimated net profit also deducts the operating expenses recorded for the selected period and appears after at least one expense has been recorded.
