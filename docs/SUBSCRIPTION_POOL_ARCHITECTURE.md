# 订阅额度号池（Codex / Claude Code / Antigravity）工程方案

状态：待实施
基线：`cb4310a`
目标环境：`moliply.com` 生产（`/opt/moliply-relay`，compose project `moliply-relay`）

## 1. 目标与非目标

### 目标

把 ChatGPT(Codex)、Claude(Claude Code)、Google(Antigravity / Code Assist) 三类**订阅计划额度**做成可规模化运营的号池，作为一个隔离分组卖给用户，用户只用标准 API 协议调用，不感知上游是订阅号。

1. 一个渠道承载 N 个账号，加号 = 插入一行，不加渠道、不需要人点。
2. 单账号额度打满时**在池内瞬时换号**，调用方不看到 429（除非整池耗尽）。
3. 每个账号绑定固定住宅出口 IP，绑定后永不变（登录、刷新、推理同一 IP）。
4. 每账号并发 1、按计划额度窗口调度，避免触发风控。
5. 空闲账号有保温流量（养号），保持登录态与额度活性。
6. 全链路可观测：账号水位、窗口余量、IP 占用、封号率、单号 P&L。
7. 对调用方无痕：协议桥接、缓存标记、会话粘性全部保留。

### 非目标

- 不改 `api_key` 商业直连通道的既有行为。
- 不做账号自动注册（外部采购 refresh token 导入）。
- 不做 Web 登录自动化（复用现有 OAuth 绑定 + 批量导入）。
- 不动计费口径：对外仍按 token 计费，上游成本改由订阅摊销提供。

## 2. 现状审计

### 已具备

| 能力 | 位置 | 说明 |
| --- | --- | --- |
| 多账号租约/权重/并发槽 | `app/engine/account_pool.py:129-225` | 粘性优先 + 加权选择 + Redis 槽位，已可用于通道内换号 |
| 账号状态机 | `account_pool.py:234-291` | ACTIVE/COOLDOWN/REFRESHING/BANNED/DISABLED，封号告警 |
| 按账号独立出口 | `account_pool.py:74-95`、`adapters.get_upstream_client` | 每个账号一个 `proxy_key` 对应独立 httpx 连接池 |
| 代理节点表 1:N | `models.py:288-300`、`admin_routes.py:1943-1988` | `RelayPoolProxy.max_accounts` 容量、ACTIVE 状态 |
| 自动分配代理 | `admin_routes.py:2007-2021` | 按占用升序挑选未满节点 |
| 池内 429/超时换号 | `main.py:760-1003` | `max_pool_tries=3`，失败即摘号并重试 |
| 订阅 OAuth 绑定与批量导入 | `subscription_routes.py:924-990` | refresh token 批量校验、同账号原地更新 |
| 三协议桥接与无痕改写 | `adapters.py:145-207, 370-391` | Claude 身份块、Code Assist 信封、chat→responses |
| 会话粘性命名空间 | `router.py:345-355` | `<provider>-plan:<fp>`，避免多会话压一个号 |
| 主动巡检/令牌预刷新 | `patrol.py`、`account_pool.patrol_account_pools` | 15 分钟内到期预刷新、冷却到期探活 |

### 关键缺口

1. **订阅账号不在池里**：`resolve_channel_credential` 对 `*_subscription` 走 `_managed_record(channel)`，token 存在 `channel.credentials_enc`，一个账号一个渠道。池引擎只服务 `account_pool` 的裸 token。
2. **额度打满不换号**：`main.py:918-940` 收到计划限额后写渠道 cooldown 并 `break`，`main.py:1005` 因 `managed is not None` 直接跳出外层循环 → 调用方拿 429。README 也把这条写成了既定行为。
3. **订阅导入不走 IP 池**：`_save_manual_channel` 只在传入 `proxy_url` 时写 `proxy_url_enc`；`/{provider}/import` 只有行内 `|proxy` 才带代理，无容量申领、无占用统计、无池化。
4. **池刷新器不认识订阅协议**：`refresh_pool_account_token` 只发 `grant_type/refresh_token` 裸表单，缺 Claude 的 `client_id`、Gemini 的 `client_secret`、ChatGPT 的 `resource` 与 `client_secret_basic` 分支。
5. **`remaining_quota` 是静态整数**：全仓无递减，选择权重恒定；没有 5 小时/周窗口概念。
6. **无保温流量**：patrol 只打 `/v1/models` 或 `loadCodeAssist`，从不发推理。
7. **Antigravity 不是 Gemini CLI**：当前只按 Gemini CLI 的 client id 与 header 组请求，Antigravity 有自己的 OAuth client、UA 与 onboarding 流程。
8. **观测颗粒度不够**：池统计按渠道聚合，没有账号级窗口余量、封号率趋势、IP 健康度、单号盈亏。

## 3. 架构决策

### 3.1 决策：订阅账号升为一等池资源，渠道降为「出口」

```
                ┌───────────────────────────────┐
                │ relay_channels (subscription_pool)
                │  provider=openai|anthropic|google
                │  group_slug=<付费分组>  models=[...]
                └──────────────┬────────────────┘
                               │ 选择渠道（优先级/水位，等价于现在的渠道路由）
                ┌──────────────▼────────────────┐
                │ pool.lease(provider, channel)  │
                │  粘性账号 → 加权抽样 → 租约    │
                └──────────────┬────────────────┘
                               │
        ┌──────────────────────┼──────────────────────┐
        ▼                      ▼                      ▼
 subscription_accounts   proxy_assignment      quota_window
 (token/project/subject) (1 账号 : 1 固定 IP)   (5h/周余量, 冷却至重置)
```

理由：

- 1000 账号若仍一账号一渠道，`relay_channels` 会被挤爆，选择每次要抽样 200 行；池内选择只需 1 次渠道查询 + 有界账号抽样。
- 换号、冷却、封禁、代理全部收敛到一个服务，不再同时维护「渠道级」与「账号级」两套语义。
- 新增账号是 `INSERT`，天然满足「不加人工点击」。

**保留兼容**：`*_subscription` 单账号渠道继续可用（存量数据、老客户、临时排障）。新池渠道用 `auth_type='subscription_pool'`，不迁移存量。单账号渠道标记为遗留模式。

### 3.2 决策：池内换号代替对外 429

- 首个 4xx 且**未提交下游**（`downstream_committed=False`）时：摘当前账号 → 冷却该账号 → 选下一个账号重试，最多 3 个。
- 整池无可租账号才对外 429，并带上最短窗口重置时间作 `Retry-After`。
- 失败过的账号写入本次请求的排除集，绝不回退到同一账号。
- 换取的是「对用户无感」，代价是单次请求最长 3 倍上游时延；用 `POOL_MAX_ACCOUNT_TRIES`（默认 3）与每尝试 `first_byte_timeout` 双约束封顶。

### 3.3 决策：按封号成本分层买 IP，出口在绑定时申领并按会话钉住

不采用"全池 1:1 静态 IP"，也不采用"全池共享轮换"。按 provider 的封禁敏感度分三档，档位决定 IP 形态与占用密度：

风险要拆成两件事，它们决定不同的东西：**封禁概率**决定流量收紧程度（单 IP 号数、会话长度、并发），**封一次的经济损失**决定出口值多少钱。不能混为一谈。

| 档 | 账号 | 是否被官方允许第三方调度 | 封禁概率 | 单号损失 | 严格度 | 出口 |
| --- | --- | --- | --- | --- | --- | --- |
| A | Claude | 灰（靠 CLI 默许） | 高 | 极高 | 1 号/IP，永久会话 | 付费静态住宅 |
| B | Codex | 是（SIWC 计划用途本身开放） | 低 | 中 | 1 号/IP，24h 会话 | 轮换网关 |
| A- | Antigravity | **否**（预览期，官方明说第三方不受支持） | 高 | 极低 | 1 号/IP，24h 会话 | 轮换网关 |
| C | Gemini CLI | 灰 | 中 | 低 | 3 号/IP，6h 会话 | 轮换网关 |

Claude 与 Antigravity 风险同级但成因相反：前者是"允许但不鼓励"，后者是"根本还没被允许"。所以两者共用 A 档的严格度，但只有 Claude 值得买付费静态 IP —— 烧掉一个 Claude Max 是真金白银，烧掉一个 Antigravity 号从供给里补一个即可。

三条对所有档位生效的硬规则（增加成本几乎为零，直接压掉主要封禁诱因）：

1. **同一段对话的出口 IP 不变**。换号不换 IP 归属；IP 变更只允许发生在 `inflight == 0` 的空闲窗口。
2. **单账号并发恒为 1**，且出口 IP 去重：同一时刻两个 ACTIVE 账号不得共用同一出口 IP；碰撞即重新拨号（有界 3 次），仍碰撞则挂起并告警。
3. **区域固定**：账号记住 `region`，代理必须同区，不跨洲出口。

成本控制机制：

- **不预购 IP**：默认只在导入时按档位申领，池空即 422 提示补货，不做冗余囤积。
- **空闲回收**：账号连续 `PROXY_IDLE_RECLAIM_DAYS`（默认 21）天无请求即释放 IP 位，重新调度时再申领（可能伴随一次重登）。
- **批次晋升**：新号一律进 C/B 档跑 7 天，看封禁率与单号产出，达标才提升到 A 档静态池；用数据决定花钱，不靠预估。
- **成本感知调度**：低毛利分组优先落在 C 档账号，A 档只服务高价分组。
- **变体覆盖**：IP 档位按 `variant` 可再细化（`antigravity` 走 `A-`：A 档严格度 + C 档成本）。

申领与校验实现：

- 申领：`proxy_pool.claim(provider)` → 校验 `status=ACTIVE`、`used < max_accounts`、区域匹配 → `UPDATE relay_pool_proxies SET used=used+1 WHERE id=? AND used<max_accounts` 原子自增 → 写 `account.proxy_id`。
- 立即 `verify_egress` 探一次出口 IP 落 `account.egress_ip`；碰撞按上述规则重拨。
- 绑定、导入、令牌刷新、推理全部经 `account.proxy_id` 解出的 URL；订阅流量恒 `trust_env=False`，不吃环境代理。
- 代理不可用即账号 `COOLDOWN` 并告警，**不换 IP**（换 IP 等于换指纹）。

## 4. 数据模型（迁移 `0013_subscription_pool`）

```sql
-- 账号：与 RelayPoolAccount 分开，避免污染商业 key 池语义
CREATE TABLE relay_subscription_accounts (
    id                 INTEGER PRIMARY KEY AUTOINCREMENT,
    provider           VARCHAR(24)  NOT NULL,          -- openai | anthropic | google
    variant            VARCHAR(32)  NOT NULL DEFAULT '',-- cli | antigravity | codex
    channel_id         INTEGER NOT NULL REFERENCES relay_channels(id) ON DELETE CASCADE,
    subject            VARCHAR(128) NOT NULL,          -- 账号稳定指纹（现有 hash 规则）
    label              VARCHAR(120) NOT NULL DEFAULT '',
    plan_tier          VARCHAR(32)  NOT NULL DEFAULT '',-- free|plus|pro|max|ultra
    client_id          VARCHAR(128) NOT NULL DEFAULT '',
    access_token_enc   TEXT NOT NULL DEFAULT '',
    refresh_token_enc  TEXT NOT NULL DEFAULT '',
    token_expires_at   TIMESTAMP NULL,
    project            VARCHAR(96)  NOT NULL DEFAULT '',-- Code Assist 项目
    proxy_id           INTEGER NULL REFERENCES relay_pool_proxies(id) ON DELETE SET NULL,
    egress_ip          VARCHAR(64)  NOT NULL DEFAULT '',
    status             VARCHAR(24)  NOT NULL DEFAULT 'ACTIVE',
    weight             INTEGER NOT NULL DEFAULT 10,
    max_concurrency    INTEGER NOT NULL DEFAULT 1,
    window_kind        VARCHAR(16)  NOT NULL DEFAULT '5h',
    window_started_at  TIMESTAMP NULL,
    window_used        INTEGER NOT NULL DEFAULT 0,      -- 窗口内请求数
    window_limit       INTEGER NOT NULL DEFAULT 0,      -- 0 = 未知，靠上游反馈
    window_reset_at    TIMESTAMP NULL,
    week_used          INTEGER NOT NULL DEFAULT 0,
    week_reset_at      TIMESTAMP NULL,
    consecutive_failures INTEGER NOT NULL DEFAULT 0,
    cooldown_until     TIMESTAMP NULL,
    ban_reason         VARCHAR(256) NOT NULL DEFAULT '',
    last_used_at       TIMESTAMP NULL,
    last_checked_at    TIMESTAMP NULL,
    last_warm_at       TIMESTAMP NULL,
    warm_failures       INTEGER NOT NULL DEFAULT 0,
    created_at         TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    updated_at         TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP,
    UNIQUE (provider, subject)
);
CREATE INDEX ix_sub_acct_pool ON relay_subscription_accounts (channel_id, status);
CREATE INDEX ix_sub_acct_window ON relay_subscription_accounts (window_reset_at);

-- 代理池扩列
ALTER TABLE relay_pool_proxies ADD COLUMN provider      VARCHAR(24) NOT NULL DEFAULT '';
ALTER TABLE relay_pool_proxies ADD COLUMN mode          VARCHAR(24) NOT NULL DEFAULT 'rotating_gateway';
ALTER TABLE relay_pool_proxies ADD COLUMN region        VARCHAR(32) NOT NULL DEFAULT '';
ALTER TABLE relay_pool_proxies ADD COLUMN used          INTEGER NOT NULL DEFAULT 0;
ALTER TABLE relay_pool_proxies ADD COLUMN session_ttl_seconds INTEGER NOT NULL DEFAULT 0;
ALTER TABLE relay_pool_proxies ADD COLUMN max_bandwidth_mbps NUMERIC(8,2) NOT NULL DEFAULT 0;
ALTER TABLE relay_pool_proxies ADD COLUMN cost_usd_month NUMERIC(10,2) NOT NULL DEFAULT 0;

-- 用量日志挂账号，支撑单号 P&L 与封号归因
ALTER TABLE relay_usage_logs ADD COLUMN subscription_account_id INTEGER NULL;
```

降级脚本同步实现 `_down_0013`（删表、删列）。

## 5. 服务层设计

新增 `app/engine/subscription_pool.py`，职责单一：

```python
@dataclass(frozen=True)
class SubscriptionLease:
    account_id: int
    provider: str
    variant: str
    secret: str
    project: str
    extra_headers: dict[str, str]
    proxy_key: str
    proxy_url: str | None
    slot_id: str
    was_sticky: bool

def lease(db, channel, *, preferred_subject="", exclude_ids=set()) -> SubscriptionLease | None
def release(lease) -> None
def mark_rate_limited(db, account_id, *, retry_after, limit_code) -> None
def mark_reauth(db, account_id, reason) -> None
def mark_egress_failed(db, account_id, reason) -> None
def note_usage(db, account_id) -> None          # 窗口计数自增 + 阈值判定
def roll_windows(db, now) -> int                # 窗口重置，供 patrol 调用
async def refresh(db, account_id) -> bool       # 按 provider 分派到具体刷新器
async def verify_egress(db, account_id) -> str  # 绑定时探测出口 IP
```

刷新分派复用现有可信实现，不重写协议细节：

| provider | 复用 | 附加 |
| --- | --- | --- |
| openai | `credentials._refresh_chatgpt_subscription` | `resource`、`client_secret_basic` 分支已在其中 |
| anthropic | `credentials._refresh_claude_subscription` | 已带 `client_id` + scope |
| google | `credentials._refresh_gemini_subscription` | `client_secret`；`variant=antigravity` 换 client id |

刷新并发控制从「按 channel_id 的 asyncio.Lock」改为「按 account_id 的 `state_store.try_acquire_lock("sub_refresh:{id}")`」，跨进程有效（现在 `_REFRESH_LOCKS` 只在本进程内）。

### 5.1 选择算法

```
1. 解析粘性 subject（sticky 值存 `sub:<id>`）
2. 粘性号 ACTIVE 且窗口未耗尽 → CAS 抢并发槽 → 命中
3. 否则对 ACTIVE 且有窗口余量的候选做有界抽样（SELECTION_CANDIDATE_LIMIT）
   权重 = weight × remaining_window_ratio / (inflight + 1) × plan_tier_weight
4. 逐个 CAS 抢槽，抢不到跳过（不重查 DB）
5. 全空 → 返回 None
```

槽位键 `sub_acct:{id}`，租期 330s 与请求生命周期一致。

### 5.2 状态机

```
ACTIVE ──429(limit)──> COOLDOWN(至窗口重置/Retry-After)
ACTIVE ──401/刷新拒绝──> REAUTH
ACTIVE ──代理异常──> COOLDOWN(120s) + 告警
COOLDOWN ──到期──> 探活 ──通过──> ACTIVE
REAUTH ──重新授权/重导入──> ACTIVE（同 subject 原地更新）
REAUTH ──连续 3 次刷新均被拒──> BANNED（告警，人工处理）
```

窗口重置时清零 `window_used`、`week_used` 并按 `window_limit` 重算余量。

### 5.3 错误映射（上游 → 池动作）

| 上游 | 判定 | 动作 | 对调用方 |
| --- | --- | --- | --- |
| 429 + `subscription_usage_limit_exceeded` / `chatpass_v2_*` | 计划额度 | 账号 COOLDOWN 至 reset，换号 | 无感 |
| 429 无码 | 瞬时限流 | COOLDOWN 60s，换号 | 无感 |
| 401 + refresh 成功 | token 过期 | 新 token 重发同号 | 无感 |
| 401 + refresh 被拒 | 授权失效 | REAUTH，换号 | 无感 |
| 403 + `user_not_eligible` | 号失效 | BANNED，换号 | 无感 |
| 5xx / 超时（未提交） | 上游故障 | COOLDOWN 120s，换号 | 无感 |
| 全部失败 | — | — | 429/503 + 最短 `Retry-After` |

流式请求只有在首个可见帧前允许换号；提交后中断按现有 `stream_abort_estimated` 结算。

## 6. 分发改造（`app/main.py`）

把现在分裂的 `managed` 与 `account_pool` 两条分支合成一条：

1. `subscription_accounts.provider_for_request` 增加 `subscription_pool` 解析：命中池渠道时 `managed` 只用于确定**协议形状**（body 改写、URL、header 组），凭证不再从 channel 解。
2. `picked` 后：`lease = subscription_pool.lease(...)`；`cred` 由 `lease` 构造。
   - 供应商私有 header（`chatgpt-account-id`、`originator`、`OpenAI-Beta`、`anthropic-beta`、`x-goog-api-client`、Antigravity UA）写进 `lease.extra_headers`，走现有 `cred.extra_headers` 合并点。
   - Gemini 信封的 `project` 取自 `lease.project`（现取自 `ch`，需下移）。
3. 4xx 分支：调 `mark_*` 后置 `pool_retry_next` 继续尝试，而不是 `break` 外层；`tried_accounts` 累积排除。
4. 成功路径写 `x-moliply-subscription-account`（内部可查，对外无感），并 `note_usage`。
5. 释放：`_finish_stream` 与同步 `finally` 里 `release(lease)`，与现有 `release_pool_account` 同点位。

改造点清单（按行号）：

| 位置 | 改动 |
| --- | --- |
| `main.py:522-532` | 识别 `subscription_pool`，`managed` 仅表形状 |
| `main.py:626-630` | Claude 身份块改为对所有 anthropic 计划流量生效（含池） |
| `main.py:745-813` | 粘性读取改读 subject；`lease` 取代 `resolve_channel_credential` |
| `main.py:815-846` | URL/header/客户端池键改由 `lease` 提供 |
| `main.py:918-1003` | 4xx/5xx 全部走「摘号 + 换号 + 计数」，移除 `managed` 提前跳出 |
| `main.py:1180-1325` | 释放与结算挂 `lease`，用量日志写 `subscription_account_id` |

## 7. 保温（养号）

`app/engine/warming.py`，挂在 patrol 循环内独立节流：

- 每账号每 `WARM_INTERVAL_SECONDS`（默认 6h，随机抖动 ±20%）发一次最小推理：`max_tokens=1` 的 `"ping"`，走该账号自己的代理。
- 选号偏好：`plan_tier` 高、`last_warm_at` 很早、`warm_failures` 低；每轮并发受限（默认 5）。
- 失败计数进入 `warm_failures`，连续 3 次仍能推理成功则复位；401 走正常刷新链。
- 只在账号非 ACTIVE-繁忙（inflight=0）时发送，避免抢占客户请求并发。
- 每轮结果落 `RelayWarmLog`（新表，可选 TTL 清理），供「养号成功率」看板。

## 8. 管理面

### API

| 方法 | 路径 | 用途 |
| --- | --- | --- |
| GET | `/admin/relay/subscription-pool/{provider}/accounts` | 分页列出、筛选状态、挂载率 |
| POST | `/admin/relay/subscription-pool/{provider}/import` | 批量 `refresh_token[|project][|proxy]` |
| POST | `/admin/relay/subscription-pool/{provider}/bind` | 浏览器 OAuth 绑定（现有流程改为写池） |
| PATCH | `/admin/relay/subscription-pool/accounts/{id}` | 权重/并发/代理/状态 |
| POST | `/admin/relay/subscription-pool/accounts/{id}/probe` | 单号探活 |
| POST | `/admin/relay/subscription-pool/accounts/{id}/rotate` | 换绑 IP（需重登） |
| GET | `/admin/relay/proxy-pool` | 节点容量、占用、出口 IP、健康度 |
| POST | `/admin/relay/proxy-pool/bulk` | 批量导入节点（`url|region|mode|capacity`） |

### UI（`app/admin.html`）

- 「订阅号池」页签：三 provider 切换、容量条、导入抽屉、账号表（状态色块、窗口余量、出口 IP 掩码、最近养号结果）。
- 池水位卡：Active / Cooldown / REAUTH / 窗口余量中位数 / 今日封号数。
- 导入抽屉固定显示「将占用 12 个代理位，剩余 38」。
- 全部动作走现有 `api()` 封装，单页无刷新。

## 9. 计费与 P&L

- 对外：不变，按模型公开价 × 分组倍率。
- 上游成本：账号月度订阅费记入 `RelayOperatingExpense`（可选按 provider 归集），`upstream_cost_usd` 写 0，净利看板改用「订阅摊销 / 实际 token」。
- 单号 P&L 视图：`该号 token 总量 × 均价 − 摊销`，用于淘汰低产出号。
- 额度耗尽时对该用户返回的 429 仍按现有规则不扣费（预授权释放）。

## 10. 配置项（`.env`）

```
SUBSCRIPTION_POOL_ENABLED=false
POOL_MAX_ACCOUNT_TRIES=3
POOL_ACCOUNT_MAX_CONCURRENCY=1
POOL_WINDOW_DEFAULT_SECONDS=18000      # 5h
POOL_WEEK_WINDOW_SECONDS=604800
POOL_EGRESS_DEDUP=true
PROXY_IDLE_RECLAIM_DAYS=21
PROXY_POOL_MAX_ACCOUNTS_DEFAULT=1
PROXY_POOL_EGRESS_VERIFY_URL=https://api.ipify.org?format=json
WARM_ENABLED=false
WARM_INTERVAL_SECONDS=21600
WARM_CONCURRENCY=5
ANTIGRAVITY_SUBSCRIPTION_CLIENT_ID=
ANTIGRAVITY_SUBSCRIPTION_CLIENT_SECRET=
```

默认档位由 `PROVIDER_EGRESS_TIER` 表决定（`anthropic=A`、`openai=B`、`gemini=C`），可在代理节点上按 `provider` 覆盖；`PROXY_POOL_MAX_ACCOUNTS_DEFAULT` 只是兜底值，实际取档位表。

## 11. 分阶段实施

| 阶段 | 内容 | 交付物 | 预估 |
| --- | --- | --- | --- |
| P0 | 决策：IP 分层档位、provider 顺序（已定：Codex 先行 / B 档轮换） | 本文档 | 完成 |
| P1 | 迁移 0013 + 池表 + 代理池扩列 + 档位容量申领 + 出口校验 | `subscription_pool.py`、`migrations.py` | 3.5d |
| P2 | Codex 分发接入：池租约、换号、错误映射、释放 | `main.py` 补丁（先只开 openai 分支） | 3d |
| P3 | 绑定/导入走池 + 管理 API | `subscription_routes.py`、`admin_routes.py` | 2.5d |
| P4 | 保温子系统 + 窗口滚动 + 巡检接入 + 空闲 IP 回收 | `warming.py`、`patrol.py` | 2.5d |
| P5 | 管理 UI + 看板 + 告警 | `admin.html` | 3d |
| P6 | 20 号小样本跑 7 天，看封禁率再决定扩量到 200 / 1000 与静态池预算 | 灰度报告 | 2d + 观察期 |
| P7 | Claude（A 档静态）/ Antigravity（C 档）接入，复用 P1-P5 全部设施 | provider 注册 + client 配置 | 4d |

主线（P1-P5）13.5 人日；P6 是花钱闸门，先小样本再扩量。

### 验收（自动化）

- `tests/test_subscription_pool_service.py`：选择分布、粘性命中、窗口耗尽跳过、并发槽互斥、代理容量原子申领、错误映射。
- `tests/test_subscription_pool_runtime.py`：429→换号→调用方仍拿 200；401→刷新→重发；全池耗尽→429 + `Retry-After`；流式提交后不换号。
- `tests/test_subscription_pool_proxy.py`：绑定即钉 IP、刷新与推理同 IP、`trust_env=False`、socks5 缺 `socksio` 时报诊断。
- 回归：现有 197 条全绿，`test_subscription_plan_runtime.py` 与 `test_account_pool_channel.py` 不改行为。
- 灰度断言：池渠道与单账号渠道同分组并存时，互不串流。

## 12. 风险与对策

| 风险 | 对策 |
| --- | --- |
| 单号并发>1 触发风控 | 默认 1；`max_concurrency` 可按号覆盖；超并发排队而非并发打上游 |
| 轮换网关同一时刻两条会话撞到同一出口 IP | 出口 IP 去重 + 有界重拨 3 次，仍撞则挂起告警 |
| 会话中途换 IP 导致二次验证 | 出口只在 `inflight == 0` 时轮换；会话粘性 24h 内优先复用原出口 |
| 1000 号写放大锁库 | 状态写全部 `UPDATE ... WHERE id AND status` 短事务；窗口计数走 Redis INCR，定期回写 |
| 代理池枯竭 | 导入前置检查档位容量，不足直接 422 并给出缺口数；水位 <10% 告警 |
| IP 成本失控 | 分档采购、不预囤、空闲 21 天回收、新号 7 天后按封禁率晋升 |
| 计划额度政策变化 | `window_limit` 以观测值为准，未知即用上游 `Retry-After`，不硬编码额度 |
| Antigravity 与 Gemini CLI 混淆 | `variant` 维度隔离 client id 与 header，OAuth 流程分开，探活按 variant 分派 |
| 计费口径漂移 | 上游成本恒为 0，订阅摊销单列，净利报表新口径旁挂，不改旧字段语义 |
| 灰度回归 | 新 `auth_type` 与单账号渠道并行；`SUBSCRIPTION_POOL_ENABLED` 一键回退，池渠道可整组降优先级 |

## 13. 已定与待确认

已定（2026-12-06）：

1. 首个 provider：**ChatGPT / Codex**。
2. IP 策略：**严格度按封禁概率、预算按单号损失**（A=anthropic 静态 1:1、B=openai 轮换 + 24h 会话、A-=antigravity 轮换 + 24h 会话、C=gemini 共享），不预囤 IP，新号 7 天后按封禁率决定晋升。
3. 换 IP 只在账号空闲时发生，会话内绝不换出口。

待确认：

1. 代理采购渠道与预算上限（需要你给一个可接受的月度封顶，档位默认值据此定）。
2. 池分组定价与倍率：`owner-subscriptions` 目前是 0.6 / RPM 300 / 并发 40 的占位值。
3. 是否允许「一个账号同时服务多名客户」（现设计允许，靠会话粘性隔开；若要独占需引入账号租给用户的模型）。
4. A 档静态池的上线时间点：是等 Codex 小样本数据出来再决定，还是先按 Claude 号预算直接采购。
