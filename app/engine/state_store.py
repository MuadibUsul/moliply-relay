"""Distributed Redis + Lua state store with automatic in-memory fallback.

Provides unified primitives across single-process dev/test (`REDIS_URL=""`) and
multi-worker production (`REDIS_URL="redis://..."`):
  - Session stickiness (`moli:sticky:...` + channel reverse index `moli:sticky_idx:ch:...`)
  - Single-flight half-open circuit breaker probe lock (`moli:cb:probe:{ch_id}`)
  - Expiring concurrency slot leases (`moli:conc:{scope}`)
  - Multi-scope RPM & TPM rate limiters (`moli:rl:rpm:...`, `moli:rl:tpm:...`)
  - Short-window spend velocity accumulators (`moli:risk:spend:{5m|1h}:{email}:{bucket}`)
"""

from __future__ import annotations

import json
import logging
import threading
import time
from collections import OrderedDict
from decimal import Decimal
from typing import Any

from app.config import settings

logger = logging.getLogger(__name__)

_LUA_ACQUIRE_SLOT = """
local key = KEYS[1]
local now_ms = tonumber(ARGV[1])
local exp_ms = tonumber(ARGV[2])
local max_slots = tonumber(ARGV[3])
local member = ARGV[4]
redis.call('ZREMRANGEBYSCORE', key, '-inf', now_ms)
local cur = redis.call('ZCARD', key)
if cur >= max_slots then
    return 0
end
redis.call('ZADD', key, exp_ms, member)
redis.call('PEXPIRE', key, math.max(60000, exp_ms - now_ms + 5000))
return 1
"""

_LUA_RPM_BUCKET = """
local key = KEYS[1]
local cap = tonumber(ARGV[1])
local burst = tonumber(ARGV[2])
local rate = tonumber(ARGV[3])
local now_s = tonumber(ARGV[4])
local vals = redis.call('HMGET', key, 'tok', 'ts')
local tok = tonumber(vals[1])
local last = tonumber(vals[2])
if tok == nil or last == nil then
    tok = burst
    last = now_s
else
    tok = math.min(burst, tok + math.max(0.0, now_s - last) * rate)
end
if tok >= 1.0 then
    tok = tok - 1.0
    redis.call('HMSET', key, 'tok', tok, 'ts', now_s)
    redis.call('EXPIRE', key, 120)
    return {1, '0'}
end
redis.call('HMSET', key, 'tok', tok, 'ts', now_s)
redis.call('EXPIRE', key, 120)
local retry = math.max(1.0, (1.0 - tok) / rate)
return {0, tostring(retry)}
"""

_LUA_TPM_CHECK = """
local key = KEYS[1]
local add_tok = tonumber(ARGV[1])
local limit = tonumber(ARGV[2])
local cur = tonumber(redis.call('GET', key) or '0')
if (cur + add_tok) > limit and cur > 0 then
    return {0, cur}
end
local next_val = redis.call('INCRBY', key, add_tok)
if next_val == add_tok then
    redis.call('EXPIRE', key, 120)
end
if next_val > limit and cur == 0 and add_tok > limit then
    redis.call('DECRBY', key, add_tok)
    return {0, 0}
end
return {1, next_val}
"""

_LUA_RELEASE_LOCK = """
if redis.call('GET', KEYS[1]) == ARGV[1] then
    return redis.call('DEL', KEYS[1])
end
return 0
"""

_LUA_CAS_STICKY = """
local key = KEYS[1]
local idx_key = KEYS[2]
local new_val = ARGV[1]
local ttl = tonumber(ARGV[2])
local idx_ttl = tonumber(ARGV[3])
local exp_cid = ARGV[4]
local exp_cred = ARGV[5]
local cur = redis.call('GET', key)
if cur then
    local ok, obj = pcall(cjson.decode, cur)
    local cur_cid = nil
    local cur_cred = ''
    if ok and type(obj) == 'table' then
        cur_cid = tostring(obj['channel_id'] or '')
        cur_cred = tostring(obj['credential_id'] or '')
    else
        cur_cid = tostring(cur)
    end
    if cur_cid ~= exp_cid then
        return 0
    end
    if exp_cred ~= '' and cur_cred ~= '' and cur_cred ~= exp_cred then
        return 0
    end
end
redis.call('SET', key, new_val, 'EX', ttl)
redis.call('SADD', idx_key, key)
redis.call('EXPIRE', idx_key, idx_ttl)
return 1
"""


class LockStoreUnavailable(RuntimeError):
    """Redis is configured but exclusive lock ownership cannot be established."""


class StateStore:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._redis = None
        self._redis_checked_at = 0.0
        self._mem_sticky: OrderedDict[str, tuple[dict[str, Any], float]] = OrderedDict()
        self._mem_probes: dict[int, float] = {}
        self._mem_locks: dict[str, tuple[str, float]] = {}
        self._mem_watermarks: dict[int, tuple[float, dict, float]] = {}
        self._mem_telemetry: dict[int, tuple[float, float, float]] = {}  # cid -> (ewma_ttft_ms, ewma_err, exp)
        self._mem_subkey_cd: dict[int, dict[str, float]] = {}  # cid -> {cred_id: exp}
        self._mem_conc: dict[str, dict[str, float]] = {}
        self._mem_rpm: dict[str, tuple[float, float]] = {}
        self._mem_tpm: dict[str, tuple[int, float]] = {}
        self._mem_spend: dict[str, tuple[float, float]] = {}
        self._mem_kv: dict[str, tuple[str, float]] = {}
        self._mem_counters: dict[str, tuple[int, float]] = {}

    def _pfx(self, sub: str) -> str:
        return f"{settings.redis_key_prefix}:{sub}"

    def _client(self):
        url = (settings.redis_url or "").strip()
        if not url:
            return None
        if self._redis is not None:
            return self._redis
        now = time.monotonic()
        if (now - self._redis_checked_at) < 5.0:
            return None
        self._redis_checked_at = now
        try:
            import redis

            cli = redis.Redis.from_url(url, decode_responses=True, socket_timeout=1.5, socket_connect_timeout=1.5)
            cli.ping()
            self._redis = cli
            return cli
        except Exception as exc:  # noqa: BLE001
            logger.warning("Redis unavailable, falling back to in-memory state store: %s", exc)
            self._redis = None
            return None

    def reset_all(self) -> None:
        with self._lock:
            self._mem_sticky.clear()
            self._mem_probes.clear()
            self._mem_locks.clear()
            self._mem_watermarks.clear()
            self._mem_telemetry.clear()
            self._mem_subkey_cd.clear()
            self._mem_kv.clear()
            self._mem_counters.clear()
            self._mem_conc.clear()
            self._mem_rpm.clear()
            self._mem_tpm.clear()
            self._mem_spend.clear()
        r = self._client()
        if r is not None:
            try:
                keys = list(r.scan_iter(f"{settings.redis_key_prefix}:*", count=200))
                if keys:
                    r.delete(*keys)
            except Exception:  # noqa: BLE001
                pass

    # --- 1. Session Stickiness (Double-Layer Channel + Credential Pinning) ----

    @staticmethod
    def _decode_sticky_payload(raw: Any) -> dict[str, Any] | None:
        if raw is None:
            return None
        if isinstance(raw, dict):
            cid = raw.get("channel_id")
            if cid is None:
                return None
            return {
                "channel_id": int(cid),
                "credential_id": str(raw.get("credential_id") or ""),
                "account_id": str(raw.get("account_id") or ""),
            }
        text = str(raw).strip()
        if not text:
            return None
        if text.startswith("{"):
            try:
                parsed = json.loads(text)
                if isinstance(parsed, dict) and parsed.get("channel_id") is not None:
                    return {
                        "channel_id": int(parsed["channel_id"]),
                        "credential_id": str(parsed.get("credential_id") or ""),
                        "account_id": str(parsed.get("account_id") or ""),
                    }
            except (ValueError, TypeError):
                return None
        try:
            return {"channel_id": int(text), "credential_id": "", "account_id": ""}
        except ValueError:
            return None

    def _evict_mem_sticky_lru(self, now: float) -> None:
        max_entries = max(1, int(getattr(settings, "sticky_memory_max_entries", 10000) or 10000))
        while len(self._mem_sticky) > max_entries:
            self._mem_sticky.popitem(last=False)

    def sticky_key(self, group_slug: str, scope_id: str, model: str, session_fp: str) -> str:
        m = (model or "unknown").strip().lower()
        g = (group_slug or "default").strip().lower()
        return self._pfx(f"sticky:{g}:{scope_id}:{m}:{session_fp}")

    def get_and_touch_sticky_binding(self, skey: str, ttl_seconds: int) -> dict[str, Any] | None:
        ttl = max(1, int(ttl_seconds))
        r = self._client()
        if r is not None:
            try:
                pipe = r.pipeline()
                pipe.get(skey)
                pipe.expire(skey, ttl)
                val, _ = pipe.execute()
                return self._decode_sticky_payload(val)
            except Exception:  # noqa: BLE001
                pass
        now = time.monotonic()
        with self._lock:
            hit = self._mem_sticky.get(skey)
            if hit is None:
                return None
            binding, exp = hit
            if exp <= now:
                self._mem_sticky.pop(skey, None)
                return None
            self._mem_sticky[skey] = (binding, now + ttl)
            self._mem_sticky.move_to_end(skey)
            return dict(binding)

    def get_and_touch_sticky(self, skey: str, ttl_seconds: int) -> int | None:
        binding = self.get_and_touch_sticky_binding(skey, ttl_seconds)
        return int(binding["channel_id"]) if binding is not None else None

    def set_sticky(
        self,
        skey: str,
        channel_id: int,
        ttl_seconds: int,
        *,
        credential_id: str = "",
        account_id: str = "",
        expected_old_channel_id: int | None = None,
        expected_old_credential_id: str | None = None,
    ) -> bool:
        if ttl_seconds <= 0:
            return False
        ttl = max(5, int(ttl_seconds))
        payload = {
            "channel_id": int(channel_id),
            "credential_id": str(credential_id or ""),
            "account_id": str(account_id or ""),
        }
        payload_json = json.dumps(payload, separators=(",", ":"))
        r = self._client()
        if r is not None:
            try:
                idx_key = self._pfx(f"sticky_idx:ch:{channel_id}")
                idx_ttl = max(3600, ttl)
                if expected_old_channel_id is not None:
                    res = r.eval(
                        _LUA_CAS_STICKY,
                        2,
                        skey,
                        idx_key,
                        payload_json,
                        ttl,
                        idx_ttl,
                        str(int(expected_old_channel_id)),
                        str(expected_old_credential_id or ""),
                    )
                    return int(res) == 1
                pipe = r.pipeline()
                pipe.set(skey, payload_json, ex=ttl)
                pipe.sadd(idx_key, skey)
                pipe.expire(idx_key, idx_ttl)
                pipe.execute()
                return True
            except Exception:  # noqa: BLE001
                pass
        now = time.monotonic()
        with self._lock:
            if expected_old_channel_id is not None:
                existing = self._mem_sticky.get(skey)
                if existing is not None:
                    cur_binding, cur_exp = existing
                    if cur_exp > now:
                        if int(cur_binding["channel_id"]) != int(expected_old_channel_id):
                            return False
                        if (
                            expected_old_credential_id
                            and cur_binding.get("credential_id")
                            and cur_binding["credential_id"] != expected_old_credential_id
                        ):
                            return False
            self._mem_sticky[skey] = (payload, now + ttl)
            self._mem_sticky.move_to_end(skey)
            self._evict_mem_sticky_lru(now)
            return True

    def invalidate_channel_stickies(self, channel_id: int) -> int:
        removed = 0
        r = self._client()
        if r is not None:
            try:
                idx_key = self._pfx(f"sticky_idx:ch:{channel_id}")
                members = list(r.smembers(idx_key) or [])
                if members:
                    removed += int(r.delete(*members) or 0)
                r.delete(idx_key)
            except Exception:  # noqa: BLE001
                pass
        with self._lock:
            stale = [
                k for k, (binding, _) in self._mem_sticky.items()
                if int(binding.get("channel_id", -1)) == int(channel_id)
            ]
            for k in stale:
                self._mem_sticky.pop(k, None)
            removed += len(stale)
        return removed

    # --- 2. Single-Flight Half-Open Probe Lock ---------------------------------

    def try_acquire_probe(self, channel_id: int, ttl_seconds: int = 20) -> bool:
        r = self._client()
        if r is not None:
            try:
                ok = r.set(self._pfx(f"cb:probe:{channel_id}"), "1", nx=True, ex=max(5, ttl_seconds))
                return bool(ok)
            except Exception:  # noqa: BLE001
                pass
        now = time.monotonic()
        with self._lock:
            exp = self._mem_probes.get(channel_id, 0.0)
            if exp > now:
                return False
            self._mem_probes[channel_id] = now + max(5, ttl_seconds)
            return True

    def release_probe(self, channel_id: int) -> None:
        r = self._client()
        if r is not None:
            try:
                r.delete(self._pfx(f"cb:probe:{channel_id}"))
            except Exception:  # noqa: BLE001
                pass
        with self._lock:
            self._mem_probes.pop(channel_id, None)

    # --- 3. Concurrency Slot Leases --------------------------------------------

    def acquire_slot(self, scope_name: str, member_id: str, max_slots: int, lease_seconds: int = 330) -> bool:
        if max_slots <= 0:
            return True
        key = self._pfx(f"conc:{scope_name}")
        now_ms = int(time.time() * 1000)
        exp_ms = now_ms + max(5, lease_seconds) * 1000
        r = self._client()
        if r is not None:
            try:
                res = r.eval(_LUA_ACQUIRE_SLOT, 1, key, now_ms, exp_ms, int(max_slots), member_id)
                return int(res) == 1
            except Exception:  # noqa: BLE001
                pass
        mono = time.monotonic()
        with self._lock:
            bucket = self._mem_conc.setdefault(key, {})
            expired = [m for m, exp in bucket.items() if exp <= mono]
            for m in expired:
                bucket.pop(m, None)
            if len(bucket) >= max_slots and member_id not in bucket:
                return False
            bucket[member_id] = mono + max(5, lease_seconds)
            return True

    def release_slot(self, scope_name: str, member_id: str) -> None:
        key = self._pfx(f"conc:{scope_name}")
        r = self._client()
        if r is not None:
            try:
                r.zrem(key, member_id)
            except Exception:  # noqa: BLE001
                pass
        with self._lock:
            bucket = self._mem_conc.get(key)
            if bucket is not None:
                bucket.pop(member_id, None)
                if not bucket:
                    self._mem_conc.pop(key, None)

    def count_slots(self, scope_name: str) -> int:
        key = self._pfx(f"conc:{scope_name}")
        r = self._client()
        if r is not None:
            try:
                now_ms = int(time.time() * 1000)
                r.zremrangebyscore(key, "-inf", now_ms)
                return int(r.zcard(key) or 0)
            except Exception:  # noqa: BLE001
                pass
        mono = time.monotonic()
        with self._lock:
            bucket = self._mem_conc.get(key)
            if not bucket:
                return 0
            return sum(1 for exp in bucket.values() if exp > mono)

    def count_slots_batch(self, scope_names: list[str] | tuple[str, ...]) -> dict[str, int]:
        """Fetch active concurrency counts for many scopes in a single Redis pipeline."""
        names = list(dict.fromkeys(scope_names))
        if not names:
            return {}
        r = self._client()
        if r is not None:
            try:
                now_ms = int(time.time() * 1000)
                pipe = r.pipeline()
                for s in names:
                    k = self._pfx(f"conc:{s}")
                    pipe.zremrangebyscore(k, "-inf", now_ms)
                    pipe.zcard(k)
                raw_res = pipe.execute()
                return {s: int(raw_res[i * 2 + 1] or 0) for i, s in enumerate(names)}
            except Exception:  # noqa: BLE001
                pass
        mono = time.monotonic()
        out: dict[str, int] = {}
        with self._lock:
            for s in names:
                bucket = self._mem_conc.get(self._pfx(f"conc:{s}"))
                out[s] = sum(1 for exp in bucket.values() if exp > mono) if bucket else 0
        return out

    # --- 4. Multi-Scope RPM & TPM Rate Limiters --------------------------------

    def check_rpm(self, scope: str, identifier: str | int, rpm_limit: int, *, burst_ratio: float = 0.34) -> tuple[bool, float]:
        if rpm_limit <= 0:
            return True, 0.0
        cap = float(max(1, int(rpm_limit)))
        burst = max(2.0, min(cap, max(5.0, cap * burst_ratio))) if cap >= 5 else cap
        rate = cap / 60.0
        key = self._pfx(f"rl:rpm:{scope}:{identifier}")
        r = self._client()
        if r is not None:
            try:
                ok, retry_str = r.eval(_LUA_RPM_BUCKET, 1, key, cap, burst, rate, time.time())
                if int(ok) == 1:
                    return True, 0.0
                return False, round(float(retry_str), 2)
            except Exception:  # noqa: BLE001
                pass
        now = time.monotonic()
        with self._lock:
            tok, last = self._mem_rpm.get(key, (burst, now))
            tok = min(burst, tok + max(0.0, now - last) * rate)
            if tok >= 1.0:
                self._mem_rpm[key] = (tok - 1.0, now)
                return True, 0.0
            self._mem_rpm[key] = (tok, now)
            retry = max(1.0, (1.0 - tok) / rate)
            return False, round(retry, 2)

    def check_and_reserve_tpm(self, scope: str, identifier: str | int, tokens: int, tpm_limit: int) -> tuple[bool, int, float]:
        """Check 60s fixed-minute TPM bucket and add estimated tokens if within limit."""
        if tpm_limit <= 0 or tokens <= 0:
            return True, 0, 0.0
        now = time.time()
        epoch_min = int(now // 60)
        retry_sec = round(max(1.0, 60.0 - (now % 60.0)), 2)
        key = self._pfx(f"rl:tpm:{scope}:{identifier}:{epoch_min}")
        r = self._client()
        if r is not None:
            try:
                ok, cur = r.eval(_LUA_TPM_CHECK, 1, key, int(tokens), int(tpm_limit))
                return int(ok) == 1, int(cur), (0.0 if int(ok) == 1 else retry_sec)
            except Exception:  # noqa: BLE001
                pass
        mono = time.monotonic()
        with self._lock:
            cur_val, exp = self._mem_tpm.get(key, (0, mono + 70.0))
            if exp <= mono:
                cur_val = 0
            if (cur_val + tokens) > tpm_limit:
                return False, cur_val, retry_sec
            next_val = cur_val + tokens
            self._mem_tpm[key] = (next_val, mono + 70.0)
            return True, next_val, 0.0

    def adjust_tpm(self, scope: str, identifier: str | int, delta_tokens: int) -> None:
        if delta_tokens == 0:
            return
        epoch_min = int(time.time() // 60)
        key = self._pfx(f"rl:tpm:{scope}:{identifier}:{epoch_min}")
        r = self._client()
        if r is not None:
            try:
                r.incrby(key, int(delta_tokens))
                r.expire(key, 120)
                return
            except Exception:  # noqa: BLE001
                pass
        mono = time.monotonic()
        with self._lock:
            cur_val, exp = self._mem_tpm.get(key, (0, mono + 70.0))
            self._mem_tpm[key] = (max(0, cur_val + int(delta_tokens)), exp)

    # --- 5. Spend Velocity Anomaly Windows -------------------------------------

    def record_spend_velocity(self, user_scope: str, cost_usd: Decimal) -> tuple[float, float]:
        """Increment 5m and 1h rolling spend windows; return `(spend_5m_usd, spend_1h_usd)`."""
        amt = float(cost_usd)
        if amt <= 0 or not user_scope:
            return 0.0, 0.0
        now = int(time.time())
        b5 = now // 300
        b60 = now // 3600
        k5 = self._pfx(f"risk:spend5m:{user_scope}:{b5}")
        k60 = self._pfx(f"risk:spend1h:{user_scope}:{b60}")
        r = self._client()
        if r is not None:
            try:
                pipe = r.pipeline()
                pipe.incrbyfloat(k5, amt)
                pipe.expire(k5, 600)
                pipe.incrbyfloat(k60, amt)
                pipe.expire(k60, 7200)
                v5, _, v60, _ = pipe.execute()
                return float(v5), float(v60)
            except Exception:  # noqa: BLE001
                pass
        mono = time.monotonic()
        with self._lock:
            c5, e5 = self._mem_spend.get(k5, (0.0, mono + 600.0))
            if e5 <= mono:
                c5 = 0.0
            c5 += amt
            self._mem_spend[k5] = (c5, mono + 600.0)

            c60, e60 = self._mem_spend.get(k60, (0.0, mono + 7200.0))
            if e60 <= mono:
                c60 = 0.0
            c60 += amt
            self._mem_spend[k60] = (c60, mono + 7200.0)
            return c5, c60

    # --- 6. Distributed Named Locks & Rate-Limit Watermarks --------------------

    def try_acquire_lock(self, lock_name: str, owner_token: str, ttl_seconds: int = 20) -> bool:
        ttl = max(3, int(ttl_seconds))
        key = self._pfx(f"lock:{lock_name}")
        if (settings.redis_url or "").strip():
            try:
                redis_client = self._client()
                if redis_client is not None:
                    return bool(redis_client.set(key, owner_token, nx=True, ex=ttl))
            except Exception as exc:  # noqa: BLE001
                raise LockStoreUnavailable("Redis lock store unavailable") from exc
            raise LockStoreUnavailable("Redis lock store unavailable")
        now = time.monotonic()
        with self._lock:
            cur = self._mem_locks.get(key)
            if cur is not None and cur[1] > now:
                return False
            self._mem_locks[key] = (owner_token, now + ttl)
            return True

    def owns_lock(self, lock_name: str, owner_token: str) -> bool:
        key = self._pfx(f"lock:{lock_name}")
        if (settings.redis_url or "").strip():
            try:
                redis_client = self._client()
                if redis_client is not None:
                    return redis_client.get(key) == owner_token
            except Exception as exc:  # noqa: BLE001
                raise LockStoreUnavailable("Redis lock store unavailable") from exc
            raise LockStoreUnavailable("Redis lock store unavailable")
        with self._lock:
            cur = self._mem_locks.get(key)
            return cur is not None and cur[0] == owner_token and cur[1] > time.monotonic()

    def release_lock(self, lock_name: str, owner_token: str) -> None:
        key = self._pfx(f"lock:{lock_name}")
        r = self._client()
        if r is not None:
            try:
                r.eval(_LUA_RELEASE_LOCK, 1, key, owner_token)
            except Exception:  # noqa: BLE001
                pass
        with self._lock:
            cur = self._mem_locks.get(key)
            if cur is not None and cur[0] == owner_token:
                self._mem_locks.pop(key, None)

    def set_channel_watermark(
        self,
        channel_id: int,
        factor: float,
        *,
        ttl_seconds: int = 60,
        detail: dict | None = None,
    ) -> None:
        import json

        clamped = round(max(0.05, min(1.0, float(factor))), 4)
        ttl = max(5, int(ttl_seconds))
        meta = dict(detail or {})
        r = self._client()
        if r is not None:
            try:
                payload = json.dumps({"factor": clamped, "detail": meta}, separators=(",", ":"))
                r.set(self._pfx(f"wm:ch:{channel_id}"), payload, ex=ttl)
                return
            except Exception:  # noqa: BLE001
                pass
        with self._lock:
            self._mem_watermarks[int(channel_id)] = (clamped, meta, time.monotonic() + ttl)

    def get_channel_watermark(self, channel_id: int) -> tuple[float, dict]:
        import json

        r = self._client()
        if r is not None:
            try:
                raw = r.get(self._pfx(f"wm:ch:{channel_id}"))
                if not raw:
                    return 1.0, {}
                parsed = json.loads(raw)
                return float(parsed.get("factor", 1.0)), dict(parsed.get("detail") or {})
            except Exception:  # noqa: BLE001
                pass
        now = time.monotonic()
        with self._lock:
            hit = self._mem_watermarks.get(int(channel_id))
            if hit is None:
                return 1.0, {}
            factor, meta, exp = hit
            if exp <= now:
                self._mem_watermarks.pop(int(channel_id), None)
                return 1.0, {}
            return factor, dict(meta)

    def get_channel_watermarks_batch(self, channel_ids: list[int] | tuple[int, ...] | set[int]) -> dict[int, tuple[float, dict]]:
        """Read rate-limit watermarks for a candidate pool in a single Redis MGET."""
        import json

        ids = [int(cid) for cid in dict.fromkeys(channel_ids)]
        if not ids:
            return {}
        r = self._client()
        if r is not None:
            try:
                raw_vals = r.mget([self._pfx(f"wm:ch:{cid}") for cid in ids])
                out_redis: dict[int, tuple[float, dict]] = {}
                for cid, raw in zip(ids, raw_vals):
                    if not raw:
                        out_redis[cid] = (1.0, {})
                        continue
                    try:
                        parsed = json.loads(raw)
                        out_redis[cid] = (float(parsed.get("factor", 1.0)), dict(parsed.get("detail") or {}))
                    except ValueError:
                        out_redis[cid] = (1.0, {})
                return out_redis
            except Exception:  # noqa: BLE001
                pass
        now = time.monotonic()
        out_mem: dict[int, tuple[float, dict]] = {}
        with self._lock:
            for cid in ids:
                hit = self._mem_watermarks.get(cid)
                if hit is None:
                    out_mem[cid] = (1.0, {})
                elif hit[2] <= now:
                    self._mem_watermarks.pop(cid, None)
                    out_mem[cid] = (1.0, {})
                else:
                    out_mem[cid] = (hit[0], dict(hit[1]))
        return out_mem

    # --- 7. Channel EWMA Latency/Error Telemetry & Sub-Key Cooldowns ----------

    @staticmethod
    def _compute_health_score(ewma_ttft_ms: float, ewma_err: float) -> float:
        """Convert EWMA TTFT (ms) and error ratio [0..1] into a routing weight multiplier [0.15..1.0]."""
        if ewma_ttft_ms <= 1500.0:
            lat_score = 1.0
        elif ewma_ttft_ms <= 3000.0:
            lat_score = 0.80
        elif ewma_ttft_ms <= 6000.0:
            lat_score = 0.50
        elif ewma_ttft_ms <= 10000.0:
            lat_score = 0.30
        else:
            lat_score = 0.20
        err_score = max(0.15, 1.0 - min(0.85, max(0.0, ewma_err) * 1.4))
        return round(max(0.15, min(1.0, lat_score * err_score)), 4)

    def record_channel_telemetry(
        self,
        channel_id: int,
        *,
        ttft_ms: float | None = None,
        ok: bool = True,
        alpha: float = 0.25,
        ttl_seconds: int = 300,
    ) -> float:
        """Update per-channel EWMA TTFT & error rate; return updated health score [0.15..1.0]."""
        cid = int(channel_id)
        ttl = max(30, int(ttl_seconds))
        err_sample = 0.0 if ok else 1.0
        a = max(0.05, min(0.8, float(alpha)))

        prev_ttft, prev_err = 500.0, 0.0
        r = self._client()
        if r is not None:
            try:
                raw = r.get(self._pfx(f"tel:ch:{cid}"))
                if raw:
                    parsed = json.loads(raw)
                    prev_ttft = float(parsed.get("ttft", 500.0))
                    prev_err = float(parsed.get("err", 0.0))
                new_ttft = (a * max(1.0, float(ttft_ms)) + (1.0 - a) * prev_ttft) if ttft_ms and ttft_ms > 0 else prev_ttft
                new_err = a * err_sample + (1.0 - a) * prev_err
                score = self._compute_health_score(new_ttft, new_err)
                payload = json.dumps(
                    {"ttft": round(new_ttft, 1), "err": round(new_err, 4), "score": score},
                    separators=(",", ":"),
                )
                r.set(self._pfx(f"tel:ch:{cid}"), payload, ex=ttl)
                return score
            except Exception:  # noqa: BLE001
                pass

        now = time.monotonic()
        with self._lock:
            hit = self._mem_telemetry.get(cid)
            if hit is not None and hit[2] > now:
                prev_ttft, prev_err = hit[0], hit[1]
            new_ttft = (a * max(1.0, float(ttft_ms)) + (1.0 - a) * prev_ttft) if ttft_ms and ttft_ms > 0 else prev_ttft
            new_err = a * err_sample + (1.0 - a) * prev_err
            self._mem_telemetry[cid] = (new_ttft, new_err, now + ttl)
            return self._compute_health_score(new_ttft, new_err)

    def get_channel_health_scores_batch(self, channel_ids: list[int] | tuple[int, ...] | set[int]) -> dict[int, float]:
        """Fetch EWMA health scores for a candidate pool in a single Redis MGET."""
        ids = [int(cid) for cid in dict.fromkeys(channel_ids)]
        if not ids:
            return {}
        r = self._client()
        if r is not None:
            try:
                raw_vals = r.mget([self._pfx(f"tel:ch:{cid}") for cid in ids])
                out_r: dict[int, float] = {}
                for cid, raw in zip(ids, raw_vals):
                    if not raw:
                        out_r[cid] = 1.0
                        continue
                    try:
                        parsed = json.loads(raw)
                        out_r[cid] = float(parsed.get("score", 1.0))
                    except ValueError:
                        out_r[cid] = 1.0
                return out_r
            except Exception:  # noqa: BLE001
                pass
        now = time.monotonic()
        out_m: dict[int, float] = {}
        with self._lock:
            for cid in ids:
                hit = self._mem_telemetry.get(cid)
                if hit is None or hit[2] <= now:
                    if hit is not None:
                        self._mem_telemetry.pop(cid, None)
                    out_m[cid] = 1.0
                else:
                    out_m[cid] = self._compute_health_score(hit[0], hit[1])
        return out_m

    def set_subkey_cooldown(self, channel_id: int, credential_id: str, ttl_seconds: int = 60) -> None:
        """Temporarily quarantine one failing/rate-limited sub-key inside a multi-key channel."""
        if not credential_id:
            return
        cid = int(channel_id)
        ttl = max(5, min(3600, int(ttl_seconds)))
        r = self._client()
        if r is not None:
            try:
                key = self._pfx(f"subcd:ch:{cid}")
                exp_ts = time.time() + ttl
                pipe = r.pipeline()
                pipe.zadd(key, {credential_id: exp_ts})
                pipe.expire(key, max(300, ttl + 60))
                pipe.execute()
                return
            except Exception:  # noqa: BLE001
                pass
        now = time.monotonic()
        with self._lock:
            bucket = self._mem_subkey_cd.setdefault(cid, {})
            bucket[credential_id] = now + ttl

    def get_cooled_subkeys(self, channel_id: int) -> set[str]:
        """Return currently quarantined `credential_id`s for a channel."""
        cid = int(channel_id)
        r = self._client()
        if r is not None:
            try:
                key = self._pfx(f"subcd:ch:{cid}")
                now_ts = time.time()
                pipe = r.pipeline()
                pipe.zremrangebyscore(key, "-inf", now_ts)
                pipe.zrangebyscore(key, now_ts, "+inf")
                _, members = pipe.execute()
                return {str(m) for m in (members or [])}
            except Exception:  # noqa: BLE001
                pass
        now = time.monotonic()
        with self._lock:
            bucket = self._mem_subkey_cd.get(cid)
            if not bucket:
                return set()
            expired = [k for k, exp in bucket.items() if exp <= now]
            for k in expired:
                bucket.pop(k, None)
            return set(bucket.keys())

    # ---- Distributed Ephemeral JSON KV, Dedup & Sliding Counters -----------

    def set_ephemeral_json(self, scope: str, key_id: str, payload: dict[str, Any], ttl_seconds: int = 900) -> None:
        raw = json.dumps(payload, separators=(",", ":"))
        full_key = f"kv:{scope}:{key_id}"
        ttl = max(5, int(ttl_seconds))
        r = self._client()
        if r is not None:
            try:
                r.set(self._pfx(full_key), raw, ex=ttl)
                return
            except Exception:  # noqa: BLE001
                pass
        with self._lock:
            self._mem_kv[full_key] = (raw, time.monotonic() + ttl)

    def get_ephemeral_json(self, scope: str, key_id: str) -> dict[str, Any] | None:
        full_key = f"kv:{scope}:{key_id}"
        r = self._client()
        if r is not None:
            try:
                raw = r.get(self._pfx(full_key))
                return json.loads(raw) if raw else None
            except Exception:  # noqa: BLE001
                pass
        now = time.monotonic()
        with self._lock:
            entry = self._mem_kv.get(full_key)
            if not entry:
                return None
            raw, exp = entry
            if exp <= now:
                self._mem_kv.pop(full_key, None)
                return None
            try:
                return json.loads(raw)
            except ValueError:
                return None

    def delete_ephemeral(self, scope: str, key_id: str) -> None:
        full_key = f"kv:{scope}:{key_id}"
        r = self._client()
        if r is not None:
            try:
                r.delete(self._pfx(full_key))
            except Exception:  # noqa: BLE001
                pass
        with self._lock:
            self._mem_kv.pop(full_key, None)

    def acquire_dedup_window(self, dedup_key: str, ttl_seconds: int = 300) -> bool:
        """Atomic distributed deduplication gate (True = allowed to fire, False = suppressed)."""
        ttl = max(1, int(ttl_seconds))
        full_key = f"dedup:{dedup_key}"
        r = self._client()
        if r is not None:
            try:
                return bool(r.set(self._pfx(full_key), "1", nx=True, ex=ttl))
            except Exception:  # noqa: BLE001
                pass
        now = time.monotonic()
        with self._lock:
            entry = self._mem_kv.get(full_key)
            if entry and entry[1] > now:
                return False
            self._mem_kv[full_key] = ("1", now + ttl)
            return True

    def clear_dedup_prefix(self, prefix: str = "") -> None:
        """Clear dedup keys matching `dedup:{prefix}*` without disturbing other state (e.g. spend velocity)."""
        full_prefix = f"dedup:{prefix}"
        with self._lock:
            for k in [key for key in self._mem_kv if key.startswith(full_prefix)]:
                self._mem_kv.pop(k, None)

    def incr_window_counter(self, scope: str, key_id: str, window_seconds: int = 60) -> int:
        """Increment a short-window counter (used for zero-retention hash-based abuse detection)."""
        ttl = max(5, int(window_seconds))
        full_key = f"cnt:{scope}:{key_id}"
        r = self._client()
        if r is not None:
            try:
                rk = self._pfx(full_key)
                pipe = r.pipeline()
                pipe.incr(rk)
                pipe.expire(rk, ttl)
                val, _ = pipe.execute()
                return int(val or 1)
            except Exception:  # noqa: BLE001
                pass
        now = time.monotonic()
        with self._lock:
            cur = self._mem_counters.get(full_key)
            if not cur or cur[1] <= now:
                self._mem_counters[full_key] = (1, now + ttl)
                return 1
            nxt = cur[0] + 1
            self._mem_counters[full_key] = (nxt, cur[1])
            return nxt


state_store = StateStore()
