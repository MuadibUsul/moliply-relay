"""Module 3: Multi-tier RPM/TPM rate limiting, ACL checks, and anomalous spend velocity guard."""

from __future__ import annotations

import json
from dataclasses import dataclass
from decimal import Decimal
from typing import Any

from sqlalchemy.orm import Session

from app.alerts import send_ops_alert
from app.config import settings
from app.crypto import decrypt_text, encrypt_text
from app.engine import accounting
from app.engine.state_store import state_store
from app.models import RelayApiKey, RelayGroup, RelaySetting, RelayUser

RISK_POLICY_SETTING_KEY = "risk_policy_json"


@dataclass
class RateLimitResult:
    allowed: bool
    status_code: int = 200
    error_code: str = ""
    message: str = ""
    headers: dict[str, str] | None = None


def _model_matches_acl(allowed_patterns: list | None, model: str) -> bool:
    if not allowed_patterns:
        return True
    target = (model or "").strip().lower()
    for pat in allowed_patterns:
        p = str(pat).strip().lower()
        if p == "*" or p == target:
            return True
        if p.endswith("*") and target.startswith(p[:-1]):
            return True
    return False


def get_risk_policy(db: Session) -> dict[str, Any]:
    """Load effective anomaly spend thresholds & optional auto-freeze toggle."""
    policy = {
        "spend_5m_usd": float(settings.anomaly_spend_5m_usd),
        "spend_1h_usd": float(settings.anomaly_spend_1h_usd),
        "auto_freeze_enabled": bool(settings.anomaly_auto_freeze_enabled),
    }
    row = db.get(RelaySetting, RISK_POLICY_SETTING_KEY)
    if row and row.value_enc:
        try:
            stored = json.loads(decrypt_text(row.value_enc))
            if isinstance(stored, dict):
                if "spend_5m_usd" in stored:
                    policy["spend_5m_usd"] = max(0.01, float(stored["spend_5m_usd"]))
                if "spend_1h_usd" in stored:
                    policy["spend_1h_usd"] = max(0.01, float(stored["spend_1h_usd"]))
                if "auto_freeze_enabled" in stored:
                    policy["auto_freeze_enabled"] = bool(stored["auto_freeze_enabled"])
        except Exception:  # noqa: BLE001
            pass
    return policy


def save_risk_policy(db: Session, *, spend_5m_usd: float, spend_1h_usd: float, auto_freeze_enabled: bool) -> dict[str, Any]:
    policy = {
        "spend_5m_usd": round(max(0.01, float(spend_5m_usd)), 4),
        "spend_1h_usd": round(max(0.01, float(spend_1h_usd)), 4),
        "auto_freeze_enabled": bool(auto_freeze_enabled),
    }
    row = db.get(RelaySetting, RISK_POLICY_SETTING_KEY)
    if row is None:
        row = RelaySetting(key=RISK_POLICY_SETTING_KEY, value_enc=encrypt_text(json.dumps(policy)))
    else:
        row.value_enc = encrypt_text(json.dumps(policy))
    db.add(row)
    db.commit()
    return policy


def check_request_acl_and_limits(
    *,
    api_key: RelayApiKey,
    owner_user: RelayUser | None,
    group_row: RelayGroup | None,
    group_slug: str,
    protocol: str,
    model: str,
    est_input_tokens: int,
) -> RateLimitResult:
    """Enforce ACLs + 3-tier RPM (key/user/group) + 3-tier TPM (key/user/group)."""
    # 1. User status guard
    if owner_user is not None and owner_user.status != "ACTIVE":
        return RateLimitResult(
            allowed=False,
            status_code=403,
            error_code="permission_error",
            message="User account is suspended due to security/risk policy",
        )

    # 2. Key protocol & model ACL guard
    allowed_protos = [str(p).lower() for p in (api_key.allowed_protocols or [])]
    if allowed_protos and protocol.lower() not in allowed_protos and "*" not in allowed_protos:
        return RateLimitResult(
            allowed=False,
            status_code=403,
            error_code="permission_error",
            message=f"API key is not permitted to use protocol '{protocol}'",
        )
    if not _model_matches_acl(api_key.allowed_models, model):
        return RateLimitResult(
            allowed=False,
            status_code=403,
            error_code="permission_error",
            message=f"API key is not permitted to access model '{model}'",
        )

    # 3. Three-tier RPM check: Key -> User -> Group
    k_ok, k_retry = state_store.check_rpm("key", api_key.id, int(api_key.rpm_limit or 60))
    if not k_ok:
        return _rate_429("key", "rpm", int(api_key.rpm_limit or 60), k_retry)

    if owner_user is not None and int(owner_user.rpm_limit or 0) > 0:
        u_ok, u_retry = state_store.check_rpm("user", owner_user.email, int(owner_user.rpm_limit))
        if not u_ok:
            return _rate_429("user", "rpm", int(owner_user.rpm_limit), u_retry)

    if group_row is not None and int(group_row.rpm_limit or 0) > 0:
        g_ok, g_retry = state_store.check_rpm("group", group_slug, int(group_row.rpm_limit))
        if not g_ok:
            return _rate_429("group", "rpm", int(group_row.rpm_limit), g_retry)

    # 4. Three-tier TPM check: Key -> User -> Group
    tok = max(1, int(est_input_tokens))
    kt_lim = int(api_key.tpm_limit or 0)
    if kt_lim > 0:
        kt_ok, _, kt_retry = state_store.check_and_reserve_tpm("key", api_key.id, tok, kt_lim)
        if not kt_ok:
            return _rate_429("key", "tpm", kt_lim, kt_retry)

    if owner_user is not None and int(owner_user.tpm_limit or 0) > 0:
        ut_lim = int(owner_user.tpm_limit)
        ut_ok, _, ut_retry = state_store.check_and_reserve_tpm("user", owner_user.email, tok, ut_lim)
        if not ut_ok:
            return _rate_429("user", "tpm", ut_lim, ut_retry)

    if group_row is not None and int(group_row.tpm_limit or 0) > 0:
        gt_lim = int(group_row.tpm_limit)
        gt_ok, _, gt_retry = state_store.check_and_reserve_tpm("group", group_slug, tok, gt_lim)
        if not gt_ok:
            return _rate_429("group", "tpm", gt_lim, gt_retry)

    return RateLimitResult(allowed=True)


def _rate_429(scope: str, metric: str, limit_val: int, retry_after: float) -> RateLimitResult:
    retry_int = str(max(1, int(round(retry_after))))
    return RateLimitResult(
        allowed=False,
        status_code=429,
        error_code="rate_limit_error",
        message=f"Rate limit exceeded ({scope} {metric.upper()} limit={limit_val}); retry after {retry_after}s",
        headers={
            "Retry-After": retry_int,
            "X-RateLimit-Scope": scope,
            "X-RateLimit-Metric": metric,
            "X-RateLimit-Limit": str(limit_val),
        },
    )


def reconcile_tpm_post_usage(
    *,
    key_id: int,
    user_email: str,
    group_slug: str,
    est_reserved_tokens: int,
    actual_total_tokens: int,
) -> None:
    delta = int(actual_total_tokens) - int(est_reserved_tokens)
    if delta <= 0:
        return
    state_store.adjust_tpm("key", key_id, delta)
    if user_email:
        state_store.adjust_tpm("user", user_email, delta)
    if group_slug:
        state_store.adjust_tpm("group", group_slug, delta)


def evaluate_spend_anomaly(
    db: Session,
    *,
    key_id: int,
    user_email: str,
    cost_usd: Decimal,
    model: str,
    sync_alert: bool = False,
) -> dict[str, Any]:
    """Track 5m/1h spend velocity; trigger multi-IM alert and optional auto-freeze if exceeded."""
    if cost_usd <= 0:
        return {"triggered": False}
    scope = user_email or f"key:{key_id}"
    s5, s60 = state_store.record_spend_velocity(scope, cost_usd)
    policy = get_risk_policy(db)
    lim5 = float(policy["spend_5m_usd"])
    lim60 = float(policy["spend_1h_usd"])

    if s5 < lim5 and s60 < lim60:
        return {"triggered": False, "spend_5m_usd": round(s5, 4), "spend_1h_usd": round(s60, 4)}

    frozen = False
    if policy["auto_freeze_enabled"]:
        frozen = accounting.freeze_key_for_risk(db, key_id)

    window_desc = f"5 分钟累计消耗 ${s5:.4f} (阈值 ${lim5:.2f})" if s5 >= lim5 else f"1 小时累计消耗 ${s60:.4f} (阈值 ${lim60:.2f})"
    action_desc = "已自动临时冻结该 Key (FROZEN_RISK)" if frozen else "仅告警通知（自动冻结开关未开启）"

    send_ops_alert(
        "单用户短时异常高额消耗告警",
        f"账户/Key `{scope}` (Key #{key_id}, 模型 `{model}`) {window_desc}。处置动作：{action_desc}。",
        severity="critical" if frozen else "warning",
        dedup_key=f"relay:spend_spike:{scope}",
        cooldown_seconds=300,
        metadata={"scope": scope, "key_id": key_id, "spend_5m_usd": round(s5, 4), "spend_1h_usd": round(s60, 4), "frozen": frozen},
        sync=sync_alert,
    )
    return {"triggered": True, "frozen": frozen, "spend_5m_usd": round(s5, 4), "spend_1h_usd": round(s60, 4)}


def check_in_memory_distillation_guard(
    *,
    key_id: int,
    owner_email: str,
    raw_body: bytes,
    model: str,
    threshold_per_min: int = 45,
) -> RateLimitResult:
    """Zero-retention in-memory anti-distillation burst guard.

    Computes an irreversible SHA-256 digest of the leading payload structure in memory
    (never storing or logging any prompt text). Blocks automated identical-template
    distillation floods before they can trigger upstream shared-pool bans.
    """
    import hashlib

    if not raw_body or threshold_per_min <= 0:
        return RateLimitResult(allowed=True)
    # Hash only the key + model + first 512 bytes (structural template prefix) -> discard immediately
    digest = hashlib.sha256(f"{key_id}:{model}:".encode("utf-8") + raw_body[:512]).hexdigest()[:16]
    hits = state_store.incr_window_counter("distill", f"{key_id}:{digest}", window_seconds=60)
    if hits > threshold_per_min:
        send_ops_alert(
            "疑似自动化模型蒸馏高频突发已拦截",
            f"Key #{key_id} ({owner_email or 'unknown'}) 在 60 秒内对模型 `{model}` 发送了 {hits} 次同模板重复请求，已触发零留存防蒸馏保护拦截。",
            severity="warning",
            dedup_key=f"relay:distill:{key_id}:{digest}",
            cooldown_seconds=300,
        )
        return RateLimitResult(
            allowed=False,
            status_code=429,
            error_code="distillation_burst_detected",
            message="Automated high-frequency identical template burst detected; please slow down.",
            headers={"Retry-After": "60"},
        )
    return RateLimitResult(allowed=True)
