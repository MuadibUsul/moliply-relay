"""Module 4: Automated financial reconciliation & margin anomaly detector.

Cross-checks three independent financial dimensions:
  1. Downstream customer billing (`sum(RelayUsageLog.cost_usd)`)
  2. API Key ledger state (`sum(RelayApiKey.used_usd)` & active `reserved_usd` drift)
  3. Estimated upstream provider cost (`sum(RelayUsageLog.upstream_cost_usd)`) per `(channel_id, model)`
     to catch inverted multipliers / negative-margin ("暗亏") channels automatically.
"""

from __future__ import annotations

from datetime import timedelta
from decimal import Decimal
from typing import Any

from sqlalchemy import func
from sqlalchemy.orm import Session

from app.alerts import send_ops_alert
from app.config import settings
from app.models import (
    RelayApiKey,
    RelayChannel,
    RelayReconciliationReport,
    RelayUsageLog,
    utcnow,
)


def run_reconciliation(
    db: Session,
    *,
    window_hours: int = 24,
    report_date: str | None = None,
    drift_threshold_pct: float | None = None,
    notify_on_anomaly: bool = True,
) -> dict[str, Any]:
    now = utcnow()
    since = now - timedelta(hours=max(1, int(window_hours)))
    date_label = report_date or now.strftime("%Y-%m-%d")
    thresh_pct = float(
        drift_threshold_pct
        if drift_threshold_pct is not None
        else (settings.reconcile_drift_threshold_pct or 5.0)
    )

    # 1. Window usage totals
    win_agg = (
        db.query(
            func.count(RelayUsageLog.id),
            func.coalesce(func.sum(RelayUsageLog.cost_usd), 0),
            func.coalesce(func.sum(RelayUsageLog.upstream_cost_usd), 0),
        )
        .filter(RelayUsageLog.created_at >= since)
        .first()
    )
    total_reqs = int(win_agg[0] or 0) if win_agg else 0
    win_billed = Decimal(str(win_agg[1] or 0)).quantize(Decimal("0.000001"))
    win_upstream = Decimal(str(win_agg[2] or 0)).quantize(Decimal("0.000001"))
    gross_profit = (win_billed - win_upstream).quantize(Decimal("0.000001"))

    # 2. All-time ledger vs all-time usage logs audit (detects lost updates or manual tampering)
    all_log_billed = Decimal(
        str(db.query(func.coalesce(func.sum(RelayUsageLog.cost_usd), 0)).scalar() or 0)
    ).quantize(Decimal("0.000001"))
    key_agg = db.query(
        func.coalesce(func.sum(RelayApiKey.used_usd), 0),
        func.coalesce(func.sum(RelayApiKey.reserved_usd), 0),
    ).first()
    ledger_used = Decimal(str(key_agg[0] or 0)).quantize(Decimal("0.000001"))
    ledger_reserved = Decimal(str(key_agg[1] or 0)).quantize(Decimal("0.000001"))

    anomalies: list[dict[str, Any]] = []

    ledger_diff = abs(ledger_used - all_log_billed)
    denom = max(Decimal("0.010000"), all_log_billed, ledger_used)
    drift_pct = float((ledger_diff / denom) * Decimal("100"))
    if ledger_diff >= Decimal("0.010000") and drift_pct > thresh_pct:
        anomalies.append(
            {
                "type": "LEDGER_USAGE_DRIFT",
                "severity": "warning",
                "ledger_used_usd": float(ledger_used),
                "usage_logs_sum_usd": float(all_log_billed),
                "diff_usd": float(ledger_diff),
                "drift_pct": round(drift_pct, 2),
                "detail": f"Key 账面累计扣款 (${ledger_used:.4f}) 与请求日志汇总 (${all_log_billed:.4f}) 偏差 {drift_pct:.2f}% (阈值 {thresh_pct}%)",
            }
        )

    # 3. Per-(channel_id, model) margin & multiplier inversion check
    ch_names = {c.id: c.name for c in db.query(RelayChannel).all()}
    grouped_rows = (
        db.query(
            RelayUsageLog.channel_id,
            RelayUsageLog.model,
            func.count(RelayUsageLog.id),
            func.coalesce(func.sum(RelayUsageLog.cost_usd), 0),
            func.coalesce(func.sum(RelayUsageLog.upstream_cost_usd), 0),
        )
        .filter(RelayUsageLog.created_at >= since)
        .group_by(RelayUsageLog.channel_id, RelayUsageLog.model)
        .all()
    )

    breakdown: list[dict[str, Any]] = []
    has_loss = False
    for cid, model, cnt, rev_raw, up_raw in grouped_rows:
        rev = Decimal(str(rev_raw or 0)).quantize(Decimal("0.000001"))
        up = Decimal(str(up_raw or 0)).quantize(Decimal("0.000001"))
        margin = (rev - up).quantize(Decimal("0.000001"))
        cname = ch_names.get(cid, f"channel#{cid}") if cid else "unrouted"
        item = {
            "channel_id": cid,
            "channel_name": cname,
            "model": model,
            "requests": int(cnt or 0),
            "downstream_billed_usd": float(rev),
            "upstream_estimated_usd": float(up),
            "gross_profit_usd": float(margin),
        }
        breakdown.append(item)

        if up > rev and (up - rev) >= Decimal("0.000100"):
            has_loss = True
            loss_pct = float(((up - rev) / max(Decimal("0.000100"), up)) * Decimal("100"))
            anomalies.append(
                {
                    "type": "NEGATIVE_MARGIN_CHANNEL",
                    "severity": "critical",
                    "channel_id": cid,
                    "channel_name": cname,
                    "model": model,
                    "downstream_billed_usd": float(rev),
                    "upstream_estimated_usd": float(up),
                    "loss_usd": float(up - rev),
                    "loss_pct": round(loss_pct, 2),
                    "detail": f"渠道 [{cname}] 模型 `{model}` 发生价格倒挂暗亏：下游实收 ${rev:.4f} < 上游估算成本 ${up:.4f} (亏损 ${(up - rev):.4f})",
                }
            )

    status = "ALERT_LOSS" if has_loss else ("WARN_DRIFT" if anomalies else "OK")

    existing = db.query(RelayReconciliationReport).filter(RelayReconciliationReport.report_date == date_label).first()
    if existing is None:
        rep = RelayReconciliationReport(report_date=date_label)
    else:
        rep = existing

    rep.window_hours = int(window_hours)
    rep.total_requests = total_reqs
    rep.downstream_billed_usd = win_billed
    rep.ledger_used_total_usd = ledger_used
    rep.ledger_reserved_active_usd = ledger_reserved
    rep.upstream_estimated_usd = win_upstream
    rep.gross_profit_usd = gross_profit
    rep.anomalies_json = anomalies
    rep.channel_breakdown_json = breakdown
    rep.status = status
    db.add(rep)
    db.commit()
    db.refresh(rep)

    if notify_on_anomaly and anomalies:
        lines = [a["detail"] for a in anomalies[:5]]
        send_ops_alert(
            f"每日财务对账发现 {len(anomalies)} 项异常 ({date_label})",
            "\n".join(lines),
            severity="error" if has_loss else "warning",
            dedup_key=f"relay:reconcile:{date_label}:{status}",
            cooldown_seconds=3600,
            metadata={"report_date": date_label, "status": status, "anomalies_count": len(anomalies)},
        )

    return {
        "id": rep.id,
        "report_date": rep.report_date,
        "window_hours": rep.window_hours,
        "status": rep.status,
        "total_requests": rep.total_requests,
        "downstream_billed_usd": float(rep.downstream_billed_usd),
        "upstream_estimated_usd": float(rep.upstream_estimated_usd),
        "gross_profit_usd": float(rep.gross_profit_usd),
        "ledger_used_total_usd": float(rep.ledger_used_total_usd),
        "ledger_reserved_active_usd": float(rep.ledger_reserved_active_usd),
        "anomalies": anomalies,
        "channel_breakdown": breakdown,
    }
