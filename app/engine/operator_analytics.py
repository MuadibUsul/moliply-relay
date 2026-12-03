"""Operating estimates from metered usage, verified top-ups and recorded expenses."""

from collections import defaultdict
from datetime import datetime, time, timedelta
from decimal import Decimal
from typing import Any

from sqlalchemy import BigInteger, and_, case, func
from sqlalchemy.orm import Session

from app.models import RelayChannel, RelayOperatingExpense, RelayTopupOrder, RelayUsageLog, utcnow


_ZERO = Decimal(0)
_MICRODOLLARS = 1_000_000
_BREAKDOWN_LIMIT = 10


def _sum_usd(column: Any, scale: int) -> Any:
    # SQLite stores Numeric as floating point. Recover each stored microdollar
    # amount before summing so rounding errors cannot accumulate across rows.
    if scale == _MICRODOLLARS:
        column = func.round(column * scale).cast(BigInteger)
    return func.sum(column)


def _usage_metrics(requests: int, charged: Decimal, upstream: Decimal) -> dict[str, int | float]:
    return {
        "requests": requests,
        "usage_charged_usd": float(charged),
        "upstream_estimated_usd": float(upstream),
        "gross_profit_estimated_usd": float(charged - upstream),
    }


def _percentage(numerator: int | Decimal, denominator: int | Decimal) -> float | None:
    return float(round(Decimal(numerator) * 100 / denominator, 2)) if denominator else None


def serialize_expense(expense: RelayOperatingExpense) -> dict[str, Any]:
    return {
        "id": expense.id,
        "expense_date": expense.expense_date.isoformat(),
        "amount_usd": float(expense.amount_usd),
        "category": expense.category,
        "description": expense.description,
    }


def summarize(db: Session, days: int) -> dict[str, Any]:
    end_date = utcnow().date()
    start_date = end_date - timedelta(days=days - 1)
    start = datetime.combine(start_date, time.min)
    stop = datetime.combine(end_date + timedelta(days=1), time.min)
    scale = _MICRODOLLARS if db.get_bind().dialect.name == "sqlite" else 1

    usage = RelayUsageLog
    usage_period = (usage.created_at >= start, usage.created_at < stop)
    usage_day = func.date(usage.created_at).label("day")
    request_count = func.count(usage.id).label("requests")
    usage_charged = _sum_usd(usage.cost_usd, scale).label("charged")
    upstream_cost = _sum_usd(usage.upstream_cost_usd, scale).label("upstream")
    usage_columns = (request_count, usage_charged, upstream_cost)
    # A stream may fail after sending HTTP 200. Client cancellations are volume,
    # but excluded from both classified outcomes and the success-rate denominator.
    completed = and_(usage.status_code != 499, usage.error_code != "client_disconnected")
    succeeded = and_(usage.status_code.between(200, 299), usage.error_code == "")
    daily_usage = {
        str(row.day): row
        for row in db.query(
            usage_day, *usage_columns,
            func.count(case((completed, 1))).label("completed"),
            func.count(case((succeeded, 1))).label("succeeded"),
        ).filter(*usage_period).group_by(usage_day)
    }

    order = RelayTopupOrder
    paid_day = func.date(order.paid_at).label("day")
    daily_cash = {
        str(row.day): row
        for row in db.query(
            paid_day, func.count(order.id).label("orders"), _sum_usd(order.amount_usd, scale).label("cash"),
        ).filter(
            order.paid_at >= start, order.paid_at < stop, order.status == "PAID",
            order.payment_method != "redeem_code", order.gateway_mode != "redeem",
        ).group_by(paid_day)
    }

    expense = RelayOperatingExpense
    expenses = db.query(expense).filter(
        expense.expense_date.between(start_date, end_date), expense.voided_at.is_(None),
    ).order_by(expense.expense_date.desc(), expense.id.desc()).all()
    daily_expenses: dict[str, Decimal] = defaultdict(Decimal)
    for row in expenses:
        daily_expenses[row.expense_date.isoformat()] += row.amount_usd

    def breakdown_metrics(row: Any) -> dict[str, int | float]:
        return _usage_metrics(row.requests, Decimal(row.charged) / scale, Decimal(row.upstream) / scale)

    models = [
        {"model": row.model, **breakdown_metrics(row)}
        for row in db.query(usage.model, *usage_columns)
        .filter(*usage_period).group_by(usage.model)
        .order_by(usage_charged.desc(), request_count.desc(), usage.model).limit(_BREAKDOWN_LIMIT)
    ]
    channels = [
        {"channel_id": row.channel_id, "name": row.name, **breakdown_metrics(row)}
        for row in db.query(usage.channel_id, RelayChannel.name, *usage_columns)
        .outerjoin(RelayChannel, RelayChannel.id == usage.channel_id)
        .filter(*usage_period).group_by(usage.channel_id, RelayChannel.name)
        .order_by(usage_charged.desc(), request_count.desc(), usage.channel_id.asc().nulls_last())
        .limit(_BREAKDOWN_LIMIT)
    ]

    series = []
    total_requests = successful_requests = classified_requests = paid_orders = 0
    total_charged = total_upstream = total_cash = total_expenses = _ZERO
    for offset in range(days):
        day = (start_date + timedelta(days=offset)).isoformat()
        usage_row = daily_usage.get(day)
        cash_row = daily_cash.get(day)
        requests = usage_row.requests if usage_row else 0
        charged = Decimal(usage_row.charged) / scale if usage_row else _ZERO
        upstream = Decimal(usage_row.upstream) / scale if usage_row else _ZERO
        cash = Decimal(cash_row.cash) / scale if cash_row else _ZERO
        expense_usd = daily_expenses.get(day, _ZERO)
        series.append({
            "date": day, **_usage_metrics(requests, charged, upstream),
            "expense_usd": float(expense_usd), "topup_cash_in_usd": float(cash),
        })
        if usage_row:
            successful_requests += usage_row.succeeded
            classified_requests += usage_row.completed
        if cash_row:
            paid_orders += cash_row.orders
        total_requests += requests
        total_charged += charged
        total_upstream += upstream
        total_cash += cash
        total_expenses += expense_usd

    gross = total_charged - total_upstream
    return {
        "period": {"start_date": start_date.isoformat(), "end_date": end_date.isoformat(), "days": days, "timezone": "UTC"},
        "totals": {
            **_usage_metrics(total_requests, total_charged, total_upstream),
            "successful_requests": successful_requests,
            "failed_requests": classified_requests - successful_requests,
            "success_rate_pct": _percentage(successful_requests, classified_requests),
            "gross_margin_estimated_pct": _percentage(gross, total_charged),
            "topup_cash_in_usd": float(total_cash),
            "paid_orders": paid_orders,
            "recorded_expenses_usd": float(total_expenses),
            "expense_count": len(expenses),
            "net_profit_estimated_usd": float(gross - total_expenses) if expenses else None,
        },
        "series": series,
        "models": models,
        "channels": channels,
        "expenses": [serialize_expense(row) for row in expenses],
    }
