"""Model pricing & Prompt Caching discount math for api.moliply.com.

All prices are USD per 1,000,000 tokens. Supports exact match and longest-prefix
match (e.g. ``claude-sonnet-4-20250514`` -> ``claude-sonnet-4``), with a 60s
in-memory cache backed by ``relay_model_prices`` and sensible built-in defaults.
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from decimal import Decimal
from typing import Iterable

from sqlalchemy.orm import Session

from app.models import RelayModelPrice

_MILLION = Decimal("1000000")
_CACHE_TTL = 60.0
_cache_loaded_at = 0.0
_cached_prices: list["PriceSpec"] = []


@dataclass(frozen=True)
class PriceSpec:
    model_pattern: str
    protocol: str
    input_per_1m: Decimal
    output_per_1m: Decimal
    cache_write_per_1m: Decimal
    cache_read_per_1m: Decimal
    retail_multiplier: Decimal = Decimal("1.0000")


# Built-in baseline prices (USD / 1M tokens) used if DB has no custom override.
DEFAULT_PRICES: tuple[PriceSpec, ...] = (
    # Anthropic Claude 5.5 / 5.2 Flagships + Legacy
    PriceSpec("claude-opus-5-5", "anthropic", Decimal("15.0"), Decimal("75.0"), Decimal("18.75"), Decimal("1.50")),
    PriceSpec("claude-fable-5-2", "anthropic", Decimal("12.0"), Decimal("60.0"), Decimal("15.00"), Decimal("1.20")),
    PriceSpec("claude-sonnet-5-5", "anthropic", Decimal("3.0"), Decimal("15.0"), Decimal("3.75"), Decimal("0.30")),
    PriceSpec("claude-haiku-5-5", "anthropic", Decimal("0.80"), Decimal("4.0"), Decimal("1.00"), Decimal("0.08")),
    PriceSpec("claude-sonnet-4", "anthropic", Decimal("3.0"), Decimal("15.0"), Decimal("3.75"), Decimal("0.30")),
    # OpenAI GPT-6.2 / 6.1 / 6 Flagships + Reasoning
    PriceSpec("gpt-6.2-astra", "openai", Decimal("10.0"), Decimal("40.0"), Decimal("10.0"), Decimal("1.00")),
    PriceSpec("gpt-6.2-sol", "openai", Decimal("2.50"), Decimal("10.0"), Decimal("2.50"), Decimal("0.25")),
    PriceSpec("gpt-6.1-terra", "openai", Decimal("1.20"), Decimal("4.80"), Decimal("1.20"), Decimal("0.12")),
    PriceSpec("gpt-6-luna", "openai", Decimal("0.20"), Decimal("0.80"), Decimal("0.20"), Decimal("0.05")),
    PriceSpec("o4-mini", "openai", Decimal("1.10"), Decimal("4.40"), Decimal("1.10"), Decimal("0.275")),
    # Google Gemini 4 / 3.8 Flagships
    PriceSpec("gemini-4-carbon", "gemini", Decimal("3.50"), Decimal("14.0"), Decimal("3.50"), Decimal("0.35")),
    PriceSpec("gemini-4-neon", "gemini", Decimal("1.25"), Decimal("5.00"), Decimal("1.25"), Decimal("0.125")),
    PriceSpec("gemini-4-hydrogen", "gemini", Decimal("0.50"), Decimal("2.00"), Decimal("0.50"), Decimal("0.05")),
    PriceSpec("gemini-3.8-flash", "gemini", Decimal("0.15"), Decimal("0.60"), Decimal("0.15"), Decimal("0.0375")),
    # DeepSeek V4 Flagships
    PriceSpec("deepseek-v4-pro", "openai", Decimal("0.55"), Decimal("2.19"), Decimal("0.55"), Decimal("0.14")),
    PriceSpec("deepseek-flash", "openai", Decimal("0.14"), Decimal("0.28"), Decimal("0.14"), Decimal("0.035")),
    PriceSpec("deepseek-r1", "openai", Decimal("0.55"), Decimal("2.19"), Decimal("0.55"), Decimal("0.14")),
    # xAI Grok 4.7 / 4.6 / 4.5
    PriceSpec("grok-4.7", "openai", Decimal("3.00"), Decimal("15.0"), Decimal("3.00"), Decimal("0.75")),
    PriceSpec("grok-4.6", "openai", Decimal("2.00"), Decimal("10.0"), Decimal("2.00"), Decimal("0.50")),
    PriceSpec("grok-4.5", "openai", Decimal("1.00"), Decimal("5.00"), Decimal("1.00"), Decimal("0.25")),
    # Alibaba Qwen 4 / 3.5
    PriceSpec("qwen4-max", "openai", Decimal("1.60"), Decimal("6.40"), Decimal("1.60"), Decimal("0.40")),
    PriceSpec("qwen3.5-flash", "openai", Decimal("0.15"), Decimal("0.60"), Decimal("0.15"), Decimal("0.04")),
    PriceSpec("qwen3-vl-plus", "openai", Decimal("0.80"), Decimal("3.20"), Decimal("0.80"), Decimal("0.20")),
    # Moonshot Kimi K3.1 / K2.7
    PriceSpec("kimi-k3.1-pro-highspeed", "openai", Decimal("1.50"), Decimal("6.00"), Decimal("1.50"), Decimal("0.30")),
    PriceSpec("kimi-k3.1-pro", "openai", Decimal("1.00"), Decimal("4.00"), Decimal("1.00"), Decimal("0.20")),
    PriceSpec("kimi-k2.7-code", "openai", Decimal("0.60"), Decimal("2.40"), Decimal("0.60"), Decimal("0.12")),
    # Zhipu GLM 5.4 / 5.3
    PriceSpec("glm-5.4", "openai", Decimal("1.20"), Decimal("4.80"), Decimal("1.20"), Decimal("0.24")),
    PriceSpec("glm-5.3-flash", "openai", Decimal("0.12"), Decimal("0.48"), Decimal("0.12"), Decimal("0.03")),
    PriceSpec("glm-5.3", "openai", Decimal("0.70"), Decimal("2.80"), Decimal("0.70"), Decimal("0.14")),
)

_FALLBACK_PRICE = PriceSpec("default", "openai", Decimal("3.0"), Decimal("15.0"), Decimal("3.75"), Decimal("0.30"))


def invalidate_price_cache() -> None:
    global _cache_loaded_at
    _cache_loaded_at = 0.0


def _load_prices(db: Session | None) -> list[PriceSpec]:
    global _cache_loaded_at, _cached_prices
    now = time.monotonic()
    if _cached_prices and (now - _cache_loaded_at) < _CACHE_TTL:
        return _cached_prices

    merged: dict[str, PriceSpec] = {p.model_pattern.lower(): p for p in DEFAULT_PRICES}
    if db is not None:
        rows = db.query(RelayModelPrice).filter(RelayModelPrice.active.is_(True)).all()
        for row in rows:
            merged[row.model_pattern.lower()] = PriceSpec(
                model_pattern=row.model_pattern.lower(),
                protocol=row.protocol,
                input_per_1m=Decimal(row.input_per_1m),
                output_per_1m=Decimal(row.output_per_1m),
                cache_write_per_1m=Decimal(row.cache_write_per_1m),
                cache_read_per_1m=Decimal(row.cache_read_per_1m),
                retail_multiplier=Decimal(row.retail_multiplier),
            )
    # Longest prefix first so `gpt-4o-mini` matches before `gpt-4o`.
    _cached_prices = sorted(merged.values(), key=lambda p: len(p.model_pattern), reverse=True)
    _cache_loaded_at = now
    return _cached_prices


def resolve_price(model: str, db: Session | None = None, *, prices: Iterable[PriceSpec] | None = None) -> PriceSpec:
    target = (model or "").strip().lower()
    pool = list(prices) if prices is not None else _load_prices(db)
    for spec in pool:
        if target == spec.model_pattern or target.startswith(spec.model_pattern):
            return spec
    return _FALLBACK_PRICE


def calculate_costs(
    *,
    model: str,
    input_tokens: int,
    output_tokens: int,
    cache_creation_tokens: int = 0,
    cache_read_tokens: int = 0,
    upstream_cost_multiplier: Decimal = Decimal("1.0"),
    db: Session | None = None,
) -> tuple[Decimal, Decimal]:
    """Return ``(retail_cost_usd, upstream_cost_usd)`` quantized to 6 decimal places."""
    spec = resolve_price(model, db=db)
    base_cost = (
        Decimal(max(0, input_tokens)) * spec.input_per_1m
        + Decimal(max(0, output_tokens)) * spec.output_per_1m
        + Decimal(max(0, cache_creation_tokens)) * spec.cache_write_per_1m
        + Decimal(max(0, cache_read_tokens)) * spec.cache_read_per_1m
    ) / _MILLION

    retail = (base_cost * spec.retail_multiplier).quantize(Decimal("0.000001"))
    upstream = (base_cost * Decimal(upstream_cost_multiplier)).quantize(Decimal("0.000001"))
    return retail, upstream
