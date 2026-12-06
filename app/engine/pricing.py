"""Model pricing, tiered group multipliers, and Prompt Caching discount math for moliply.com.

All prices are USD per 1,000,000 tokens. Supports:
  - Disjoint uncached input tokens (`1.0x`)
  - 5-minute ephemeral Prompt Cache creation (`cache_write_per_1m`, default `1.25x`)
  - 1-hour ephemeral Prompt Cache creation (`2.0x` input rate for Anthropic/Vertex 1h TTL)
  - Prompt Cache read hits (`cache_read_per_1m`, e.g. `0.1x` on Claude/GPT/Gemini)
  - Per-group retail multiplier (`group_multiplier`, e.g. `1.2x` official, `0.5x` budget-pool)
"""

from __future__ import annotations

import time
from dataclasses import dataclass
from decimal import ROUND_CEILING, Decimal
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
    # Anthropic Claude 5.5 / 5.2 Flagships + Claude 4.5 / 4 / 3.7 / 3.5 Production Series
    PriceSpec("claude-opus-5-5", "anthropic", Decimal("15.0"), Decimal("75.0"), Decimal("18.75"), Decimal("1.50")),
    PriceSpec("claude-fable-5-2", "anthropic", Decimal("12.0"), Decimal("60.0"), Decimal("15.00"), Decimal("1.20")),
    PriceSpec("claude-sonnet-5-5", "anthropic", Decimal("3.0"), Decimal("15.0"), Decimal("3.75"), Decimal("0.30")),
    PriceSpec("claude-haiku-5-5", "anthropic", Decimal("0.80"), Decimal("4.0"), Decimal("1.00"), Decimal("0.08")),
    PriceSpec("claude-opus-4-5", "anthropic", Decimal("5.0"), Decimal("25.0"), Decimal("6.25"), Decimal("0.50")),
    PriceSpec("claude-sonnet-4-5", "anthropic", Decimal("3.0"), Decimal("15.0"), Decimal("3.75"), Decimal("0.30")),
    PriceSpec("claude-haiku-4-5", "anthropic", Decimal("1.0"), Decimal("5.0"), Decimal("1.25"), Decimal("0.10")),
    PriceSpec("claude-opus-4", "anthropic", Decimal("15.0"), Decimal("75.0"), Decimal("18.75"), Decimal("1.50")),
    PriceSpec("claude-sonnet-4", "anthropic", Decimal("3.0"), Decimal("15.0"), Decimal("3.75"), Decimal("0.30")),
    PriceSpec("claude-3-7-sonnet", "anthropic", Decimal("3.0"), Decimal("15.0"), Decimal("3.75"), Decimal("0.30")),
    PriceSpec("claude-3-5-sonnet", "anthropic", Decimal("3.0"), Decimal("15.0"), Decimal("3.75"), Decimal("0.30")),
    # OpenAI GPT-6.2 / 6.1 / 6 Flagships + GPT-4.1 / GPT-4o / o-Series / Embeddings
    PriceSpec("gpt-6.2-astra", "openai", Decimal("10.0"), Decimal("40.0"), Decimal("10.0"), Decimal("1.00")),
    PriceSpec("gpt-6.2-sol", "openai", Decimal("2.50"), Decimal("10.0"), Decimal("2.50"), Decimal("0.25")),
    PriceSpec("gpt-6.1-terra", "openai", Decimal("1.20"), Decimal("4.80"), Decimal("1.20"), Decimal("0.12")),
    PriceSpec("gpt-6-luna", "openai", Decimal("0.20"), Decimal("0.80"), Decimal("0.20"), Decimal("0.05")),
    PriceSpec("gpt-4.1-mini", "openai", Decimal("0.40"), Decimal("1.60"), Decimal("0.40"), Decimal("0.10")),
    PriceSpec("gpt-4.1", "openai", Decimal("2.00"), Decimal("8.00"), Decimal("2.00"), Decimal("0.50")),
    PriceSpec("gpt-4o-mini", "openai", Decimal("0.15"), Decimal("0.60"), Decimal("0.15"), Decimal("0.075")),
    PriceSpec("gpt-4o", "openai", Decimal("2.50"), Decimal("10.0"), Decimal("2.50"), Decimal("1.25")),
    PriceSpec("o3-mini", "openai", Decimal("1.10"), Decimal("4.40"), Decimal("1.10"), Decimal("0.55")),
    PriceSpec("o3", "openai", Decimal("2.00"), Decimal("8.00"), Decimal("2.00"), Decimal("0.50")),
    PriceSpec("o4-mini", "openai", Decimal("1.10"), Decimal("4.40"), Decimal("1.10"), Decimal("0.275")),
    PriceSpec("text-embedding-3-large", "openai", Decimal("0.13"), Decimal("0.00"), Decimal("0.13"), Decimal("0.13")),
    PriceSpec("text-embedding-3-small", "openai", Decimal("0.02"), Decimal("0.00"), Decimal("0.02"), Decimal("0.02")),
    # Google Gemini 4 / 3.8 / 2.5 Series
    PriceSpec("gemini-4-carbon", "gemini", Decimal("3.50"), Decimal("14.0"), Decimal("3.50"), Decimal("0.35")),
    PriceSpec("gemini-4-neon", "gemini", Decimal("1.25"), Decimal("5.00"), Decimal("1.25"), Decimal("0.125")),
    PriceSpec("gemini-4-hydrogen", "gemini", Decimal("0.50"), Decimal("2.00"), Decimal("0.50"), Decimal("0.05")),
    PriceSpec("gemini-3.8-flash", "gemini", Decimal("0.15"), Decimal("0.60"), Decimal("0.15"), Decimal("0.0375")),
    PriceSpec("gemini-2.5-pro", "gemini", Decimal("1.25"), Decimal("10.00"), Decimal("1.25"), Decimal("0.3125")),
    PriceSpec("gemini-2.5-flash", "gemini", Decimal("0.15"), Decimal("0.60"), Decimal("0.15"), Decimal("0.0375")),
    # DeepSeek V4 + Official Standard IDs (deepseek-chat / deepseek-reasoner)
    PriceSpec("deepseek-v4-pro", "openai", Decimal("0.55"), Decimal("2.19"), Decimal("0.55"), Decimal("0.14")),
    PriceSpec("deepseek-flash", "openai", Decimal("0.14"), Decimal("0.28"), Decimal("0.14"), Decimal("0.035")),
    PriceSpec("deepseek-r1", "openai", Decimal("0.55"), Decimal("2.19"), Decimal("0.55"), Decimal("0.14")),
    PriceSpec("deepseek-reasoner", "openai", Decimal("0.55"), Decimal("2.19"), Decimal("0.55"), Decimal("0.14")),
    PriceSpec("deepseek-chat", "openai", Decimal("0.27"), Decimal("1.10"), Decimal("0.27"), Decimal("0.07")),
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
        rows = db.query(RelayModelPrice).all()
        for row in rows:
            pat = row.model_pattern.lower()
            if not row.active:
                merged.pop(pat, None)
                continue
            merged[pat] = PriceSpec(
                model_pattern=pat,
                protocol=row.protocol,
                input_per_1m=Decimal(row.input_per_1m),
                output_per_1m=Decimal(row.output_per_1m),
                cache_write_per_1m=Decimal(row.cache_write_per_1m),
                cache_read_per_1m=Decimal(row.cache_read_per_1m),
                retail_multiplier=Decimal(row.retail_multiplier),
            )
    _cached_prices = sorted(merged.values(), key=lambda p: len(p.model_pattern), reverse=True)
    _cache_loaded_at = now
    return _cached_prices


def resolve_price(model: str, db: Session | None = None, *, prices: Iterable[PriceSpec] | None = None) -> PriceSpec:
    target = (model or "").strip().lower()
    # Normalize Bedrock/Vertex prefixed IDs like `us.anthropic.claude-sonnet-4-v1:0` or `publishers/google/models/gemini-2.5-pro`
    if "/" in target:
        target = target.rsplit("/", 1)[-1]
    for vendor_pfx in ("us.anthropic.", "eu.anthropic.", "apac.anthropic.", "anthropic.", "openai.", "google."):
        if target.startswith(vendor_pfx):
            target = target[len(vendor_pfx) :]
            break

    pool = list(prices) if prices is not None else _load_prices(db)
    for spec in pool:
        if target == spec.model_pattern or target.startswith(spec.model_pattern):
            return spec
    return _FALLBACK_PRICE


def estimate_preauth_reserve_usd(
    *,
    model: str,
    est_input_tokens: int,
    max_output_tokens: int = 1024,
    protocol: str | None = None,
    group_multiplier: Decimal = Decimal("1.0"),
    db: Session | None = None,
) -> Decimal:
    """Reserve for the estimated prompt at its most expensive rate and the full output budget."""
    spec = resolve_price(model, db=db)
    max_input_rate = max(spec.input_per_1m, spec.cache_write_per_1m, spec.cache_read_per_1m)
    if (protocol or spec.protocol) == "anthropic":
        max_input_rate = max(max_input_rate, spec.input_per_1m * Decimal("2.0"))
    est_base = (
        max(1, est_input_tokens) * max_input_rate
        + max(0, max_output_tokens) * spec.output_per_1m
    ) / _MILLION
    est_retail = est_base * spec.retail_multiplier * Decimal(group_multiplier)
    return max(Decimal("0.005000"), est_retail.quantize(Decimal("0.000001"), rounding=ROUND_CEILING))


def calculate_costs(
    *,
    model: str,
    input_tokens: int,
    output_tokens: int,
    cache_creation_tokens: int = 0,
    cache_creation_1h_tokens: int = 0,
    cache_read_tokens: int = 0,
    group_multiplier: Decimal = Decimal("1.0"),
    upstream_cost_multiplier: Decimal = Decimal("1.0"),
    upstream_model: str | None = None,
    db: Session | None = None,
) -> tuple[Decimal, Decimal]:
    """Price retail tokens at the public model rate and estimate costs at the upstream rate."""
    def token_cost(spec: PriceSpec) -> Decimal:
        return (
            max(0, input_tokens) * spec.input_per_1m
            + max(0, output_tokens) * spec.output_per_1m
            + max(0, cache_creation_tokens) * spec.cache_write_per_1m
            + max(0, cache_creation_1h_tokens) * spec.input_per_1m * Decimal("2.0")
            + max(0, cache_read_tokens) * spec.cache_read_per_1m
        ) / _MILLION

    spec = resolve_price(model, db=db)
    base_cost = token_cost(spec)
    upstream_base = token_cost(resolve_price(upstream_model, db=db)) if upstream_model and upstream_model != model else base_cost
    retail = (base_cost * spec.retail_multiplier * Decimal(group_multiplier)).quantize(Decimal("0.000001"))
    upstream = (upstream_base * Decimal(upstream_cost_multiplier)).quantize(Decimal("0.000001"))
    return retail, upstream


def calculate_cache_savings_usd(
    *,
    model: str,
    cache_read_tokens: int,
    protocol: str | None = None,
    group_multiplier: Decimal = Decimal("1.0"),
    db: Session | None = None,
) -> Decimal:
    """Compute retail USD saved by prompt cache hits without affecting billed cost.

    Formula: `cache_read_tokens * max(0, input_per_1m - cache_read_per_1m) / 1_000_000 * retail_multiplier * group_multiplier`.
    """
    cr = max(0, int(cache_read_tokens or 0))
    if cr <= 0:
        return Decimal("0.000000")
    spec = resolve_price(model, db=db)
    std_in = Decimal(spec.input_per_1m)
    eff_protocol = (protocol or spec.protocol or "openai").strip().lower()
    if spec.cache_read_per_1m is not None and Decimal(spec.cache_read_per_1m) > 0:
        cache_rate = Decimal(spec.cache_read_per_1m)
    else:
        default_discount = Decimal("0.1") if eff_protocol == "anthropic" else Decimal("0.5")
        cache_rate = std_in * default_discount
    diff = max(Decimal("0"), std_in - cache_rate)
    if diff <= 0:
        return Decimal("0.000000")
    saved = (Decimal(cr) * diff / _MILLION) * spec.retail_multiplier * Decimal(group_multiplier)
    return saved.quantize(Decimal("0.000001"))
