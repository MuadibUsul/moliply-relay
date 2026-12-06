"""Automatic upstream model discovery, Model Plaza sync, and missing-avatar alerts.

When an operator adds or probes any API-key or subscription channel:
  1. Upstream model IDs returned by `/v1/models` or `/v1beta/models` (or explicit
     subscription model lists) are normalized and deduplicated against existing
     `DEFAULT_PRICES` + `RelayModelPrice` rows.
  2. Any model not yet in the Model Plaza is automatically registered into
     `RelayModelPrice` so it appears in `/v1/pricing`, `/v1/models`, and the
     portal Model Plaza without duplication.
  3. If a newly discovered model's provider has no avatar image in
     `static/characters/` or persistent `custom_avatars_dir()`, an ops alert is
     dispatched and the missing provider is surfaced in `/admin` for one-click
     avatar upload.
"""

from __future__ import annotations

import os
import re
from pathlib import Path
from typing import Any

from sqlalchemy.orm import Session

from app.alerts import send_ops_alert
from app.engine import pricing
from app.models import RelayChannel, RelayModelPrice

_BASE_DIR = Path(__file__).resolve().parent.parent.parent
_BUILTIN_AVATARS_DIR = _BASE_DIR / "static" / "characters"
_AVATAR_EXTS = (".webp", ".png", ".jpg", ".jpeg", ".svg")
_SAFE_MODEL_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:/@-]{1,95}$")
_SAFE_SLUG_RE = re.compile(r"^[a-z0-9][a-z0-9_-]{0,31}$")

_KNOWN_PROVIDER_RULES: tuple[tuple[tuple[str, ...], str, str], ...] = (
    (("claude",), "claude", "Anthropic"),
    (("gpt-", "gpt4", "gpt5", "gpt6", "chatgpt", "text-embedding", "o1-", "o3-", "o4-"), "gpt", "OpenAI"),
    (("gemini", "gemma"), "gemini", "Google"),
    (("deepseek",), "deepseek", "DeepSeek"),
    (("grok",), "grok", "xAI"),
    (("qwen", "qwq"), "qwen", "Qwen"),
    (("kimi", "moonshot"), "kimi", "Moonshot"),
    (("glm-", "chatglm"), "glm", "Zhipu"),
    (("llama", "meta-llama"), "meta", "Meta"),
    (("mistral", "mixtral", "codestral", "pixtral"), "mistral", "Mistral"),
    (("minimax", "abab"), "minimax", "MiniMax"),
    (("doubao", "seed-"), "doubao", "ByteDance"),
    (("yi-",), "yi", "01.AI"),
    (("step-",), "step", "StepFun"),
    (("command-", "cohere"), "cohere", "Cohere"),
)


def custom_avatars_dir() -> Path:
    """Return persistent directory for operator-uploaded plaza avatars."""
    env_dir = (os.environ.get("CUSTOM_AVATARS_DIR") or "").strip()
    if env_dir:
        p = Path(env_dir)
    elif Path("/data").is_dir():
        p = Path("/data/avatars")
    else:
        p = _BASE_DIR / "data" / "avatars"
    p.mkdir(parents=True, exist_ok=True)
    return p


def sanitize_provider_slug(raw: str) -> str:
    cleaned = re.sub(r"[^a-z0-9_-]+", "", (raw or "").strip().lower())
    return cleaned[:32] if _SAFE_SLUG_RE.fullmatch(cleaned[:32]) else ""


def infer_provider_slug(model_id: str, protocol: str = "openai") -> tuple[str, str]:
    """Infer `(provider_slug, display_name)` from a model ID."""
    m = (model_id or "").strip().lower()
    if not m:
        return ("gpt", "OpenAI") if protocol == "openai" else (("gemini", "Google") if protocol == "gemini" else ("claude", "Anthropic"))

    # Exact short OpenAI reasoning ids (`o1`, `o3`, `o4`)
    if m in {"o1", "o3", "o4"}:
        return "gpt", "OpenAI"

    # Strip vendor namespace prefix if present (e.g. `openai/gpt-4o`, `deepseek-ai/deepseek-r1`)
    vendor_prefix = ""
    bare = m
    if "/" in m:
        vendor_prefix, bare = m.split("/", 1)
        bare = bare.rsplit("/", 1)[-1]

    for prefixes, slug, display in _KNOWN_PROVIDER_RULES:
        for p in prefixes:
            if bare.startswith(p) or p in bare or (vendor_prefix and p in vendor_prefix):
                return slug, display

    # Unknown provider: derive slug from vendor namespace or first token before `-` / `_`
    raw_slug = vendor_prefix or re.split(r"[-_.:@]", bare, maxsplit=1)[0]
    slug = sanitize_provider_slug(raw_slug)
    if slug and len(slug) >= 2:
        return slug, slug.upper() if len(slug) <= 3 else slug.title()

    if protocol == "anthropic":
        return "claude", "Anthropic"
    if protocol == "gemini":
        return "gemini", "Google"
    return "gpt", "OpenAI"


def _find_avatar_file(directory: Path, slug: str) -> str | None:
    if not slug or not directory.is_dir():
        return None
    for ext in _AVATAR_EXTS:
        cand = directory / f"{slug}{ext}"
        if cand.is_file():
            return cand.name
    return None


def resolve_model_avatar(model_id: str, protocol: str = "openai") -> tuple[str, str, str, bool]:
    """Return `(provider_slug, provider_display, avatar_url, is_missing)`."""
    slug, display = infer_provider_slug(model_id, protocol)
    custom_name = _find_avatar_file(custom_avatars_dir(), slug)
    if custom_name:
        return slug, display, f"/media/avatars/{custom_name}", False
    builtin_name = _find_avatar_file(_BUILTIN_AVATARS_DIR, slug)
    if builtin_name:
        return slug, display, f"/static/characters/{builtin_name}", False

    # Visual fallback so the plaza never renders a broken <img>, while flagging is_missing=True
    if protocol == "gemini":
        fallback = "/static/characters/gemini.webp"
    elif protocol == "anthropic":
        fallback = "/static/characters/claude.webp"
    else:
        fallback = "/static/characters/gpt.webp"
    return slug, display, fallback, True


def extract_discovered_model_ids(protocol: str, payload: Any) -> list[str]:
    """Extract clean, deduplicated model IDs from OpenAI/Anthropic/Gemini model catalog JSON."""
    if not isinstance(payload, dict):
        return []
    raw_ids: list[str] = []
    if protocol == "gemini" and isinstance(payload.get("models"), list):
        for item in payload["models"]:
            if isinstance(item, dict):
                name = str(item.get("name") or "").strip()
                if name.startswith("models/"):
                    name = name[7:]
                if name:
                    raw_ids.append(name)
    elif isinstance(payload.get("data"), list):
        for item in payload["data"]:
            if isinstance(item, dict):
                mid = str(item.get("id") or "").strip()
                if mid:
                    raw_ids.append(mid)
            elif isinstance(item, str) and item.strip():
                raw_ids.append(item.strip())
    elif isinstance(payload.get("models"), list):
        for item in payload["models"]:
            if isinstance(item, dict):
                mid = str(item.get("id") or item.get("name") or "").strip()
                if mid:
                    raw_ids.append(mid)
            elif isinstance(item, str) and item.strip():
                raw_ids.append(item.strip())

    seen: set[str] = set()
    clean: list[str] = []
    for raw in raw_ids:
        mid = raw.strip()
        if not mid or mid == "*" or not _SAFE_MODEL_RE.fullmatch(mid):
            continue
        low = mid.lower()
        if low in seen:
            continue
        seen.add(low)
        clean.append(mid)
    return clean


def _infer_model_protocol(model_id: str, channel_protocol: str) -> str:
    m = (model_id or "").strip().lower()
    if m.startswith("claude") or "/claude" in m:
        return "anthropic" if channel_protocol == "anthropic" else channel_protocol
    if m.startswith("gemini") or "/gemini" in m:
        return "gemini" if channel_protocol == "gemini" else channel_protocol
    return channel_protocol or "openai"


def list_missing_plaza_avatars(db: Session) -> list[dict[str, Any]]:
    """Return plaza & pending-discovery models grouped by provider_slug that lack a dedicated avatar."""
    grouped: dict[str, dict[str, Any]] = {}
    seen_patterns: set[str] = set()
    entries: list[tuple[str, str]] = []
    for spec in pricing._load_prices(db):
        low = spec.model_pattern.lower()
        if low not in seen_patterns:
            seen_patterns.add(low)
            entries.append((spec.model_pattern, spec.protocol))
    for row in db.query(RelayModelPrice).all():
        low = row.model_pattern.lower()
        if low not in seen_patterns:
            seen_patterns.add(low)
            entries.append((row.model_pattern, row.protocol))
    for pat, proto in entries:
        slug, display, _, is_missing = resolve_model_avatar(pat, proto)
        if not is_missing:
            continue
        entry = grouped.setdefault(slug, {"provider_slug": slug, "provider_name": display, "models": []})
        if pat not in entry["models"]:
            entry["models"].append(pat)
    out = []
    for slug in sorted(grouped.keys()):
        item = grouped[slug]
        out.append({
            "provider_slug": item["provider_slug"],
            "provider_name": item["provider_name"],
            "models": item["models"][:20],
            "count": len(item["models"]),
        })
    return out


def sync_discovered_models_to_plaza(
    db: Session,
    *,
    channel: RelayChannel,
    model_ids: list[str],
    notify: bool = True,
) -> dict[str, Any]:
    """Idempotently add newly discovered models to `RelayModelPrice` and alert on missing avatars."""
    clean_ids: list[str] = []
    seen_in: set[str] = set()
    for raw in model_ids or []:
        mid = str(raw or "").strip()
        if not mid or mid == "*" or "*" in mid or not _SAFE_MODEL_RE.fullmatch(mid):
            continue
        low = mid.lower()
        if low in seen_in:
            continue
        seen_in.add(low)
        clean_ids.append(mid)

    if not clean_ids:
        return {"discovered": 0, "added": [], "skipped_existing": 0, "missing_avatars": []}

    existing_patterns = {p.model_pattern.lower() for p in pricing.DEFAULT_PRICES}
    for (pat,) in db.query(RelayModelPrice.model_pattern).all():
        if pat:
            existing_patterns.add(pat.lower())

    added_ids: list[str] = []
    skipped = 0
    newly_missing_by_slug: dict[str, list[str]] = {}

    for mid in clean_ids:
        low = mid.lower()
        if low in existing_patterns:
            skipped += 1
            continue
        proto = _infer_model_protocol(mid, channel.protocol)
        ref = pricing.resolve_price(mid, db=db)
        db.add(
            RelayModelPrice(
                model_pattern=low,
                protocol=proto,
                input_per_1m=ref.input_per_1m,
                output_per_1m=ref.output_per_1m,
                cache_write_per_1m=ref.cache_write_per_1m,
                cache_read_per_1m=ref.cache_read_per_1m,
                retail_multiplier=ref.retail_multiplier,
                active=False,
            )
        )
        existing_patterns.add(low)
        added_ids.append(low)

        slug, _, _, is_missing = resolve_model_avatar(low, proto)
        if is_missing:
            newly_missing_by_slug.setdefault(slug, []).append(low)

    if added_ids:
        db.commit()
        pricing.invalidate_price_cache()

    missing_summary = [
        {"provider_slug": slug, "models": mods[:10], "count": len(mods)}
        for slug, mods in sorted(newly_missing_by_slug.items())
    ]

    if notify and missing_summary:
        slug_list = ", ".join(f"{item['provider_slug']} ({item['count']}个)" for item in missing_summary[:8])
        sample_models = ", ".join(m for item in missing_summary[:4] for m in item["models"][:3])
        send_ops_alert(
            "后台模型管理新探测到模型缺少头像，请上传",
            f"渠道 [{channel.name}] 自动探测到 {len(added_ids)} 个新模型并已加入后台待上架列表，其中以下厂商/系列缺少头像：{slug_list}（示例：{sample_models}）。请前往 /admin → 模型定价与管理 上传头像并审核上架。",
            severity="warning",
            dedup_key=f"relay:missing_avatar:{','.join(sorted(newly_missing_by_slug.keys()))[:80]}",
            cooldown_seconds=1800,
            metadata={"channel_id": channel.id, "added_count": len(added_ids), "missing_providers": list(newly_missing_by_slug.keys())},
        )

    return {
        "discovered": len(clean_ids),
        "added": added_ids,
        "skipped_existing": skipped,
        "missing_avatars": missing_summary,
    }
