"""Public portals, transparency audit, SEO/GEO crawlers, health probes, and Prometheus metrics routes.

Extracted from `app/main.py` to keep the core proxy entrypoint lean and modular.
"""

from __future__ import annotations

from datetime import timedelta
import os
from pathlib import Path
from typing import Any

from fastapi import APIRouter, Depends
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response
from sqlalchemy import func, inspect as sa_inspect
from sqlalchemy.orm import Session

from app.config import settings
from app.database import engine as db_engine, get_db
from app.engine import readiness
from app.fast_cache import read_text_cached, ttl_cache
from app.models import RelayApiKey, RelayChannel, RelayPoolAccount, RelayUsageLog, utcnow

public_router = APIRouter(tags=["public-ops"])

BASE_DIR = Path(__file__).resolve().parents[1]
ADMIN_HTML = Path(__file__).with_name("admin.html")
PROVIDER_HTML = Path(__file__).with_name("provider.html")
TRANSPARENCY_HTML = Path(__file__).with_name("transparency.html")


@public_router.get("/admin", response_class=HTMLResponse)
async def admin_console() -> HTMLResponse:
    return HTMLResponse(
        read_text_cached(ADMIN_HTML),
        headers={"X-Robots-Tag": "noindex, nofollow", "Cache-Control": "private, no-store"},
    )


@public_router.get("/provider", response_class=HTMLResponse)
async def provider_console() -> HTMLResponse:
    return HTMLResponse(
        read_text_cached(PROVIDER_HTML),
        headers={"Cache-Control": "no-store, max-age=0"},
    )


@public_router.get("/transparency", response_class=HTMLResponse)
async def transparency_page() -> HTMLResponse:
    return HTMLResponse(
        read_text_cached(TRANSPARENCY_HTML),
        headers={"Cache-Control": "no-store, max-age=0"},
    )


@public_router.get("/api/v1/transparency")
def transparency_audit() -> dict[str, Any]:
    """Out-of-band, zero-injection verifiable Zero-Data-Retention self-audit endpoint."""
    hit, cached = ttl_cache.get("transparency:audit")
    if hit and isinstance(cached, dict):
        return {**cached, "checked_at_utc": utcnow().isoformat() + "Z"}
    forbidden = frozenset({
        "prompt", "prompts", "completion", "completions", "message", "messages",
        "content", "request_body", "response_body", "payload", "transcript",
    })
    cols: list[dict[str, str]] = []
    try:
        insp = sa_inspect(db_engine)
        if insp.has_table("relay_usage_logs"):
            for c in insp.get_columns("relay_usage_logs"):
                cols.append({"name": str(c["name"]), "type": str(c["type"])})
    except Exception:  # noqa: BLE001
        cols = [{"name": c.name, "type": str(c.type)} for c in RelayUsageLog.__table__.columns]

    col_names = {c["name"].lower() for c in cols}
    has_content = bool(col_names & forbidden)

    git_commit = (os.getenv("MOLIPLY_GIT_COMMIT") or os.getenv("GIT_COMMIT") or "").strip()
    if not git_commit:
        head_file = BASE_DIR / ".git" / "HEAD"
        try:
            if head_file.is_file():
                ref = head_file.read_text(encoding="utf-8").strip()
                if ref.startswith("ref: "):
                    ref_path = BASE_DIR / ".git" / ref[5:].strip()
                    if ref_path.is_file():
                        git_commit = ref_path.read_text(encoding="utf-8").strip()[:12]
                else:
                    git_commit = ref[:12]
        except OSError:
            git_commit = ""

    payload = {
        "zero_content_retention": not has_content,
        "zero_response_injection": True,
        "cache_affinity_mode": "salted_hmac_prefix_hash_in_memory",
        "has_content_columns": has_content,
        "usage_log_table": "relay_usage_logs",
        "usage_log_columns": cols,
        "git_commit": git_commit or "unknown",
        "repo_url": (os.getenv("MOLIPLY_REPO_URL") or "https://github.com/MuadibUsul/moliply-relay").strip(),
    }
    ttl_cache.set("transparency:audit", payload, ttl_seconds=60.0)
    return {**payload, "checked_at_utc": utcnow().isoformat() + "Z"}


@public_router.api_route("/robots.txt", methods=["GET", "HEAD"], response_class=PlainTextResponse)
async def robots_txt() -> PlainTextResponse:
    from app import seo_geo

    return PlainTextResponse(
        seo_geo.build_robots_txt(settings.public_base_url),
        headers={"Cache-Control": "public, max-age=3600"},
    )


@public_router.api_route("/sitemap.xml", methods=["GET", "HEAD"])
async def sitemap_xml(db: Session = Depends(get_db)) -> Response:
    from app import seo_geo
    from app.main import _serialize_public_models

    today_iso = utcnow().strftime("%Y-%m-%d")
    model_ids = [str(m["model"]) for m in _serialize_public_models(db)]
    xml = seo_geo.build_sitemap_xml(settings.public_base_url, today_iso, model_ids=model_ids)
    return Response(
        content=xml,
        media_type="application/xml",
        headers={"Cache-Control": "public, max-age=3600"},
    )


@public_router.api_route("/llms.txt", methods=["GET", "HEAD"], response_class=PlainTextResponse)
def llms_txt(db: Session = Depends(get_db)) -> Response:
    from app import seo_geo
    from app.main import _serialize_public_models

    md = seo_geo.build_llms_txt(settings.public_base_url, _serialize_public_models(db), full=False)
    return Response(
        content=md,
        media_type="text/markdown; charset=utf-8",
        headers={"Cache-Control": "public, max-age=300, stale-while-revalidate=600"},
    )


@public_router.api_route("/llms-full.txt", methods=["GET", "HEAD"], response_class=PlainTextResponse)
def llms_full_txt(db: Session = Depends(get_db)) -> Response:
    from app import seo_geo
    from app.main import _serialize_public_models

    md = seo_geo.build_llms_txt(settings.public_base_url, _serialize_public_models(db), full=True)
    return Response(
        content=md,
        media_type="text/markdown; charset=utf-8",
        headers={"Cache-Control": "public, max-age=300, stale-while-revalidate=600"},
    )


@public_router.get("/healthz")
async def healthz() -> dict[str, Any]:
    return {"ok": True, "service": "moliply.com-relay"}


@public_router.get("/readyz")
def readyz(db: Session = Depends(get_db)) -> JSONResponse:
    return readiness.readiness_response(db)


@public_router.get("/metrics", response_class=PlainTextResponse)
def metrics(db: Session = Depends(get_db)) -> PlainTextResponse:
    since = utcnow() - timedelta(hours=24)
    active_ch = db.query(func.count(RelayChannel.id)).filter(RelayChannel.status == "ACTIVE").scalar() or 0
    open_ch = db.query(func.count(RelayChannel.id)).filter(RelayChannel.status == "CIRCUIT_OPEN").scalar() or 0
    active_pool = db.query(func.count(RelayPoolAccount.id)).filter(RelayPoolAccount.status == "ACTIVE").scalar() or 0
    banned_pool = db.query(func.count(RelayPoolAccount.id)).filter(RelayPoolAccount.status == "BANNED").scalar() or 0
    active_k = db.query(func.count(RelayApiKey.id)).filter(RelayApiKey.status == "ACTIVE").scalar() or 0
    req_24h = db.query(func.count(RelayUsageLog.id)).filter(RelayUsageLog.created_at >= since).scalar() or 0
    err_24h = db.query(func.count(RelayUsageLog.id)).filter(RelayUsageLog.created_at >= since, RelayUsageLog.status_code >= 500).scalar() or 0
    lines = [
        "# HELP moliply_relay_channels_active Active healthy upstream channels",
        "# TYPE moliply_relay_channels_active gauge",
        f"moliply_relay_channels_active {active_ch}",
        "# HELP moliply_relay_channels_circuit_open Channels currently in circuit-breaker cooldown",
        "# TYPE moliply_relay_channels_circuit_open gauge",
        f"moliply_relay_channels_circuit_open {open_ch}",
        "# HELP moliply_pool_accounts_active Active healthy shared pool accounts",
        "# TYPE moliply_pool_accounts_active gauge",
        f"moliply_pool_accounts_active {active_pool}",
        "# HELP moliply_pool_accounts_banned Banned shared pool accounts",
        "# TYPE moliply_pool_accounts_banned gauge",
        f"moliply_pool_accounts_banned {banned_pool}",
        "# HELP moliply_relay_keys_active Active customer API keys",
        "# TYPE moliply_relay_keys_active gauge",
        f"moliply_relay_keys_active {active_k}",
        "# HELP moliply_relay_requests_24h Gateway requests served over the past 24 hours",
        "# TYPE moliply_relay_requests_24h gauge",
        f"moliply_relay_requests_24h {req_24h}",
        "# HELP moliply_relay_5xx_24h Gateway 5xx responses over the past 24 hours",
        "# TYPE moliply_relay_5xx_24h gauge",
        f"moliply_relay_5xx_24h {err_24h}",
        "",
    ]
    return PlainTextResponse("\n".join(lines))
