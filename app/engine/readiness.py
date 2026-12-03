"""Read-only dependency checks for the deployment readiness probe."""

from fastapi.responses import JSONResponse
from redis.exceptions import RedisError
from sqlalchemy import text
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session

from app.config import settings
from app.engine.state_store import state_store
from app.migrations import MIGRATIONS

_EXPECTED_SCHEMA = {version for version, _, _ in MIGRATIONS}


def readiness_response(db: Session) -> JSONResponse:
    database, schema, redis = "unavailable", "unknown", "disabled"
    try:
        db.execute(text("SELECT 1"))
    except SQLAlchemyError:
        pass
    else:
        database = "ready"
        try:
            applied = set(db.execute(text("SELECT version FROM relay_schema_migrations")).scalars())
            schema = "ready" if applied == _EXPECTED_SCHEMA else "mismatch"
        except SQLAlchemyError:
            schema = "unavailable"

    if settings.redis_url.strip():
        redis = "unavailable"
        try:
            client = state_store._client()
            if client is not None and client.ping():
                redis = "ready"
        except RedisError:
            pass

    ready = database == "ready" and schema == "ready" and redis in {"ready", "disabled"}
    return JSONResponse(
        {"ok": ready, "checks": {"database": database, "schema": schema, "redis": redis}},
        status_code=200 if ready else 503,
    )
