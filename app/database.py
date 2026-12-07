"""SQLAlchemy 2.0 database engine & session factory (SQLite WAL dev / PostgreSQL prod)."""

from __future__ import annotations

from pathlib import Path
from typing import Iterator

from sqlalchemy import create_engine, event
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker

from app.config import resolve_database_url, settings


class Base(DeclarativeBase):
    pass


def _make_engine(url: str):
    eff_url = resolve_database_url(url)
    if eff_url.startswith("sqlite"):
        db_file = eff_url.replace("sqlite:////", "/", 1) if eff_url.startswith("sqlite:////") else eff_url.replace("sqlite:///", "", 1)
        if db_file and db_file != ":memory:":
            Path(db_file).parent.mkdir(parents=True, exist_ok=True)
        eng = create_engine(eff_url, connect_args={"check_same_thread": False, "timeout": 20}, future=True)

        @event.listens_for(eng, "connect")
        def _sqlite_pragmas(dbapi_conn, _record):
            cur = dbapi_conn.cursor()
            try:
                cur.execute("PRAGMA journal_mode=WAL")
                cur.execute("PRAGMA synchronous=NORMAL")
                cur.execute("PRAGMA busy_timeout=15000")
                cur.execute("PRAGMA cache_size=-64000")
                cur.execute("PRAGMA temp_store=MEMORY")
                cur.execute("PRAGMA mmap_size=268435456")
                cur.execute("PRAGMA journal_size_limit=67108864")
            except Exception:  # noqa: BLE001
                pass
            finally:
                cur.close()

        return eng
    return create_engine(
        eff_url,
        pool_pre_ping=True,
        pool_size=max(1, settings.db_pool_size),
        max_overflow=max(0, settings.db_max_overflow),
        pool_recycle=max(300, int(settings.db_pool_recycle_sec or 1800)),
        pool_timeout=15,
        future=True,
    )


engine = _make_engine(settings.database_url)
SessionLocal = sessionmaker(bind=engine, autoflush=False, autocommit=False, expire_on_commit=False)


def init_db() -> None:
    import app.models  # noqa: F401
    from app.migrations import apply_migrations, schema_transaction, seed_default_groups

    with schema_transaction(engine) as conn:
        Base.metadata.create_all(bind=conn)
        apply_migrations(conn)
        with Session(bind=conn) as db:
            seed_default_groups(db)


def get_db() -> Iterator[Session]:
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
