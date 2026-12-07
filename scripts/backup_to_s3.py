#!/usr/bin/env python3
"""Automated online database backup + S3 / Cloudflare R2 offsite uploader.

Supports:
  - SQLite online hot backup via stdlib `sqlite3.Connection.backup()` (WAL-safe, zero lock stall)
  - PostgreSQL custom dump via `pg_dump --format=custom --no-owner`
  - Gzip compression + SHA-256 integrity manifest (`.sha256`)
  - Pure-Python AWS Signature V4 (`PUT`) upload to S3 / Cloudflare R2 / MinIO (zero boto3 bloat)
  - Local retention pruning + `--verify-restore <archive.gz>` self-test mode
"""

from __future__ import annotations

import argparse
import datetime as dt
import gzip
import hashlib
import hmac
import os
import pathlib
import shutil
import sqlite3
import subprocess
import sys
import tempfile
from urllib.parse import urlparse

import httpx
from sqlalchemy.engine import make_url

ROOT = pathlib.Path(__file__).resolve().parents[1]
if str(ROOT) not in sys.path:
    sys.path.insert(0, str(ROOT))

from app.config import resolve_database_url, settings


def _sha256_file(path: pathlib.Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def create_online_snapshot(database_url: str, out_dir: pathlib.Path, *, tag: str = "") -> tuple[pathlib.Path, pathlib.Path]:
    """Create a compressed DB backup and its `.sha256` manifest."""
    out_dir.mkdir(parents=True, exist_ok=True)
    ts = tag or dt.datetime.now(dt.timezone.utc).strftime("%Y%m%dT%H%M%S%fZ")
    url = make_url(resolve_database_url(database_url))

    with tempfile.TemporaryDirectory(dir=out_dir) as tmp:
        snap_file = pathlib.Path(tmp) / "snapshot"
        if url.get_backend_name() == "sqlite":
            archive_path = out_dir / f"moliply_relay_{ts}.sqlite3.gz"
            src_file = pathlib.Path(url.database or "").resolve()
            if not src_file.is_file():
                raise FileNotFoundError(f"SQLite DB file not found: {src_file}")
            src_conn = sqlite3.connect(src_file.as_uri() + "?mode=ro", uri=True, timeout=30.0)
            dst_conn = sqlite3.connect(str(snap_file))
            try:
                with dst_conn:
                    src_conn.backup(dst_conn, pages=256, sleep=0.01)
            finally:
                dst_conn.close()
                src_conn.close()

        elif url.get_backend_name() == "postgresql":
            from psycopg2.extensions import make_dsn

            archive_path = out_dir / f"moliply_relay_{ts}.pgdump.gz"
            params = url.translate_connect_args(username="user", database="dbname")
            params.update(url.query)
            env = os.environ.copy()
            if "password" in params:
                env["PGPASSWORD"] = params.pop("password")
            subprocess.run(
                ["pg_dump", "--dbname", make_dsn(**params), "--format=custom", "--no-owner", "--file", str(snap_file)],
                env=env, check=True,
            )
        else:
            raise ValueError("Unsupported database backend for snapshots")

        compressed = pathlib.Path(tmp) / "archive.gz"
        with snap_file.open("rb") as f_in, gzip.open(compressed, "wb", compresslevel=6) as f_out:
            shutil.copyfileobj(f_in, f_out)
        sha_path = archive_path.with_suffix(archive_path.suffix + ".sha256")
        manifest = pathlib.Path(tmp) / "archive.sha256"
        manifest.write_text(f"{_sha256_file(compressed)}  {archive_path.name}\n", encoding="utf-8")
        compressed.replace(archive_path)
        manifest.replace(sha_path)
    return archive_path, sha_path


def verify_sqlite_restore(archive_path: pathlib.Path) -> dict[str, object]:
    """Decompress a `.sqlite3.gz` archive in a temp dir, verify SHA-256 & run `PRAGMA integrity_check`."""
    sha_path = archive_path.with_suffix(archive_path.suffix + ".sha256")
    if sha_path.exists():
        expected = sha_path.read_text(encoding="utf-8").split()[0].strip()
        actual = _sha256_file(archive_path)
        if expected != actual:
            raise ValueError(f"SHA-256 mismatch: expected {expected}, got {actual}")

    with tempfile.TemporaryDirectory() as tmp:
        restored = pathlib.Path(tmp) / "restored.sqlite3"
        with gzip.open(archive_path, "rb") as f_in, restored.open("wb") as f_out:
            shutil.copyfileobj(f_in, f_out)

        conn = sqlite3.connect(str(restored))
        try:
            chk = conn.execute("PRAGMA integrity_check").fetchone()[0]
            tables = [r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'").fetchall()]
        finally:
            conn.close()

    if chk != "ok":
        raise RuntimeError(f"SQLite integrity_check failed: {chk}")
    return {"verified": True, "integrity_check": chk, "tables_count": len(tables), "tables": sorted(tables)}


def _sign_s3_v4_put(
    *,
    endpoint_url: str,
    bucket: str,
    object_key: str,
    payload_hash: str,
    access_key: str,
    secret_key: str,
    region: str = "auto",
) -> tuple[str, dict[str, str]]:
    parsed = urlparse(endpoint_url.rstrip("/"))
    host = parsed.netloc
    base_path = parsed.path.rstrip("/")
    canonical_uri = f"{base_path}/{bucket}/{object_key.lstrip('/')}"
    url = f"{parsed.scheme}://{host}{canonical_uri}"

    now = dt.datetime.now(dt.timezone.utc)
    amz_date = now.strftime("%Y%m%dT%H%M%SZ")
    date_stamp = now.strftime("%Y%m%d")

    canonical_headers = f"host:{host}\nx-amz-content-sha256:{payload_hash}\nx-amz-date:{amz_date}\n"
    signed_headers = "host;x-amz-content-sha256;x-amz-date"
    canonical_request = f"PUT\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"

    credential_scope = f"{date_stamp}/{region}/s3/aws4_request"
    string_to_sign = (
        f"AWS4-HMAC-SHA256\n{amz_date}\n{credential_scope}\n"
        f"{hashlib.sha256(canonical_request.encode('utf-8')).hexdigest()}"
    )

    def _sign(key: bytes, msg: str) -> bytes:
        return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

    k_date = _sign(("AWS4" + secret_key).encode("utf-8"), date_stamp)
    k_region = _sign(k_date, region)
    k_service = _sign(k_region, "s3")
    k_signing = _sign(k_service, "aws4_request")
    signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()

    headers = {
        "x-amz-date": amz_date,
        "x-amz-content-sha256": payload_hash,
        "Authorization": (
            f"AWS4-HMAC-SHA256 Credential={access_key}/{credential_scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        ),
    }
    return url, headers


def upload_to_s3(local_path: pathlib.Path, *, prefix: str = "moliply-relay-backups") -> str:
    endpoint = settings.backup_s3_endpoint.strip()
    bucket = settings.backup_s3_bucket.strip()
    ak = settings.backup_s3_access_key.strip()
    sk = settings.backup_s3_secret_key.strip()
    region = settings.backup_s3_region.strip() or "auto"
    if not any((endpoint, bucket, ak, sk)):
        return ""
    if not all((endpoint, bucket, ak, sk)):
        raise ValueError("Incomplete backup S3 configuration")

    obj_key = f"{prefix.strip('/')}/{local_path.name}"
    url, headers = _sign_s3_v4_put(
        endpoint_url=endpoint,
        bucket=bucket,
        object_key=obj_key,
        payload_hash=_sha256_file(local_path),
        access_key=ak,
        secret_key=sk,
        region=region,
    )
    headers["Content-Length"] = str(local_path.stat().st_size)
    with httpx.Client(timeout=120.0) as client, local_path.open("rb") as data:
        resp = client.put(url, content=data, headers=headers)
        if not resp.is_success:
            raise RuntimeError(f"S3 PUT failed ({resp.status_code})")
    return f"s3://{bucket}/{obj_key}"


def prune_local_backups(out_dir: pathlib.Path, retention_days: int) -> int:
    if retention_days <= 0 or not out_dir.exists():
        return 0
    cutoff = dt.datetime.now(dt.timezone.utc).timestamp() - retention_days * 86400
    removed = 0
    for p in out_dir.glob("moliply_relay_*"):
        if p.is_file() and p.stat().st_mtime < cutoff:
            p.unlink(missing_ok=True)
            removed += 1
    return removed


def main() -> int:
    parser = argparse.ArgumentParser(description="Create online DB backup and optionally upload to S3/R2.")
    parser.add_argument("--out-dir", type=str, default=str(ROOT / "data" / "backups"))
    parser.add_argument("--verify-restore", type=str, default="", help="Verify an existing .sqlite3.gz archive")
    args = parser.parse_args()

    if args.verify_restore:
        res = verify_sqlite_restore(pathlib.Path(args.verify_restore))
        print("Restore verification passed:", res)
        return 0

    out_dir = pathlib.Path(args.out_dir)
    arch, sha = create_online_snapshot(settings.database_url, out_dir)
    print(f"Created snapshot: {arch} ({arch.stat().st_size} bytes)")
    if str(arch).endswith(".sqlite3.gz"):
        v = verify_sqlite_restore(arch)
        print(f"Self-verified integrity_check={v['integrity_check']} ({v['tables_count']} tables)")

    remote_uri = upload_to_s3(arch)
    if remote_uri:
        upload_to_s3(sha)
        print(f"Uploaded offsite to {remote_uri}")
    pruned = prune_local_backups(out_dir, settings.backup_retention_days)
    if pruned:
        print(f"Pruned {pruned} expired local backup artifacts")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
