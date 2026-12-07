"""High-performance in-memory mtime file cache, TTL cache, and selective ASGI GZip middleware.

Designed for 10x-100x read-path acceleration without touching `/v1/*` or `/v1beta/*` proxy streams.
"""

from __future__ import annotations

from pathlib import Path
import threading
import time
from typing import Any

from starlette.middleware.gzip import GZipMiddleware


class _FileTextCache:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._store: dict[str, tuple[int, int, str]] = {}

    def read_text(self, path: Path) -> str:
        key = str(path)
        st = path.stat()
        sig_mtime = st.st_mtime_ns
        sig_size = st.st_size
        with self._lock:
            hit = self._store.get(key)
            if hit is not None and hit[0] == sig_mtime and hit[1] == sig_size:
                return hit[2]
        text = path.read_text(encoding="utf-8")
        with self._lock:
            self._store[key] = (sig_mtime, sig_size, text)
        return text


class TTLCache:
    def __init__(self) -> None:
        self._lock = threading.Lock()
        self._store: dict[str, tuple[float, Any]] = {}

    def get(self, key: str) -> tuple[bool, Any]:
        now = time.monotonic()
        with self._lock:
            entry = self._store.get(key)
            if entry is None:
                return False, None
            exp, val = entry
            if exp <= now:
                self._store.pop(key, None)
                return False, None
            return True, val

    def set(self, key: str, value: Any, ttl_seconds: float = 10.0) -> None:
        exp = time.monotonic() + max(0.5, float(ttl_seconds))
        with self._lock:
            self._store[key] = (exp, value)

    def invalidate(self, prefix: str = "") -> None:
        with self._lock:
            if not prefix:
                self._store.clear()
                return
            for k in [key for key in self._store if key.startswith(prefix)]:
                self._store.pop(k, None)


_file_cache = _FileTextCache()
ttl_cache = TTLCache()


def read_text_cached(path: Path) -> str:
    """Read UTF-8 file with (mtime_ns, size) memory caching — 0 disk I/O on cache hit."""
    return _file_cache.read_text(path)


class SelectiveGZipMiddleware(GZipMiddleware):
    """Compress ordinary responses while forwarding native inference streams immediately."""

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] == "http":
            if scope["path"].startswith(("/v1/", "/v1beta/", "/api/v1/workspace/playground/")):
                await self.app(scope, receive, send)
                return
        await super().__call__(scope, receive, send)
