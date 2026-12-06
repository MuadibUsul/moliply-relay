"""Observe native stream outcomes without rewriting the upstream response."""

import asyncio
import codecs
import json
import time
from collections.abc import AsyncGenerator, AsyncIterator, Awaitable, Callable
from dataclasses import dataclass

import httpx
from anyio import CancelScope
from starlette.responses import StreamingResponse
from starlette.types import Send

from app.engine import adapters


_STREAM_END = object()
_SSE_KEEPALIVE_BYTES = b": keep-alive\n\n"


@dataclass(slots=True)
class _StreamError:
    exc: BaseException


class UpstreamStreamPump:
    """Decouples upstream chunk reading from downstream keep-alive waits.

    Uses a background Producer task pushing into a bounded `asyncio.Queue(maxsize=64)`
    so downstream `asyncio.wait_for(queue.get(), timeout=keepalive_interval)` NEVER
    cancels the underlying `httpx` async iterator.
    """

    def __init__(self, source: AsyncIterator[bytes], *, queue_size: int = 64) -> None:
        self._source = source
        self._queue: asyncio.Queue[object] = asyncio.Queue(maxsize=max(1, int(queue_size)))
        self._task: asyncio.Task[None] | None = None
        self._closed = False

    def start(self) -> None:
        if self._task is None:
            self._task = asyncio.create_task(self._produce())

    async def _produce(self) -> None:
        try:
            async for chunk in self._source:
                if chunk:
                    await self._queue.put(chunk)
            await self._queue.put(_STREAM_END)
        except asyncio.CancelledError:
            raise
        except BaseException as exc:  # noqa: BLE001
            await self._queue.put(_StreamError(exc))

    async def preflight_first_chunk(self, timeout: float) -> tuple[str, bytes | None]:
        """Inspect the first upstream chunk before committing downstream.

        Returns:
          - ``("chunk", data)`` when the first chunk arrives
          - ``("eof", None)`` when the upstream closes cleanly with empty body
          - ``("timeout", None)`` when the upstream is still silent after ``timeout``
        Raises the upstream exception if reading fails before any byte is received.
        """
        self.start()
        try:
            item = await asyncio.wait_for(self._queue.get(), timeout=max(0.01, float(timeout)))
        except asyncio.TimeoutError:
            return "timeout", None
        if item is _STREAM_END:
            return "eof", None
        if isinstance(item, _StreamError):
            raise item.exc
        return "chunk", item  # type: ignore[return-value]

    async def close(self) -> None:
        if self._closed:
            return
        self._closed = True
        task = self._task
        if task is not None and not task.done():
            task.cancel()
            try:
                await task
            except asyncio.CancelledError:
                pass
            except BaseException:  # noqa: BLE001
                pass
        aclose = getattr(self._source, "aclose", None)
        if callable(aclose):
            try:
                await aclose()
            except BaseException:  # noqa: BLE001
                pass

    async def iter_chunks(
        self,
        *,
        keepalive_interval: float = 15.0,
        is_sse: bool = True,
        initial_visible: bytes | None = None,
        initial_keepalive: bool = False,
        transform: Callable[[bytes], bytes] | None = None,
        on_visible: Callable[[bytes], None] | None = None,
        on_flush: Callable[[], bytes] | None = None,
        on_tick: Callable[[], Awaitable[None]] | None = None,
    ) -> AsyncGenerator[bytes, None]:
        """Yield downstream bytes with frame-boundary-safe SSE keep-alive comments."""
        self.start()
        interval = max(0.05, float(keepalive_interval or 15.0))
        at_frame_boundary = True
        tail_buf = b""

        def _update_boundary(data: bytes) -> None:
            nonlocal tail_buf, at_frame_boundary
            tail_buf = (tail_buf + data)[-4:]
            at_frame_boundary = tail_buf.endswith(b"\n\n") or tail_buf.endswith(b"\r\n\r\n")

        try:
            if initial_keepalive and is_sse:
                yield _SSE_KEEPALIVE_BYTES
            if initial_visible:
                _update_boundary(initial_visible)
                yield initial_visible

            while True:
                try:
                    item = await asyncio.wait_for(self._queue.get(), timeout=interval)
                except asyncio.TimeoutError:
                    if on_tick is not None:
                        await on_tick()
                    if is_sse and at_frame_boundary:
                        yield _SSE_KEEPALIVE_BYTES
                    continue

                if item is _STREAM_END:
                    break
                if isinstance(item, _StreamError):
                    raise item.exc

                raw_chunk: bytes = item  # type: ignore[assignment]
                visible = transform(raw_chunk) if transform is not None else raw_chunk
                if visible:
                    if on_visible is not None:
                        on_visible(visible)
                    _update_boundary(visible)
                    yield visible
                if on_tick is not None:
                    await on_tick()

            if on_flush is not None:
                tail = on_flush()
                if tail:
                    if on_visible is not None:
                        on_visible(tail)
                    _update_boundary(tail)
                    yield tail
        finally:
            await self.close()


class RelayStreamingResponse(StreamingResponse):
    def __init__(self, body: AsyncGenerator[bytes, None], finalize: Callable[[str], Awaitable[None]], **kwargs):
        super().__init__(body, **kwargs)
        self._body = body
        self._finalize = finalize

    async def stream_response(self, send: Send) -> None:
        interruption = ""
        try:
            await super().stream_response(send)
        except httpx.HTTPError:
            interruption = "stream_upstream_error"
            raise
        except (asyncio.CancelledError, GeneratorExit, OSError):
            interruption = "client_disconnected"
            raise
        finally:
            with CancelScope(shield=True):
                try:
                    await self._body.aclose()
                finally:
                    await self._finalize(interruption)


class StreamMonitor:
    def __init__(self, protocol: str, path: str, started_at: float, content_type: str = ""):
        self.protocol = protocol
        self.path = path
        self.started_at = started_at
        self.usage = adapters.UsageSummary()
        self.ttft_ms = 0
        self.has_final_usage = False
        self._buffer = ""
        self._utf8 = codecs.getincrementaldecoder("utf-8")(errors="replace")
        self._json_stream = protocol == "gemini" and content_type.partition(";")[0].strip().lower() == "application/json"
        self._json_decoder = json.JSONDecoder() if self._json_stream else None
        self._json_array: bool | None = None
        self._json_closed = False
        self._completed = False
        self._upstream_error = False
        self.upstream_error_code = ""

    @property
    def is_upstream_error(self) -> bool:
        return self._upstream_error

    def add(self, chunk: bytes) -> None:
        if not self.ttft_ms:
            self.ttft_ms = max(1, int((time.monotonic() - self.started_at) * 1000))
        self._consume(self._utf8.decode(chunk))

    def _consume(self, text: str) -> None:
        self._buffer += text
        if self._json_decoder is not None:
            self._read_json()
            return
        lines = self._buffer.split("\n")
        self._buffer = lines.pop()
        for line in lines:
            self._read_line(line)

    def finish(self, status: int, interruption: str) -> str:
        self._consume(self._utf8.decode(b"", final=True))
        if self._buffer and not self._json_stream:
            self._read_line(self._buffer)
        if status >= 400 or self._upstream_error:
            return "stream_upstream_error"
        if self._completed and (not self._json_stream or self._json_closed):
            return ""
        return interruption or "stream_incomplete"

    def _read_json(self) -> None:
        self._buffer = self._buffer.lstrip()
        if self._json_array is None and self._buffer:
            self._json_array = self._buffer.startswith("[")
            if self._json_array:
                self._buffer = self._buffer[1:]
        while self._buffer and not self._json_closed:
            self._buffer = self._buffer.lstrip(" ,\t\r\n")
            if self._json_array and self._buffer.startswith("]"):
                self._json_closed = True
                break
            try:
                obj, end = self._json_decoder.raw_decode(self._buffer)
            except (ValueError, RecursionError):
                return
            self._record(obj, self._buffer[:end])
            self._buffer = self._buffer[end:]
            self._json_closed = not self._json_array
        if self._json_closed:
            self._buffer = ""

    def _read_line(self, raw: str) -> None:
        line = raw.strip()
        if line == "event: error":
            self._upstream_error = True
        if not line.startswith("data:"):
            return
        data = line[5:].strip()
        if data == "[DONE]":
            self._completed |= self.protocol == "openai" and self.path.endswith("/chat/completions")
            return
        try:
            obj = json.loads(data)
        except (ValueError, RecursionError):
            return
        self._record(obj, data)

    def _record(self, obj: object, data: str) -> None:
        if not isinstance(obj, dict):
            return
        kind = obj.get("type")
        if obj.get("error") or kind in ("error", "response.failed"):
            self._upstream_error = True
            response = obj.get("response")
            error = response.get("error") if isinstance(response, dict) else obj.get("error")
            code = error.get("code") if isinstance(error, dict) else obj.get("code")
            if isinstance(code, str) and len(code) <= 80:
                self.upstream_error_code = code
        elif self.protocol == "anthropic":
            self._completed |= kind == "message_stop"
        elif self.protocol == "gemini":
            candidates = obj.get("candidates")
            if isinstance(candidates, list):
                self._completed |= any(
                    isinstance(c, dict) and isinstance(c.get("finishReason"), str)
                    and c.get("finishReason") not in ("", "FINISH_REASON_UNSPECIFIED")
                    for c in candidates
                )
            feedback = obj.get("promptFeedback")
            if isinstance(feedback, dict) and feedback.get("blockReason"):
                self._completed = True
        elif self.path.endswith("/responses"):
            self._completed |= kind in ("response.completed", "response.incomplete")
        try:
            adapters.update_usage_from_sse_line(self.protocol, f"data: {data}", self.usage)
        except (TypeError, ValueError, AttributeError, RecursionError):
            return

        usage = obj.get("usage")
        if self.protocol == "anthropic" and kind == "message_delta":
            delta = obj.get("delta")
            self.has_final_usage |= isinstance(delta, dict) and bool(delta.get("stop_reason")) and isinstance(usage, dict) and "output_tokens" in usage
        elif self.protocol == "gemini":
            self.has_final_usage |= self._completed and isinstance(obj.get("usageMetadata"), dict)
        elif self.path.endswith("/chat/completions"):
            self.has_final_usage |= isinstance(usage, dict) and "completion_tokens" in usage
        elif self._completed:
            response = obj.get("response")
            self.has_final_usage |= isinstance(response, dict) and isinstance(response.get("usage"), dict)
