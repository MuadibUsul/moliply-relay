import asyncio
from datetime import timedelta
from decimal import Decimal

import httpx
import pytest
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, select
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session

from app.config import settings
from app.crypto import decrypt_text, encrypt_text
from app.database import Base, SessionLocal
from app.engine import accounting, router as channel_router
from app.engine.streams import RelayStreamingResponse, StreamMonitor
from app.main import app
from app.migrations import upgrade
from app.models import RelayApiKey, RelayChannel, RelayCreditReservation, RelayTopupOrder, RelayUsageLog, utcnow


def test_gateway_keeps_caller_trace_and_credentials_out_of_internal_routing(monkeypatch):
    with TestClient(app) as client:
        with SessionLocal() as db:
            key, token = accounting.issue_relay_key(db, credit_limit_usd=Decimal("10"), group_slug="gateway-test")
            db.add(RelayChannel(
                name="Gateway isolation test", protocol="gemini", group_slug="gateway-test",
                base_url="https://upstream.invalid", api_key_enc=encrypt_text("upstream-key"),
                health_check_enabled=False,
            ))
            key_id = key.id
            db.commit()

        seen = []

        async def upstream(self, method, url, *, headers, content):
            seen.append((set(httpx.URL(url).params), httpx.Headers(headers)["x-goog-api-key"] == "upstream-key"))
            return httpx.Response(200, json={"usageMetadata": {"promptTokenCount": 1000, "candidatesTokenCount": 5}})

        monkeypatch.setattr(httpx.AsyncClient, "request", upstream)
        for _ in range(2):
            response = client.post(
                "/v1beta/models/gemini-3.8-flash:generateContent",
                params={"key": token, "alt": "json"}, headers={"x-request-id": "test-trace"},
                json={"contents": [{"parts": [{"text": "hi"}]}], "generationConfig": {"maxOutputTokens": 16}},
            )
            assert response.status_code == 200
        assert seen == [({"alt"}, True)] * 2
        with SessionLocal() as db:
            logs = db.query(RelayUsageLog).filter_by(api_key_id=key_id).all()
            key = db.get(RelayApiKey, key_id)
            assert len(logs) == len({row.request_id for row in logs}) == 2
            assert key.used_usd == sum(row.cost_usd for row in logs) > 0
            assert key.reserved_usd == 0


def test_expired_credit_hold_can_be_recovered_after_volatile_state_loss():
    with TestClient(app):
        with SessionLocal() as db:
            key, _ = accounting.issue_relay_key(db, credit_limit_usd=Decimal("5"))
            key_id = key.id
            db.commit()
            assert accounting.reserve_credit(db, key_id, Decimal("0.25"), req_id="durable-hold")
            db.get(RelayCreditReservation, "durable-hold").expires_at = utcnow() - timedelta(seconds=1)
            db.commit()

        accounting.reset_runtime_state()
        with SessionLocal() as db:
            assert accounting.reap_expired_reservations(db) == 1
            assert accounting.reap_expired_reservations(db) == 0
            assert db.get(RelayApiKey, key_id).reserved_usd == 0


def test_usage_insert_failure_rolls_back_the_debit_and_preserves_the_hold():
    with TestClient(app):
        with SessionLocal() as db:
            key, _ = accounting.issue_relay_key(db, credit_limit_usd=Decimal("5"))
            key_id = key.id
            db.commit()
            assert accounting.reserve_credit(db, key_id, Decimal("0.25"), req_id="atomic-hold")
            with pytest.raises(IntegrityError):
                accounting.settle_credit(db, key_id, req_id="atomic-hold", actual_cost_usd=Decimal("0.20"), usage_log=RelayUsageLog(
                    request_id="atomic-hold", api_key_id=key_id, model="unit-test",
                ))
            db.rollback()
            key = db.get(RelayApiKey, key_id)
            assert key.used_usd == 0 and key.reserved_usd == Decimal("0.25")
            assert accounting.settle_credit(db, key_id, req_id="atomic-hold", actual_cost_usd=Decimal("0.20"), usage_log=RelayUsageLog(
                request_id="atomic-hold", api_key_id=key_id, model="unit-test", protocol="openai", cost_usd=Decimal("0.20"),
            ))
            assert db.query(RelayUsageLog).filter_by(request_id="atomic-hold").count() == 1


def test_stream_health_records_clean_completion_and_incomplete_eof(monkeypatch):
    with TestClient(app) as client:
        with SessionLocal() as db:
            key, token = accounting.issue_relay_key(db, credit_limit_usd=Decimal("10"), group_slug="stream-outcome-test")
            key_id = key.id
            channel = RelayChannel(
                name="Stream outcome test", protocol="anthropic", group_slug="stream-outcome-test",
                base_url="https://stream.invalid", api_key_enc=encrypt_text("stream-test-key"),
                health_check_enabled=False,
            )
            db.add(channel)
            db.commit()
            channel_id = channel.id

        responses = iter((b"", b'data: {"type":"message_stop"}\n\n'))

        async def upstream(self, request, *, stream):
            content = b'data: {"type":"message_start","message":{"usage":{"input_tokens":10}}}\n\n' + next(responses)
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=content, request=request)

        monkeypatch.setattr(httpx.AsyncClient, "send", upstream)
        for _ in range(2):
            assert client.post("/v1/messages", headers={"x-api-key": token}, json={
                "model": "claude-haiku-5-5", "max_tokens": 16, "stream": True,
                "messages": [{"role": "user", "content": "hi"}],
            }).status_code == 200

        with SessionLocal() as db:
            logs = db.query(RelayUsageLog).filter_by(api_key_id=key_id).order_by(RelayUsageLog.id).all()
            assert [row.error_code for row in logs] == ["stream_incomplete", ""]
            assert db.get(RelayChannel, channel_id).consecutive_failures == 0
            assert db.get(RelayApiKey, key_id).reserved_usd == 0


def test_upgrade_encrypts_pending_order_delivery_and_removes_old_redeem_copy(tmp_path):
    engine = create_engine(f"sqlite:///{(tmp_path / 'legacy-orders.sqlite3').as_posix()}")
    table = RelayTopupOrder.__table__
    Base.metadata.create_all(engine)
    upgrade(engine, target="0005_channel_request_paths")
    with Session(engine) as db:
        legacy_key, _ = accounting.issue_relay_key(db, credit_limit_usd=Decimal("5"))
        legacy_key.used_usd = Decimal("1")
        legacy_key.reserved_usd = Decimal("0.25")
        legacy_key_id = legacy_key.id
        db.commit()
    upgrade(engine, target="0006_durable_credit_reservations")
    with Session(engine) as db:
        legacy_key = db.get(RelayApiKey, legacy_key_id)
        assert legacy_key.reserved_usd == 0 and legacy_key.used_usd == Decimal("1")
    key = "sk-moliply-unit-test-key"
    with engine.begin() as conn:
        for method in ("stripe_card", "redeem_code"):
            conn.execute(table.insert().values(
                order_no=method, user_email="test@example.invalid", amount_usd=1,
                status="PAID", payment_method=method, issued_key_plaintext_once=key,
            ))
    assert upgrade(engine, target="0007_protect_order_key_delivery") == ["0007_protect_order_key_delivery"]
    with engine.connect() as conn:
        encrypted = conn.execute(select(table.c.issued_key_plaintext_once).where(table.c.order_no == "stripe_card")).scalar_one()
        redeemed = conn.execute(select(table.c.issued_key_plaintext_once).where(table.c.order_no == "redeem_code")).scalar_one()
    assert encrypted.startswith("enc:") and decrypt_text(encrypted[4:]) == key
    assert redeemed == ""
    assert upgrade(engine) == ["0008_channel_pool_budgets", "0009_operator_analytics", "0010_wise_checkout", "0011_cache_savings_telemetry", "0012_account_pool_channel", "0013_subscription_pool", "0014_crowdsourced_pool_earn", "0015_hardening_constraints", "0016_model_fallback_and_audit", "0017_perf_indexes"]
    assert upgrade(engine) == []
    engine.dispose()


def test_gemini_json_stream_retains_native_framing_and_records_usage(monkeypatch):
    with TestClient(app) as client:
        with SessionLocal() as db:
            key, token = accounting.issue_relay_key(db, credit_limit_usd=Decimal("10"), group_slug="gemini-json-test")
            key_id = key.id
            db.add(RelayChannel(
                name="Gemini native JSON stream test", protocol="gemini", group_slug="gemini-json-test",
                base_url="https://gemini-stream.invalid", api_key_enc=encrypt_text("gemini-test-key"),
                health_check_enabled=False,
            ))
            db.commit()

        chunks = (b'[\n{"candidates":[{"content":{"parts":[{"text":"Hi"}]}}]},',
                  b'{"candidates":[{"finishReason":"STOP"}],"usageMetadata":{"promptTokenCount":1000,"candidatesTokenCount":9}}]')

        class NativeStream(httpx.AsyncByteStream):
            async def __aiter__(self):
                for chunk in chunks:
                    yield chunk

        async def upstream(self, request, *, stream):
            return httpx.Response(200, headers={"content-type": "application/json; charset=utf-8"}, stream=NativeStream(), request=request)

        monkeypatch.setattr(httpx.AsyncClient, "send", upstream)
        response = client.post("/v1beta/models/gemini-3.8-flash:streamGenerateContent", headers={"x-api-key": token}, json={
            "contents": [{"parts": [{"text": "hi"}]}], "generationConfig": {"maxOutputTokens": 16},
        })
        assert response.content == b"".join(chunks)
        with SessionLocal() as db:
            log = db.query(RelayUsageLog).filter_by(api_key_id=key_id).one()
            assert not log.error_code
            assert log.input_tokens == 1000 and log.output_tokens == 9
            assert log.cost_usd > 0


def test_settings_representation_excludes_test_credentials():
    shown = repr(settings)
    assert all(secret not in shown for secret in (settings.admin_password, settings.secret_key, settings.relay_internal_secret))


@pytest.mark.parametrize("failure_message", ["http.response.start", "http.response.body"])
def test_response_finalizes_even_when_downstream_send_fails(failure_message):
    recorded = []

    async def stream():
        try:
            yield b"part"
        finally:
            recorded.append("closed")

    async def finalize(interruption):
        recorded.append(interruption)

    async def send(message):
        if message["type"] == failure_message:
            raise OSError("client disconnected")

    response = RelayStreamingResponse(stream(), finalize)
    with pytest.raises(OSError):
        asyncio.run(response.stream_response(send))
    expected = ["client_disconnected"] if failure_message == "http.response.start" else ["closed", "client_disconnected"]
    assert recorded == expected


def test_final_openai_usage_survives_disconnect_before_done_marker():
    monitor = StreamMonitor("openai", "/v1/chat/completions", 0)
    monitor.add(b'data: {"usage":{"prompt_tokens":1000,"completion_tokens":3}}\n\n')
    assert monitor.finish(200, "client_disconnected") == "client_disconnected"
    assert monitor.has_final_usage and monitor.usage.output_tokens == 3


def test_inflight_stream_health_cannot_reactivate_disabled_channel():
    with TestClient(app):
        with SessionLocal() as db:
            row = RelayChannel(
                name="Disabled channel test", protocol="anthropic", status="DISABLED",
                base_url="https://disabled.invalid", consecutive_failures=2,
            )
            db.add(row)
            db.commit()
            channel_router.record_channel_success(db, row.id)
            assert not channel_router.record_channel_failure(db, row.id, reason="stream_incomplete", was_probe=True)
            db.refresh(row)
            assert row.status == "DISABLED" and row.consecutive_failures == 2


def test_upstream_timeout_split_and_frame_boundary_safe_keepalive(monkeypatch):
    import json as _json
    from app.engine import adapters
    from app.engine.streams import UpstreamStreamPump

    monkeypatch.setattr(settings, "upstream_connect_timeout", 8.0)
    monkeypatch.setattr(settings, "upstream_read_idle_timeout", 240.0)
    monkeypatch.setattr(settings, "upstream_write_timeout", 30.0)
    monkeypatch.setattr(settings, "upstream_pool_timeout", 10.0)
    t = adapters.build_upstream_timeout()
    assert t.connect == 8.0 and t.read == 240.0 and t.write == 30.0 and t.pool == 10.0

    # Frame-boundary safety: silence BEFORE a complete frame emits keep-alive;
    # silence MID-FRAME (partial JSON line without \n\n) MUST NOT inject keep-alive!
    async def run_pump():
        async def upstream_gen():
            # Long thinking pause at frame boundary (initial) -> should trigger keep-alive
            await asyncio.sleep(0.12)
            yield b'data: {"delta":"part1'
            # Silence mid-frame -> MUST NOT inject keep-alive into broken JSON
            await asyncio.sleep(0.12)
            yield b'_part2"}\n\n'
            # Silence after complete frame -> should trigger keep-alive
            await asyncio.sleep(0.12)
            yield b'data: [DONE]\n\n'

        pump = UpstreamStreamPump(upstream_gen())
        chunks = []
        async for c in pump.iter_chunks(keepalive_interval=0.05, is_sse=True):
            chunks.append(c)
        return chunks

    emitted = asyncio.run(run_pump())
    assert b": keep-alive\n\n" in emitted
    merged = b"".join(emitted).decode("utf-8")
    # Every `data:` line must be valid JSON or `[DONE]` (never corrupted by `: keep-alive`)
    data_lines = [line[5:].strip() for line in merged.splitlines() if line.startswith("data:")]
    assert data_lines[0] == '{"delta":"part1_part2"}'
    assert _json.loads(data_lines[0])["delta"] == "part1_part2"
    assert data_lines[-1] == "[DONE]"


def test_pre_ttfb_retry_single_settlement_and_post_ttfb_no_retry(monkeypatch):
    with TestClient(app) as client:
        channel_router.reset_router_state()
        with SessionLocal() as db:
            db.query(RelayChannel).delete()
            key, token = accounting.issue_relay_key(db, credit_limit_usd=Decimal("10"), group_slug="pre-ttfb-test")
            key_id = key.id
            ch1 = RelayChannel(
                name="pre-ttfb-primary", protocol="anthropic", group_slug="pre-ttfb-test",
                base_url="https://pre-ttfb-1.invalid", api_key_enc=encrypt_text("sk-1"),
                priority=1, weight=100, health_check_enabled=False,
            )
            ch2 = RelayChannel(
                name="pre-ttfb-backup", protocol="anthropic", group_slug="pre-ttfb-test",
                base_url="https://pre-ttfb-2.invalid", api_key_enc=encrypt_text("sk-2"),
                priority=10, weight=100, health_check_enabled=False,
            )
            db.add_all([ch1, ch2])
            db.commit()
            ch1_id, ch2_id = ch1.id, ch2.id

        # Scenario 1: ch1 emits an `event: error` overloaded frame before any normal content -> retries ch2!
        calls = []

        async def pre_ttfb_upstream(self, request, *, stream):
            calls.append(str(request.url))
            if "pre-ttfb-1" in str(request.url):
                err_frame = b'event: error\ndata: {"type":"error","error":{"type":"overloaded_error","message":"overloaded"}}\n\n'
                return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=err_frame, request=request)
            ok_body = (
                b'data: {"type":"message_start","message":{"usage":{"input_tokens":50,"cache_read_input_tokens":20}}}\n\n'
                b'data: {"type":"message_delta","delta":{"stop_reason":"end_turn"},"usage":{"output_tokens":12}}\n\n'
                b'data: {"type":"message_stop"}\n\n'
            )
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=ok_body, request=request)

        monkeypatch.setattr(httpx.AsyncClient, "send", pre_ttfb_upstream)
        r = client.post(
            "/v1/messages",
            headers={"x-api-key": token, "X-Session-ID": "pre-ttfb-sess"},
            json={"model": "claude-sonnet-5-5", "max_tokens": 32, "stream": True, "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r.status_code == 200
        assert r.headers["x-moliply-channel"] == str(ch2_id)
        assert r.headers["cache-control"] == "no-cache, no-transform"
        assert r.headers["x-accel-buffering"] == "no"
        assert len(calls) == 2

        with SessionLocal() as db:
            logs = db.query(RelayUsageLog).filter_by(api_key_id=key_id).all()
            assert len(logs) == 1  # Settled ONCE despite internal pre-TTFB retry!
            assert logs[0].channel_id == ch2_id
            refreshed_key = db.get(RelayApiKey, key_id)
            assert refreshed_key.reserved_usd == 0
            assert refreshed_key.used_usd == logs[0].cost_usd

        # Scenario 2: Post-TTFB error (after first normal chunk already committed) MUST NOT retry!
        post_calls = []

        class FailingAfterFirstChunk(httpx.AsyncByteStream):
            async def __aiter__(self):
                yield b'data: {"type":"message_start","message":{"usage":{"input_tokens":30}}}\n\n'
                raise httpx.RemoteProtocolError("mid-stream drop")

        async def post_ttfb_upstream(self, request, *, stream):
            post_calls.append(str(request.url))
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, stream=FailingAfterFirstChunk(), request=request)

        monkeypatch.setattr(httpx.AsyncClient, "send", post_ttfb_upstream)
        with pytest.raises(httpx.RemoteProtocolError):
            client.post(
                "/v1/messages",
                headers={"x-api-key": token, "X-Session-ID": "pre-ttfb-sess"},
                json={"model": "claude-sonnet-5-5", "max_tokens": 32, "stream": True, "messages": [{"role": "user", "content": "hi2"}]},
            )
        assert len(post_calls) == 1  # Strictly NO retry after downstream_committed!


def test_models_list_and_detail_expose_smart_config_metadata():
    with TestClient(app) as client:
        with SessionLocal() as db:
            _, token = accounting.issue_relay_key(db, credit_limit_usd=Decimal("10"))
            db.commit()

        r_list = client.get("/v1/models", headers={"x-api-key": token, "anthropic-version": "2023-06-01"})
        assert r_list.status_code == 200
        body = r_list.json()
        assert body["object"] == "list" and body["has_more"] is False and body["first_id"]
        sonnet = next(m for m in body["data"] if m["id"] == "claude-sonnet-5-5")
        assert sonnet["type"] == "model"
        assert sonnet["context_window"] == 1000000
        assert sonnet["max_input_tokens"] == 1000000
        assert sonnet["max_output_tokens"] == 64000
        assert sonnet["capabilities"]["prompt_caching"] is True

        r_detail = client.get("/v1/models/claude-sonnet-5-5", headers={"x-api-key": token, "anthropic-version": "2023-06-01"})
        assert r_detail.status_code == 200
        d = r_detail.json()
        assert d["id"] == "claude-sonnet-5-5" and d["max_tokens"] == 64000 and d["context_length"] == 1000000

        r_missing = client.get("/v1/models/no-such-model", headers={"x-api-key": token, "anthropic-version": "2023-06-01"})
        assert r_missing.status_code == 404


def test_anthropic_messages_bridges_to_openai_channel_sync_stream_and_count_tokens(monkeypatch):
    import json as _json

    with TestClient(app) as client:
        channel_router.reset_router_state()
        with SessionLocal() as db:
            db.query(RelayChannel).delete()
            key, token = accounting.issue_relay_key(db, credit_limit_usd=Decimal("10"), group_slug="bridge-oai-test")
            key_id = key.id
            db.add(RelayChannel(
                name="DeepSeek OpenAI-only", protocol="openai", group_slug="bridge-oai-test",
                base_url="https://api.deepseek.invalid", api_key_enc=encrypt_text("ds-key"),
                models_json=["*"], model_map_json={"deepseek-v4-pro": "deepseek-reasoner"},
                health_check_enabled=False,
            ))
            db.commit()

        # 1. /v1/messages/count_tokens falls back cleanly to local estimate (200 OK instead of 503)
        rc = client.post(
            "/v1/messages/count_tokens",
            headers={"x-api-key": token, "anthropic-version": "2023-06-01"},
            json={"model": "deepseek-v4-pro", "messages": [{"role": "user", "content": "Hello world"}]},
        )
        assert rc.status_code == 200 and rc.json()["input_tokens"] > 0

        # 2. Non-streaming /v1/messages bridged to OpenAI /v1/chat/completions (with model_map + reasoning + cache hit)
        seen_urls = []
        seen_models = []

        async def mock_oai_request(self, method, url, *, headers, content):
            seen_urls.append(str(url))
            seen_models.append(_json.loads(content)["model"])
            assert "anthropic-version" not in {k.lower() for k in headers}
            return httpx.Response(200, json={
                "id": "chatcmpl-ds-1",
                "model": "deepseek-reasoner",
                "choices": [{
                    "index": 0,
                    "message": {
                        "role": "assistant",
                        "reasoning_content": "Let me think",
                        "content": "Answer is 42.",
                    },
                    "finish_reason": "stop",
                }],
                "usage": {
                    "prompt_tokens": 1000,
                    "completion_tokens": 50,
                    "prompt_cache_hit_tokens": 800,
                },
            })

        monkeypatch.setattr(httpx.AsyncClient, "request", mock_oai_request)
        r_sync = client.post(
            "/v1/messages",
            headers={"x-api-key": token, "anthropic-version": "2023-06-01"},
            json={
                "model": "deepseek-v4-pro",
                "max_tokens": 256,
                "system": [{"type": "text", "text": "You are a coding assistant."}],
                "messages": [{"role": "user", "content": "What is 6*7?"}],
            },
        )
        assert r_sync.status_code == 200, r_sync.text
        body = r_sync.json()
        assert body["type"] == "message" and body["stop_reason"] == "end_turn"
        assert body["content"][0] == {"type": "thinking", "thinking": "Let me think"}
        assert body["content"][1] == {"type": "text", "text": "Answer is 42."}
        assert body["usage"]["cache_read_input_tokens"] == 800
        assert body["usage"]["input_tokens"] == 200
        assert seen_urls == ["https://api.deepseek.invalid/v1/chat/completions"]
        assert seen_models == ["deepseek-reasoner"]

        # 3. Streaming /v1/messages bridged from OpenAI SSE -> Anthropic SSE
        async def mock_oai_send(self, request, *, stream):
            sse = (
                b'data: {"id":"chatcmpl-ds-2","choices":[{"index":0,"delta":{"reasoning_content":"step1"}}]}\n\n'
                b'data: {"id":"chatcmpl-ds-2","choices":[{"index":0,"delta":{"content":"hello "}}]}\n\n'
                b'data: {"id":"chatcmpl-ds-2","choices":[{"index":0,"delta":{"content":"world"},"finish_reason":"stop"}]}\n\n'
                b'data: {"id":"chatcmpl-ds-2","choices":[],"usage":{"prompt_tokens":500,"completion_tokens":20,"prompt_cache_hit_tokens":400}}\n\n'
                b'data: [DONE]\n\n'
            )
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse, request=request)

        monkeypatch.setattr(httpx.AsyncClient, "send", mock_oai_send)
        r_stream = client.post(
            "/v1/messages",
            headers={"x-api-key": token, "anthropic-version": "2023-06-01"},
            json={
                "model": "deepseek-v4-pro",
                "max_tokens": 256,
                "stream": True,
                "messages": [{"role": "user", "content": "stream test"}],
            },
        )
        assert r_stream.status_code == 200
        text_out = r_stream.text
        assert "event: message_start" in text_out
        assert '"type":"thinking_delta","thinking":"step1"' in text_out
        assert '"type":"text_delta","text":"hello "' in text_out
        assert "event: message_stop" in text_out

        with SessionLocal() as db:
            logs = db.query(RelayUsageLog).filter_by(api_key_id=key_id).order_by(RelayUsageLog.id).all()
            assert len(logs) == 2
            assert logs[0].cache_read_tokens == 800 and logs[0].saved_amount_usd > 0
            assert logs[1].cache_read_tokens == 400 and logs[1].output_tokens == 20 and logs[1].error_code == ""


def test_model_discovery_stages_pending_models_alerts_missing_avatar_and_publishes(monkeypatch, tmp_path):
    from app.engine import patrol, pricing

    monkeypatch.setenv("CUSTOM_AVATARS_DIR", str(tmp_path / "avatars"))
    pricing.invalidate_price_cache()

    with TestClient(app) as client:
        from app.crypto import create_jwt
        admin_tok, _ = create_jwt(settings.admin_username, role="admin")
        admin_hdr = {"Authorization": f"Bearer {admin_tok}"}

        with SessionLocal() as db:
            from app.models import RelayModelPrice
            db.query(RelayModelPrice).delete()
            ch = RelayChannel(
                name="yeta-discovery-test", protocol="openai", group_slug="default",
                base_url="https://platform.yeta.invalid/v1", api_key_enc=encrypt_text("sk-yeta"),
                models_json=["*"], health_check_enabled=True,
            )
            db.add(ch)
            db.commit()
            ch_id = ch.id

        alerts_sent = []
        monkeypatch.setattr("app.engine.model_discovery.send_ops_alert", lambda title, msg, **kw: alerts_sent.append((title, msg, kw)))

        async def mock_probe_get(self, url, **kwargs):
            return httpx.Response(200, json={
                "object": "list",
                "data": [
                    {"id": "deepseek-chat"},
                    {"id": "yeta-coder-1"},
                    {"id": "yeta-coder-1"},
                ],
            })

        monkeypatch.setattr(httpx.AsyncClient, "get", mock_probe_get)
        probe_res = asyncio.run(patrol.probe_single_channel(SessionLocal, ch_id, update_status=False))
        assert probe_res["ok"] is True
        assert probe_res["added_to_plaza"] == ["yeta-coder-1"]
        assert len(alerts_sent) == 1 and "缺少头像" in alerts_sent[0][0]

        # 1. NOT auto-published to public /v1/pricing!
        pub_models = {m["model"] for m in client.get("/v1/pricing").json()["models"]}
        assert "yeta-coder-1" not in pub_models

        # 2. Appears in /admin model management as pending (active=False) & avatar_missing=True
        adm = client.get("/api/v1/admin/relay/model-prices", headers=admin_hdr).json()
        yeta_row = next(m for m in adm["models"] if m["model_pattern"] == "yeta-coder-1")
        assert yeta_row["active"] is False
        assert yeta_row["avatar_missing"] is True
        assert yeta_row["provider_slug"] == "yeta"
        assert any(x["provider_slug"] == "yeta" for x in adm["missing_avatars"])

        # 3. Upload custom avatar for `yeta`
        import base64
        up = client.post(
            "/api/v1/admin/relay/plaza/upload-avatar",
            headers=admin_hdr,
            json={
                "provider_slug": "yeta",
                "filename": "yeta.png",
                "content_type": "image/png",
                "data_base64": "data:image/png;base64," + base64.b64encode(b"\x89PNG\r\n\x1a\nfake").decode(),
            },
        )
        assert up.status_code == 200
        assert up.json()["avatar_url"] == "/media/avatars/yeta.png"
        assert not any(x["provider_slug"] == "yeta" for x in up.json()["missing_avatars"])
        assert client.get("/media/avatars/yeta.png").status_code == 200

        # 4. Admin selectively publishes `yeta-coder-1` -> now visible in public /v1/pricing with custom avatar!
        pub_toggle = client.patch(
            "/api/v1/admin/relay/model-prices/yeta-coder-1/active",
            headers=admin_hdr,
            json={"active": True},
        )
        assert pub_toggle.status_code == 200 and pub_toggle.json()["active"] is True
        pub_after = {m["model"]: m for m in client.get("/v1/pricing").json()["models"]}
        assert "yeta-coder-1" in pub_after
        assert pub_after["yeta-coder-1"]["avatar"] == "/media/avatars/yeta.png"

        # 5. Admin unpublishes `yeta-coder-1` -> removed from public /v1/pricing again!
        unpub = client.patch(
            "/api/v1/admin/relay/model-prices/yeta-coder-1/active",
            headers=admin_hdr,
            json={"active": False},
        )
        assert unpub.status_code == 200 and unpub.json()["active"] is False
        assert "yeta-coder-1" not in {m["model"] for m in client.get("/v1/pricing").json()["models"]}


def test_playground_session_proxy_uses_owned_key_without_plaintext_secret(monkeypatch):
    from app.crypto import create_jwt, hash_password
    from app.models import RelayUser

    with TestClient(app) as client:
        channel_router.reset_router_state()
        with SessionLocal() as db:
            db.query(RelayChannel).delete()
            u1 = db.query(RelayUser).filter_by(email="pg1@test.com").first()
            if u1 is None:
                u1 = RelayUser(email="pg1@test.com", password_hash=hash_password("pass123456"), group_slug="default")
                db.add(u1)
            u2 = db.query(RelayUser).filter_by(email="pg2@test.com").first()
            if u2 is None:
                u2 = RelayUser(email="pg2@test.com", password_hash=hash_password("pass123456"), group_slug="default")
                db.add(u2)
            db.flush()
            k1, _ = accounting.issue_relay_key(db, credit_limit_usd=Decimal("10"), owner_email="pg1@test.com", group_slug="default")
            k2, _ = accounting.issue_relay_key(db, credit_limit_usd=Decimal("10"), owner_email="pg2@test.com", group_slug="default")
            db.add(RelayChannel(
                name="pg-oai-ch", protocol="openai", group_slug="default",
                base_url="https://pg-oai.invalid/v1", api_key_enc=encrypt_text("sk-upstream"),
                models_json=["*"], health_check_enabled=False,
            ))
            db.commit()
            k1_id, k2_id = k1.id, k2.id

        tok1, _ = create_jwt("pg1@test.com", role="user")

        async def mock_req(self, method, url, *, headers, content):
            return httpx.Response(200, json={
                "id": "chatcmpl-pg",
                "choices": [{"index": 0, "message": {"role": "assistant", "content": "hi from playground"}, "finish_reason": "stop"}],
                "usage": {"prompt_tokens": 10, "completion_tokens": 5},
            })

        monkeypatch.setattr(httpx.AsyncClient, "request", mock_req)

        # User 1 cannot use User 2's key_id
        r_cross = client.post(
            "/api/v1/workspace/playground/v1/chat/completions",
            headers={"Authorization": f"Bearer {tok1}", "X-Playground-Key-Id": str(k2_id)},
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r_cross.status_code == 400

        # User 1 succeeds with their own key_id — zero plaintext sk-moliply key needed!
        r_ok = client.post(
            "/api/v1/workspace/playground/v1/chat/completions",
            headers={"Authorization": f"Bearer {tok1}", "X-Playground-Key-Id": str(k1_id)},
            json={"model": "gpt-4o", "messages": [{"role": "user", "content": "hi"}]},
        )
        assert r_ok.status_code == 200
        assert r_ok.json()["choices"][0]["message"]["content"] == "hi from playground"
