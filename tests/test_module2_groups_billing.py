"""Module 2 Unit & Integration Tests:
- Strict channel group isolation (`official-high-stability` 1.2x, `budget-pool` 0.5x, `enterprise` 1.0x + fallback)
- Disjoint Prompt-Cache token normalization (fixing OpenAI/Gemini cached_tokens double-billing)
- Anthropic 5m (1.25x) vs 1h (2.0x) ephemeral cache creation + AWS Bedrock metrics
- OpenAI `stream_options.include_usage=true` auto-injection & mid-stream abort fallback billing
- Concurrent atomic SQL `settle_credit` (zero Lost Update race) & `req_id` idempotency
"""

from __future__ import annotations

from concurrent.futures import ThreadPoolExecutor
from decimal import Decimal
import json
from unittest.mock import patch

import httpx
from fastapi.testclient import TestClient

from app.crypto import encrypt_text
from app.database import SessionLocal
from app.engine import accounting, adapters, pricing, router as ch_router
from app.main import app
from app.models import RelayApiKey, RelayChannel, RelayUsageLog


def test_disjoint_prompt_cache_math_across_openai_gemini_anthropic_and_bedrock() -> None:
    # 1. OpenAI: prompt_tokens=100_000 INCLUDES cached_tokens=90_000 -> uncached MUST be 10_000!
    oa_u = adapters.extract_usage_from_json(
        "openai",
        {"usage": {"prompt_tokens": 100_000, "completion_tokens": 1_000, "prompt_tokens_details": {"cached_tokens": 90_000}}},
    )
    assert oa_u.input_tokens == 10_000
    assert oa_u.cache_read_tokens == 90_000
    assert oa_u.output_tokens == 1_000

    # gpt-6.2-sol: $2.50/1M in, $10.00/1M out, $0.25/1M cache_read
    # Cost = 0.01M * 2.50 ($0.025) + 0.09M * 0.25 ($0.0225) + 0.001M * 10.00 ($0.01) = $0.057500
    retail, _ = pricing.calculate_costs(
        model="gpt-6.2-sol",
        input_tokens=oa_u.input_tokens,
        output_tokens=oa_u.output_tokens,
        cache_read_tokens=oa_u.cache_read_tokens,
    )
    assert retail == Decimal("0.057500")

    # 2. Gemini: promptTokenCount=200_000 INCLUDES cachedContentTokenCount=150_000 + thoughtsTokenCount=500
    gm_u = adapters.extract_usage_from_json(
        "gemini",
        {"usageMetadata": {"promptTokenCount": 200_000, "cachedContentTokenCount": 150_000, "candidatesTokenCount": 1_500, "thoughtsTokenCount": 500}},
    )
    assert gm_u.input_tokens == 50_000
    assert gm_u.cache_read_tokens == 150_000
    assert gm_u.output_tokens == 2_000

    # 3. Anthropic 5m (1.25x) + 1h (2.0x) ephemeral cache_creation + Bedrock model prefix
    an_u = adapters.extract_usage_from_json(
        "anthropic",
        {
            "usage": {
                "input_tokens": 1_000,
                "output_tokens": 1_000,
                "cache_creation_input_tokens": 30_000,
                "cache_creation": {"ephemeral_5m_input_tokens": 10_000, "ephemeral_1h_input_tokens": 20_000},
                "cache_read_input_tokens": 100_000,
            }
        },
    )
    assert an_u.input_tokens == 1_000
    assert an_u.cache_creation_tokens == 10_000
    assert an_u.cache_creation_1h_tokens == 20_000
    assert an_u.cache_read_tokens == 100_000

    # us.anthropic.claude-sonnet-4-20250514: $3/M in, $15/M out, $3.75/M 5m write, $6.00/M 1h write, $0.30/M read
    # = 0.001*3 ($0.003) + 0.001*15 ($0.015) + 0.01*3.75 ($0.0375) + 0.02*6.0 ($0.12) + 0.1*0.30 ($0.03) = $0.205500
    an_retail, _ = pricing.calculate_costs(
        model="us.anthropic.claude-sonnet-4-20250514",
        input_tokens=an_u.input_tokens,
        output_tokens=an_u.output_tokens,
        cache_creation_tokens=an_u.cache_creation_tokens,
        cache_creation_1h_tokens=an_u.cache_creation_1h_tokens,
        cache_read_tokens=an_u.cache_read_tokens,
    )
    assert an_retail == Decimal("0.205500")


def test_strict_group_isolation_and_tiered_multipliers() -> None:
    with TestClient(app) as client:
        ch_router.reset_router_state()
        with SessionLocal() as db:
            db.query(RelayChannel).delete()
            ch_off = RelayChannel(
                name="m2-official-only",
                protocol="openai",
                auth_type="api_key",
                base_url="https://official.example.com/v1",
                api_key_enc=encrypt_text("sk-off"),
                group_slug="official-high-stability",
                allowed_groups_json=["official-high-stability"],
                priority=1,
                status="ACTIVE",
            )
            ch_bud = RelayChannel(
                name="m2-budget-only",
                protocol="openai",
                auth_type="api_key",
                base_url="https://budget.example.com/v1",
                api_key_enc=encrypt_text("sk-bud"),
                group_slug="budget-pool",
                allowed_groups_json=["budget-pool"],
                priority=1,
                status="ACTIVE",
            )
            db.add_all([ch_off, ch_bud])
            _, k_bud = accounting.issue_relay_key(db, credit_limit_usd=Decimal("10.0"), group_slug="budget-pool")
            _, k_off = accounting.issue_relay_key(db, credit_limit_usd=Decimal("10.0"), group_slug="official-high-stability")
            _, k_ent = accounting.issue_relay_key(db, credit_limit_usd=Decimal("10.0"), group_slug="enterprise")
            db.commit()
            off_id, bud_id = ch_off.id, ch_bud.id

        async def mock_req(self, method, url, **kwargs):
            return httpx.Response(
                200,
                json={
                    "choices": [{"message": {"role": "assistant", "content": "ok"}}],
                    "usage": {"prompt_tokens": 100_000, "completion_tokens": 0},
                },
            )

        with patch.object(httpx.AsyncClient, "request", new=mock_req):
            # 1. budget-pool key (0.5x) strictly hits ch_bud
            r_bud = client.post("/v1/chat/completions", headers={"Authorization": f"Bearer {k_bud}"}, json={"model": "gpt-6.2-sol", "messages": [{"role": "user", "content": "hi"}]})
            assert r_bud.status_code == 200
            assert r_bud.headers["x-moliply-channel"] == str(bud_id)
            assert r_bud.headers["x-moliply-group"] == "budget-pool"

            # 2. official-high-stability key (1.2x) strictly hits ch_off
            r_off = client.post("/v1/chat/completions", headers={"Authorization": f"Bearer {k_off}"}, json={"model": "gpt-6.2-sol", "messages": [{"role": "user", "content": "hi"}]})
            assert r_off.status_code == 200
            assert r_off.headers["x-moliply-channel"] == str(off_id)

            # 3. enterprise key has fallback_group="official-high-stability", so when no enterprise channel exists it falls back to ch_off (NOT budget-pool!)
            r_ent = client.post("/v1/chat/completions", headers={"Authorization": f"Bearer {k_ent}"}, json={"model": "gpt-6.2-sol", "messages": [{"role": "user", "content": "hi"}]})
            assert r_ent.status_code == 200
            assert r_ent.headers["x-moliply-channel"] == str(off_id)

        # Verify 0.5x vs 1.2x billed costs on 100k gpt-6.2-sol input ($0.25 base -> $0.125 vs $0.300)
        with SessionLocal() as db:
            bud_row = db.query(RelayApiKey).filter(RelayApiKey.group_slug == "budget-pool").order_by(RelayApiKey.id.desc()).first()
            off_row = db.query(RelayApiKey).filter(RelayApiKey.group_slug == "official-high-stability").order_by(RelayApiKey.id.desc()).first()
            assert Decimal(bud_row.used_usd) == Decimal("0.125000")
            assert Decimal(off_row.used_usd) == Decimal("0.300000")

            # Disable ch_bud -> budget-pool key MUST NOT steal ch_off!
            ch_b = db.get(RelayChannel, bud_id)
            ch_b.status = "DISABLED"
            db.commit()

        with patch.object(httpx.AsyncClient, "request", new=mock_req):
            r_blocked = client.post("/v1/chat/completions", headers={"Authorization": f"Bearer {k_bud}"}, json={"model": "gpt-6.2-sol", "messages": [{"role": "user", "content": "hi"}]})
            assert r_blocked.status_code == 503


def test_openai_include_usage_injection_stream_abort_fallback_and_concurrent_atomic_settle() -> None:
    # 1. Verify OpenAI stream auto-injects stream_options.include_usage=true
    sent_body, _, is_str = adapters.maybe_remap_model(
        b'{"model":"gpt-6.2-sol","stream":true,"messages":[{"role":"user","content":"hello"}]}',
        None,
        protocol="openai",
        path="/v1/chat/completions",
    )
    assert is_str is True
    assert json.loads(sent_body)["stream_options"]["include_usage"] is True

    # 2. Verify SSE mid-stream disconnect fallback estimator bills non-zero tokens
    with TestClient(app) as client:
        ch_router.reset_router_state()
        with SessionLocal() as db:
            db.query(RelayChannel).delete()
            ch = RelayChannel(
                name="m2-stream-ch",
                protocol="openai",
                auth_type="api_key",
                base_url="https://stream.example.com/v1",
                api_key_enc=encrypt_text("sk-s"),
                status="ACTIVE",
            )
            db.add(ch)
            k_row, plain_k = accounting.issue_relay_key(db, credit_limit_usd=Decimal("5.0"))
            db.commit()
            kid = k_row.id

        # Simulate upstream stream dropping BEFORE emitting a final `usage` event
        sse_payload = (
            'data: {"choices":[{"delta":{"content":"Here is a detailed TypeScript implementation of sticky routing..."}}]}\n\n'
            'data: {"choices":[{"delta":{"content":"处理中文流式断连兜底计费验证测试内容。"}}]}\n\n'
            "data: [DONE]\n\n"
        ).encode("utf-8")

        async def mock_send(self, request, stream=False, **kwargs):
            return httpx.Response(200, headers={"content-type": "text/event-stream"}, content=sse_payload)

        with patch.object(httpx.AsyncClient, "send", new=mock_send):
            res = client.post(
                "/v1/chat/completions",
                headers={"Authorization": f"Bearer {plain_k}"},
                json={"model": "gpt-6.2-sol", "stream": True, "messages": [{"role": "user", "content": "Write sticky router"}]},
            )
            assert res.status_code == 200
            assert "TypeScript" in res.text

        with SessionLocal() as db:
            log_row = db.query(RelayUsageLog).filter(RelayUsageLog.api_key_id == kid).order_by(RelayUsageLog.id.desc()).first()
            assert log_row is not None
            assert log_row.billing_source == "stream_abort_estimated"
            assert log_row.input_tokens > 0 and log_row.output_tokens > 0
            assert Decimal(log_row.cost_usd) > Decimal("0")

    # 3. Verify 12 concurrent settlements + duplicate req_id idempotency produce exact ledger math
    with SessionLocal() as db:
        conc_key, _ = accounting.issue_relay_key(db, credit_limit_usd=Decimal("50.0"))
        db.commit()
        ck_id = conc_key.id

    for i in range(12):
        with SessionLocal() as db:
            assert accounting.reserve_credit(db, ck_id, Decimal("0.200000"), req_id=f"conc-{i}")

    def _worker(idx: int) -> None:
        with SessionLocal() as wdb:
            accounting.settle_credit(wdb, ck_id, reserved_usd=Decimal("0.200000"), actual_cost_usd=Decimal("0.100000"), req_id=f"conc-{idx}")
            # Duplicate settlement with same req_id MUST be ignored!
            dup = accounting.settle_credit(wdb, ck_id, reserved_usd=Decimal("0.200000"), actual_cost_usd=Decimal("0.100000"), req_id=f"conc-{idx}")
            assert dup is False

    with ThreadPoolExecutor(max_workers=6) as pool:
        list(pool.map(_worker, range(12)))

    with SessionLocal() as db:
        final_k = db.get(RelayApiKey, ck_id)
        assert Decimal(final_k.used_usd) == Decimal("1.200000")
        assert Decimal(final_k.reserved_usd) == Decimal("0.000000")
