"""Subscription pool service: leasing, egress tiers, window gates and transitions."""

from __future__ import annotations

import asyncio
from datetime import timedelta

import httpx
import pytest

from app.config import settings
from app.crypto import encrypt_text
from app.database import SessionLocal, init_db
from app.engine import subscription_pool as sp
from app.models import RelayChannel, RelayPoolProxy, RelaySubscriptionAccount, RelayUsageLog, utcnow


def _channel(db, *, provider="openai", name="pool"):
    ch = RelayChannel(
        name=name, protocol=provider, auth_type=sp.SUBSCRIPTION_POOL_AUTH,
        group_slug="pool-test", base_url="https://api.openai.com/v1",
        models_json=["*"], status="ACTIVE", health_check_enabled=False,
    )
    db.add(ch)
    db.commit()
    return ch


def _account(db, ch, *, label="a", proxy_id=None, **kw):
    acct = RelaySubscriptionAccount(
        provider=ch.protocol, variant="codex", channel_id=ch.id, subject=kw.pop("subject", label),
        label=label, client_id="cid", access_token_enc=encrypt_text("tok"), refresh_token_enc=encrypt_text("ref"),
        proxy_id=proxy_id, token_expires_at=utcnow() + timedelta(hours=1), **kw,
    )
    db.add(acct)
    db.commit()
    return acct


@pytest.fixture(autouse=True)
def _isolated(monkeypatch):
    monkeypatch.setitem(settings.__dict__, "patrol_enabled", False)
    monkeypatch.setitem(settings.__dict__, "proxy_pool_egress_verify_url", "")
    init_db()
    with SessionLocal() as db:
        db.query(RelaySubscriptionAccount).delete()
        db.query(RelayPoolProxy).delete()
        db.query(RelayUsageLog).delete()
        db.query(RelayChannel).filter(RelayChannel.group_slug == "pool-test").delete()
        db.commit()
    yield


def test_egress_tiers_separate_risk_from_cost():
    # Strictness follows suspension probability: nothing gets a shared address.
    assert sp.egress_tier("anthropic")["max_accounts"] == 1
    assert sp.egress_tier("anthropic")["mode"] == "static_sticky"
    assert sp.egress_tier("openai")["session_ttl"] == 86_400
    assert sp.egress_tier("gemini")["max_accounts"] == 3


def test_antigravity_gets_claude_strictness_on_cheap_egress():
    # Preview-stage and unsupported: same risk as Claude, so no sharing...
    tier = sp.egress_tier("gemini", "antigravity")
    assert tier["tier"] == "A-"
    assert tier["max_accounts"] == 1
    assert tier["session_ttl"] == 86_400
    # ...but it is not worth a paid static address like Claude.
    assert tier["mode"] == "rotating_gateway"
    assert sp.egress_tier("anthropic")["mode"] == "static_sticky"


def test_tier_gap_uses_the_variant_capacity():
    with SessionLocal() as db:
        db.add(RelayPoolProxy(name="g", proxy_url_enc=encrypt_text("http://127.0.0.1:1"), max_accounts=3, provider="gemini"))
        db.commit()
        # C shares an address 3 ways; the antigravity variant caps it at 1.
        assert sp.tier_gap(db, "gemini", 3) == 0
        assert sp.tier_gap(db, "gemini", 4) == 1
        assert sp.tier_gap(db, "gemini", 2, variant="antigravity") == 1


def test_claim_proxy_is_capacity_atomic():
    with SessionLocal() as db:
        node = RelayPoolProxy(
            name="jp-1", proxy_url_enc=encrypt_text("http://127.0.0.1:1"), max_accounts=1, provider="openai",
        )
        db.add(node)
        db.commit()
        assert sp.claim_proxy(db, "openai") is not None
        assert sp.claim_proxy(db, "openai") is None  # single slot already held
        db.refresh(node)
        assert node.used == 1
        sp.release_proxy(db, db.query(RelaySubscriptionAccount).first() or _account(db, _channel(db)))
        db.refresh(node)
        assert node.used == 1  # releasing a different account leaves it held


def test_claim_prefers_provider_tagged_nodes():
    with SessionLocal() as db:
        db.add(RelayPoolProxy(name="generic", proxy_url_enc=encrypt_text("http://127.0.0.1:1"), max_accounts=1))
        db.add(RelayPoolProxy(name="claude", proxy_url_enc=encrypt_text("http://127.0.0.1:2"), max_accounts=1, provider="anthropic", mode="static_sticky"))
        db.commit()
        picked = sp.claim_proxy(db, "anthropic")
        assert picked is not None and picked.name == "claude"


def test_session_token_is_applied_to_rotating_urls():
    acct = RelaySubscriptionAccount(provider="openai", egress_session="abc")
    url = sp._with_session("http://user:pw@gateway.example:8000", "abc")
    assert "user_session-abc:pw@" in url
    assert sp._with_session("http://user:pw@gw.example/{session}", "abc").endswith("/abc")


def test_lease_prefers_sticky_then_spreads():
    with SessionLocal() as db:
        ch = _channel(db)
        first = _account(db, ch, label="one")
        _account(db, ch, label="two")

        sticky = sp.lease(db, ch, preferred_credential_id=f"sub:{first.id}")
        assert sticky.account_id == first.id and sticky.was_sticky
        sp.release(sticky)

        # Slot is taken once concurrency is 1, so a second lease moves on.
        held = sp.lease(db, ch, preferred_credential_id=f"sub:{first.id}")
        other = sp.lease(db, ch, preferred_credential_id=f"sub:{first.id}")
        assert other.account_id != first.id
        sp.release(held)
        sp.release(other)


def test_exhausted_window_is_skipped_then_reused_after_reset():
    with SessionLocal() as db:
        ch = _channel(db)
        hot = _account(db, ch, label="hot", window_limit=2, window_used=2,
                       window_reset_at=utcnow() + timedelta(hours=1))
        cold = _account(db, ch, label="cold", max_concurrency=3)

        leased = [sp.lease(db, ch).account_id for _ in range(3)]
        assert hot.id not in leased
        assert leased == [cold.id] * 3
        for _ in leased:
            sp.release(sp.SubscriptionLease(cold.id, ch.id, "openai", "", "cold", "tok", "", slot_id=""))

        hot.window_reset_at = utcnow() - timedelta(seconds=1)
        db.commit()
        sp.roll_windows(db)
        db.refresh(hot)
        assert hot.window_used == 0 and hot.status == "ACTIVE"


def test_lease_reports_soonest_reset_when_drained():
    with SessionLocal() as db:
        ch = _channel(db)
        reset = utcnow() + timedelta(minutes=30)
        _account(db, ch, label="only", window_limit=1, window_used=1, window_reset_at=reset)
        with pytest.raises(sp.PoolUnavailable) as exc:
            sp.lease(db, ch)
        assert exc.value.retry_after and 0 < exc.value.retry_after <= 1800


def test_rate_limit_cools_until_window_reset_not_short():
    with SessionLocal() as db:
        ch = _channel(db)
        acct = _account(db, ch)
        sp.mark_rate_limited(db, acct.id, reason="limit")
        db.refresh(acct)
        assert acct.status == "COOLDOWN"
        assert acct.cooldown_until > utcnow() + timedelta(minutes=10)


def test_repeated_reauth_failures_ban_the_account():
    with SessionLocal() as db:
        ch = _channel(db)
        acct = _account(db, ch)
        sp.mark_reauth(db, acct.id)
        db.refresh(acct)
        assert acct.status == "REAUTH"
        sp.mark_reauth(db, acct.id)
        sp.mark_reauth(db, acct.id)
        db.refresh(acct)
        assert acct.status == "BANNED"


def test_note_usage_counts_windows_and_clears_failures():
    with SessionLocal() as db:
        ch = _channel(db)
        acct = _account(db, ch, consecutive_failures=4)
        sp.note_usage(db, acct.id)
        db.refresh(acct)
        assert acct.window_used == 1 and acct.week_used == 1
        assert acct.consecutive_failures == 0
        assert acct.window_reset_at is not None


def test_idle_proxies_are_reclaimed_but_fresh_ones_kept():
    with SessionLocal() as db:
        ch = _channel(db)
        node = RelayPoolProxy(name="n", proxy_url_enc=encrypt_text("http://127.0.0.1:1"), max_accounts=2, used=2)
        db.add(node)
        db.commit()
        stale = _account(db, ch, label="stale", proxy_id=node.id, status="COOLDOWN",
                         last_used_at=utcnow() - timedelta(days=40))
        fresh = _account(db, ch, label="fresh", proxy_id=node.id, status="COOLDOWN",
                         last_used_at=utcnow() - timedelta(days=1))
        assert sp.reclaim_idle_proxies(db) == 1
        db.refresh(stale)
        db.refresh(fresh)
        assert stale.proxy_id is None and fresh.proxy_id == node.id


def test_warm_skips_accounts_busy_with_real_traffic(monkeypatch):
    from app.engine.state_store import state_store

    with SessionLocal() as db:
        ch = _channel(db)
        acct = _account(db, ch)
        state_store.acquire_slot(sp._slot_key(acct.id), "holder", 1)
        try:
            assert asyncio.run(sp.warm_account(SessionLocal, acct.id)) is False
        finally:
            state_store.release_slot(sp._slot_key(acct.id), "holder")


def test_probe_marks_active_on_success(monkeypatch):
    with SessionLocal() as db:
        ch = _channel(db)
        acct = _account(db, ch, status="COOLDOWN")

        class _Client:
            async def __aenter__(self):
                return self

            async def __aexit__(self, *a):
                return False

            async def get(self, *a, **kw):
                return httpx.Response(200, json={"data": []}, request=httpx.Request("GET", "http://x"))

        monkeypatch.setattr(sp.httpx, "AsyncClient", lambda **kw: _Client())
        res = asyncio.run(sp.probe(db, acct))
        assert res["ok"] is True
        db.refresh(acct)
        assert acct.status == "ACTIVE"


def test_stats_split_reauth_from_banned():
    with SessionLocal() as db:
        ch = _channel(db)
        _account(db, ch, label="ok")
        _account(db, ch, label="reauth", status="REAUTH")
        _account(db, ch, label="banned", status="BANNED")
        stats = sp.channel_stats(db, ch.id)
        assert stats["active"] == 1 and stats["reauth"] == 1 and stats["banned"] == 1
        assert stats["total"] == 3


# --- provider header identity -------------------------------------------------

def test_codex_headers_carry_no_caller_leak():
    acct = RelaySubscriptionAccount(provider="openai", variant="codex", subject="acct-1")
    hdrs = sp._build_headers(acct)
    assert hdrs["originator"] == "codex"
    assert hdrs["chatgpt-account-id"] == "acct-1"
    assert "authorization" not in hdrs


def test_claude_headers_need_the_oauth_beta_marker():
    hdrs = sp._build_headers(RelaySubscriptionAccount(provider="anthropic"))
    assert hdrs["anthropic-beta"] == "oauth-2025-04-20"
    assert hdrs["anthropic-version"] == "2023-06-01"


def test_antigravity_variant_changes_the_google_agent_string():
    ag = sp._build_headers(RelaySubscriptionAccount(provider="gemini", variant="antigravity"))
    cli = sp._build_headers(RelaySubscriptionAccount(provider="gemini", variant="cli"))
    assert "antigravity" in ag["user-agent"].lower()
    assert "gemini" in cli["user-agent"].lower()
