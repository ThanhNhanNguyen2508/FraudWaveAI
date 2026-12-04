from __future__ import annotations

import asyncio

import pytest

from fraudweave_tv2.contracts import (
    Contradiction,
    NormalizedRecipient,
    ScreeningResponse,
    TransferRiskResponse,
)
from fraudweave_tv2.limits import (
    DuplicateEventGuard,
    QrQueueFull,
    QrRequestGate,
    SlidingWindowLimiter,
)
from fraudweave_tv2.rendering import guardian_embed, transfer_embed, warning_action


def test_sliding_window_limits_user_and_returns_wait_time() -> None:
    now = [0.0]
    limiter = SlidingWindowLimiter(2, 60, clock=lambda: now[0])
    assert limiter.consume(42) == (True, 0)
    assert limiter.consume(42) == (True, 0)
    allowed, retry_after = limiter.consume(42)
    assert not allowed
    assert retry_after == 60
    now[0] = 60.1
    assert limiter.consume(42) == (True, 0)


def test_limiter_bounds_memory_without_evicting_active_user_budget() -> None:
    limiter = SlidingWindowLimiter(1, 60, max_keys=1, clock=lambda: 0.0)
    assert limiter.consume(1)[0]
    assert limiter.consume(2) == (False, 60)


def test_duplicate_guard_suppresses_reconnect_duplicates_and_expires() -> None:
    now = [0.0]
    guard = DuplicateEventGuard(ttl_seconds=10, clock=lambda: now[0])
    assert guard.first_seen(123)
    assert not guard.first_seen(123)
    now[0] = 11
    assert guard.first_seen(123)


def test_guardian_tiers_map_to_distinct_actions() -> None:
    assert [warning_action(tier) for tier in range(4)] == [
        "silent",
        "moderator",
        "reply",
        "delete_and_reply",
    ]


def test_transfer_embed_shows_masked_recipient_only_and_demo_flag() -> None:
    response = TransferRiskResponse(
        verdict="green",
        recommended_action="proceed",
        recipient=NormalizedRecipient(bank_short="VCB", account_masked="********0001"),
        contradictions=[
            Contradiction(code="matches_official_account", message_vi="Thông tin khớp.")
        ],
        reason_codes=["matches_official_account"],
        demo_data_used=True,
    )
    rendered = str(transfer_embed(response).to_dict())
    assert "********0001" in rendered
    assert "Thông tin khớp." in rendered
    assert "Demo" in rendered
    # Green never claims safety: the only "an toàn" is the web's own disclaimer, which denies it.
    assert rendered.lower().count("an toàn") == rendered.lower().count(
        "không đảm bảo giao dịch an toàn"
    )
    assert "Xanh: khớp thông tin đã biết" in rendered  # the web page's label


def test_guardian_embed_does_not_expose_raw_message_or_identifiers() -> None:
    response = ScreeningResponse(
        screening_id="scr_secret",
        tier=2,
        contradictions=[Contradiction(code="C2", message_vi="Tài khoản chưa được xác minh.")],
    )
    rendered = str(guardian_embed(response).to_dict())
    assert "Tài khoản chưa được xác minh." in rendered
    assert "scr_secret" not in rendered
    assert "raw message" not in rendered


def test_qr_gate_allows_one_active_decode_and_bounds_queue() -> None:
    async def scenario() -> None:
        gate = QrRequestGate(max_concurrent=1, max_waiters=0)
        async with gate.slot():
            with pytest.raises(QrQueueFull):
                async with gate.slot():
                    pass
        async with gate.slot():
            pass

    asyncio.run(scenario())
