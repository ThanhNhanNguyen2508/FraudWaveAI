from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import discord
import pytest
from discord import app_commands

from fraudweave_tv2.bot import EvidenceModal, SafeTransferCommands
from fraudweave_tv2.contracts import EvidenceCreateResponse, GroupTrustResponse
from fraudweave_tv2.limits import SlidingWindowLimiter


def _services(api: SimpleNamespace) -> SimpleNamespace:
    return SimpleNamespace(
        settings=SimpleNamespace(guild_ids=frozenset({1}), channel_ids=frozenset({2})),
        api=api,
        user_limiter=SlidingWindowLimiter(10, 60),
        global_limiter=SlidingWindowLimiter(60, 60),
        identity=SimpleNamespace(
            guild_hash=lambda guild_id: "g_synthetic",
            member_hash=lambda user_id: "m_synthetic",
            reporter_hash=lambda user_id: "r_synthetic",
        ),
    )


def _member(*, moderator: bool, administrator: bool = False) -> MagicMock:
    member = MagicMock(spec=discord.Member)
    member.id = 42
    member.guild_permissions = SimpleNamespace(
        administrator=administrator,
        manage_messages=moderator,
    )
    return member


@pytest.mark.parametrize(
    ("merged", "expected_message"),
    [
        (False, "Báo cáo đã được ghi nhận."),
        (True, "Báo cáo đã được gộp."),
    ],
)
def test_evidence_modal_reports_typed_api_success(merged: bool, expected_message: str) -> None:
    async def scenario() -> None:
        api = SimpleNamespace(
            submit_evidence=AsyncMock(
                return_value=EvidenceCreateResponse(
                    evidence_id="d17b3a5d-82e6-41d0-a6d7-290d8f6e5470",
                    status="unverified",
                    merged=merged,
                    distinct_reporters=1,
                )
            )
        )
        modal = EvidenceModal(_services(api), "user_report")
        modal.bank._value = "VCB"
        modal.account_no._value = "9990000000001"
        modal.scam_type._value = "impersonation_role"
        response = SimpleNamespace(send_message=AsyncMock())
        interaction = SimpleNamespace(
            user=_member(moderator=False),
            guild_id=1,
            channel_id=2,
            response=response,
        )

        await modal.on_submit(interaction)

        api.submit_evidence.assert_awaited_once()
        response.send_message.assert_awaited_once_with(expected_message, ephemeral=True)

    asyncio.run(scenario())


def test_moderator_modal_rechecks_permission_before_api_write() -> None:
    async def scenario() -> None:
        api = SimpleNamespace(submit_evidence=AsyncMock())
        modal = EvidenceModal(_services(api), "mod_confirmed")
        response = SimpleNamespace(send_message=AsyncMock())
        interaction = SimpleNamespace(
            user=_member(moderator=False),
            guild_id=1,
            channel_id=2,
            response=response,
        )

        await modal.on_submit(interaction)

        api.submit_evidence.assert_not_awaited()
        response.send_message.assert_awaited_once_with(
            "Quyền moderator không còn hiệu lực.", ephemeral=True
        )

    asyncio.run(scenario())


def test_moderator_modal_submits_hashed_reporter_after_permission_check() -> None:
    async def scenario() -> None:
        api = SimpleNamespace(
            submit_evidence=AsyncMock(
                return_value=EvidenceCreateResponse(
                    evidence_id="d17b3a5d-82e6-41d0-a6d7-290d8f6e5470",
                    status="verified",
                    merged=False,
                    distinct_reporters=1,
                )
            )
        )
        modal = EvidenceModal(_services(api), "mod_confirmed")
        modal.bank._value = "VCB"
        modal.account_no._value = "9990000000001"
        modal.scam_type._value = "impersonation_role"
        response = SimpleNamespace(send_message=AsyncMock())
        interaction = SimpleNamespace(
            user=_member(moderator=True),
            guild_id=1,
            channel_id=2,
            response=response,
        )

        await modal.on_submit(interaction)

        api.submit_evidence.assert_awaited_once()
        request = api.submit_evidence.await_args.args[0]
        assert request.source == "mod_confirmed"
        assert request.reporter_hash == "r_synthetic"
        response.send_message.assert_awaited_once_with("Báo cáo đã được ghi nhận.", ephemeral=True)

    asyncio.run(scenario())


def test_setup_and_confirm_block_non_privileged_users_before_api_write() -> None:
    async def scenario() -> None:
        api = SimpleNamespace(
            put_group_trust=AsyncMock(),
            submit_evidence=AsyncMock(),
        )
        services = _services(api)
        cog = SimpleNamespace(services=services)
        setup_response = SimpleNamespace(send_message=AsyncMock())
        setup_interaction = SimpleNamespace(
            user=_member(moderator=False),
            guild_id=1,
            channel_id=2,
            response=setup_response,
        )

        await SafeTransferCommands.setup.callback(
            cog,
            setup_interaction,
            app_commands.Choice(name="Declared accounts only", value="declared_accounts_only"),
            "[]",
            "[]",
        )

        api.put_group_trust.assert_not_awaited()
        setup_response.send_message.assert_awaited_once_with(
            "Chỉ administrator của server được phép cấu hình.", ephemeral=True
        )

        confirm_response = SimpleNamespace(send_message=AsyncMock())
        confirm_interaction = SimpleNamespace(
            user=_member(moderator=False),
            guild_id=1,
            channel_id=2,
            response=confirm_response,
        )

        await SafeTransferCommands.confirm.callback(
            cog,
            confirm_interaction,
            "VCB",
            "9990000000001",
            app_commands.Choice(name="Role impersonation", value="impersonation_role"),
        )

        api.submit_evidence.assert_not_awaited()
        confirm_response.send_message.assert_awaited_once_with(
            "Chỉ moderator được phép xác nhận.", ephemeral=True
        )

    asyncio.run(scenario())


def test_admin_setup_sends_full_replacement_payload() -> None:
    async def scenario() -> None:
        api = SimpleNamespace(
            put_group_trust=AsyncMock(
                return_value=GroupTrustResponse(
                    guild_hash="g_synthetic",
                    payment_policy="declared_accounts_only",
                    anchors=[],
                    declared_fund_accounts=[],
                    updated_at=datetime(2026, 11, 30, tzinfo=UTC),
                )
            )
        )
        services = _services(api)

        async def allow_api_budget(interaction: object) -> bool:
            return True

        cog = SimpleNamespace(services=services, _user_api_budget=allow_api_budget)
        response = SimpleNamespace(defer=AsyncMock())
        followup = SimpleNamespace(send=AsyncMock())
        interaction = SimpleNamespace(
            user=_member(moderator=True, administrator=True),
            guild_id=1,
            channel_id=2,
            response=response,
            followup=followup,
        )

        await SafeTransferCommands.setup.callback(
            cog,
            interaction,
            app_commands.Choice(name="Declared accounts only", value="declared_accounts_only"),
            '[{"user_id":"345678901234567890","role":"teacher"}]',
            '[{"bank":"VCB","account_no":"9990000000001"}]',
        )

        api.put_group_trust.assert_awaited_once()
        guild_hash, request = api.put_group_trust.await_args.args
        body = request.model_dump(exclude_none=True)
        assert guild_hash == "g_synthetic"
        assert body["payment_policy"] == "declared_accounts_only"
        assert body["set_by_hash"] == "m_synthetic"
        assert body["anchors"][0]["member_hash"] == "m_synthetic"
        assert body["declared_fund_accounts"][0]["account_no"] == "9990000000001"
        assert "345678901234567890" not in str(body)
        response.defer.assert_awaited_once_with(ephemeral=True, thinking=True)

    asyncio.run(scenario())
