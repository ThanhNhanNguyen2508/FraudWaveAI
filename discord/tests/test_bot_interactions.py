from __future__ import annotations

import asyncio
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import discord
import pytest
from discord import app_commands

from fraudweave_tv2.bot import EvidenceModal, GroupTrustConfirmView, SafeTransferCommands
from fraudweave_tv2.contracts import (
    EvidenceCreateResponse,
    GroupTrustResponse,
    NormalizedRecipient,
    TransferRiskResponse,
)
from fraudweave_tv2.limits import QrRequestGate, SlidingWindowLimiter


def _services(api: SimpleNamespace) -> SimpleNamespace:
    return SimpleNamespace(
        settings=SimpleNamespace(guild_ids=frozenset({1}), channel_ids=frozenset({2})),
        api=api,
        user_limiter=SlidingWindowLimiter(10, 60),
        global_limiter=SlidingWindowLimiter(60, 60),
        identity=SimpleNamespace(
            guild_hash=lambda guild_id: "g_synthetic",
            member_hash=lambda guild_id, user_id: "m_synthetic",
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
        (False, "Báo cáo đã được ghi nhận.\n"),
        (True, "Báo cáo đã được gộp vào hồ sơ có sẵn"),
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
        response = SimpleNamespace(send_message=AsyncMock(), defer=AsyncMock())
        followup = SimpleNamespace(send=AsyncMock())
        interaction = SimpleNamespace(
            user=_member(moderator=False),
            guild_id=1,
            channel_id=2,
            response=response,
            followup=followup,
        )

        await modal.on_submit(interaction)

        api.submit_evidence.assert_awaited_once()
        assert api.submit_evidence.await_args.args[0].reporter_hash == "r_synthetic"
        # deferred before the API call, so a slow API cannot fail the interaction
        response.defer.assert_awaited_once()
        followup.send.assert_awaited_once()
        text = followup.send.await_args.args[0]
        assert text.startswith(expected_message)
        assert "chưa xác minh · 1 người báo cáo" in text
        assert "dữ liệu mô phỏng" in text  # 999000 account
        assert followup.send.await_args.kwargs == {"ephemeral": True}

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
        response = SimpleNamespace(send_message=AsyncMock(), defer=AsyncMock())
        followup = SimpleNamespace(send=AsyncMock())
        interaction = SimpleNamespace(
            user=_member(moderator=True),
            guild_id=1,
            channel_id=2,
            response=response,
            followup=followup,
        )

        await modal.on_submit(interaction)

        api.submit_evidence.assert_awaited_once()
        request = api.submit_evidence.await_args.args[0]
        assert request.source == "mod_confirmed"
        assert request.reporter_hash == "r_synthetic"
        text = followup.send.await_args.args[0]
        assert text.startswith("Xác nhận moderator đã được ghi nhận.")
        assert "đã xác minh" in text

    asyncio.run(scenario())


def test_evidence_modal_rejects_unknown_scam_type_before_api_write() -> None:
    async def scenario() -> None:
        api = SimpleNamespace(submit_evidence=AsyncMock())
        modal = EvidenceModal(_services(api), "user_report")
        modal.bank._value = "VCB"
        modal.account_no._value = "9990000000001"
        modal.scam_type._value = "lừa đảo"
        response = SimpleNamespace(send_message=AsyncMock(), defer=AsyncMock())
        interaction = SimpleNamespace(
            user=_member(moderator=False), guild_id=1, channel_id=2, response=response
        )
        await modal.on_submit(interaction)
        api.submit_evidence.assert_not_awaited()
        assert "other" in response.send_message.await_args.args[0]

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


def test_admin_setup_requires_confirmation_before_full_replacement() -> None:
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
        response = SimpleNamespace(send_message=AsyncMock(), defer=AsyncMock())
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

        api.put_group_trust.assert_not_awaited()
        response.send_message.assert_awaited_once()
        assert "thay thế toàn bộ" in response.send_message.await_args.args[0]
        view = response.send_message.await_args.kwargs["view"]
        assert isinstance(view, GroupTrustConfirmView)

        confirm_button = next(
            child for child in view.children if child.label == "Xác nhận thay thế"
        )
        outsider_response = SimpleNamespace(send_message=AsyncMock())
        outsider = _member(moderator=True, administrator=True)
        outsider.id = 43
        await confirm_button.callback(
            SimpleNamespace(
                user=outsider,
                guild_id=1,
                channel_id=2,
                response=outsider_response,
            )
        )
        outsider_response.send_message.assert_awaited_once()
        api.put_group_trust.assert_not_awaited()

        confirm_interaction = SimpleNamespace(
            user=interaction.user,
            guild_id=1,
            channel_id=2,
            response=SimpleNamespace(
                is_done=MagicMock(return_value=False),
                defer=AsyncMock(),
                send_message=AsyncMock(),
            ),
            followup=followup,
            edit_original_response=AsyncMock(),
        )
        interaction.user.guild_permissions.administrator = False
        await confirm_button.callback(confirm_interaction)
        api.put_group_trust.assert_not_awaited()
        confirm_interaction.response.send_message.assert_awaited_once_with(
            "Quyền administrator không còn hiệu lực.", ephemeral=True
        )
        interaction.user.guild_permissions.administrator = True
        confirm_interaction.response = SimpleNamespace(
            is_done=MagicMock(return_value=False),
            defer=AsyncMock(),
            send_message=AsyncMock(),
        )
        await confirm_button.callback(confirm_interaction)

        api.put_group_trust.assert_awaited_once()
        guild_hash, request = api.put_group_trust.await_args.args
        body = request.model_dump(exclude_none=True)
        assert guild_hash == "g_synthetic"
        assert body["payment_policy"] == "declared_accounts_only"
        assert body["set_by_hash"] == "m_synthetic"
        assert body["anchors"][0]["member_hash"] == "m_synthetic"
        assert body["declared_fund_accounts"][0]["account_no"] == "9990000000001"
        assert "345678901234567890" not in str(body)
        confirm_interaction.response.defer.assert_awaited_once_with(ephemeral=True, thinking=True)
        confirm_interaction.edit_original_response.assert_awaited_once()

    asyncio.run(scenario())


def test_qr_transfer_request_uses_configured_mode() -> None:
    async def scenario() -> None:
        result = TransferRiskResponse(
            verdict="grey",
            recommended_action="verify_by_call",
            recipient=NormalizedRecipient(bank_short="VCB", account_masked="********0001"),
            contradictions=[],
            reason_codes=[],
            demo_data_used=True,
        )
        api = SimpleNamespace(
            decode_qr=AsyncMock(return_value={"vietqr_payload": "synthetic-qr-payload"}),
            transfer_risk=AsyncMock(return_value=result),
        )
        services = SimpleNamespace(
            settings=SimpleNamespace(
                guild_ids=frozenset({1}),
                channel_ids=frozenset({2}),
                safe_transfer_mode="demo",
            ),
            api=api,
            qr_limiter=SlidingWindowLimiter(3, 60),
            global_limiter=SlidingWindowLimiter(60, 60),
            qr_gate=QrRequestGate(max_concurrent=1, max_waiters=0),
        )

        async def allow_api_budget(interaction: object, *, use_followup: bool = True) -> bool:
            return True

        cog = SimpleNamespace(services=services, _user_api_budget=allow_api_budget)
        response = SimpleNamespace(defer=AsyncMock())
        followup = SimpleNamespace(send=AsyncMock())
        interaction = SimpleNamespace(
            user=_member(moderator=False),
            guild_id=1,
            channel_id=2,
            response=response,
            followup=followup,
        )
        image = MagicMock(spec=discord.Attachment)
        image.size = 10
        image.read = AsyncMock(return_value=b"\x89PNG\r\n\x1a\nsynthetic")

        await SafeTransferCommands.check_qr.callback(
            cog,
            interaction,
            image,
            app_commands.Choice(name="Under 1m", value="lt_1m"),
        )

        request = api.transfer_risk.await_args.args[0]
        assert request.mode == "demo"
        assert request.recipient.vietqr_payload == "synthetic-qr-payload"
        response.defer.assert_awaited_once_with(ephemeral=True, thinking=True)

    asyncio.run(scenario())
