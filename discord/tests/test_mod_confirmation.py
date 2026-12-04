"""Moderator confirmation pipeline: persistent buttons, restart, authorization, idempotency,
backend failures and synthetic/live isolation. No network: the API and Discord are mocks."""

from __future__ import annotations

import asyncio
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import discord
import pytest
from discord import app_commands

from fraudweave_tv2 import bot as bot_module
from fraudweave_tv2.api import ApiFailure
from fraudweave_tv2.bot import (
    WARN_CONFIRM_ID,
    WARN_REPORT_ID,
    EvidenceModal,
    FraudWeaveBot,
    SafeTransferCommands,
    WarningView,
    _answer_unrouted,
    _channel_allowed,
    _is_unrouted,
)
from fraudweave_tv2.contracts import EvidenceCreateResponse
from fraudweave_tv2.limits import DuplicateEventGuard, SlidingWindowLimiter

GUILD, CHANNEL, MOD_CHANNEL, SIM_CHANNEL = 1, 2, 3, 4
SYNTHETIC_ACCOUNT = "9990000000123"
REAL_ACCOUNT = "0123456789"


def _settings(**overrides: object) -> SimpleNamespace:
    values: dict[str, object] = {
        "guild_ids": frozenset({GUILD}),
        "channel_ids": frozenset({CHANNEL, SIM_CHANNEL}),
        "all_channels": False,
        "mod_channel_id": MOD_CHANNEL,
        "simulator": SimpleNamespace(channel_id=SIM_CHANNEL, guild_id=GUILD),
        "safe_transfer_web_url": None,
    }
    values.update(overrides)
    return SimpleNamespace(**values)


def _services(api: object | None = None, **settings: object) -> SimpleNamespace:
    return SimpleNamespace(
        settings=_settings(**settings),
        api=api or SimpleNamespace(submit_evidence=AsyncMock()),
        user_limiter=SlidingWindowLimiter(50, 60),
        global_limiter=SlidingWindowLimiter(500, 60),
        duplicate_guard=DuplicateEventGuard(ttl_seconds=60),
        identity=SimpleNamespace(reporter_hash=lambda user_id: f"r_mod{user_id}"),
    )


def _member(*, moderator: bool, user_id: int = 42) -> MagicMock:
    member = MagicMock(spec=discord.Member)
    member.id = user_id
    member.guild_permissions = SimpleNamespace(administrator=False, manage_messages=moderator)
    return member


def _interaction(*, moderator: bool, channel: int = MOD_CHANNEL, user_id: int = 42):
    response = SimpleNamespace(
        send_message=AsyncMock(),
        send_modal=AsyncMock(),
        defer=AsyncMock(),
        is_done=MagicMock(return_value=False),
    )
    return SimpleNamespace(
        user=_member(moderator=moderator, user_id=user_id),
        guild_id=GUILD,
        channel_id=channel,
        response=response,
        followup=SimpleNamespace(send=AsyncMock()),
        extras={},
    )


def _ok(*, merged: bool = False, status: str = "verified", reporters: int = 1):
    return EvidenceCreateResponse(
        evidence_id="d17b3a5d-82e6-41d0-a6d7-290d8f6e5470",
        status=status,
        merged=merged,
        distinct_reporters=reporters,
    )


def _modal(services, source: str, account: str = SYNTHETIC_ACCOUNT) -> EvidenceModal:
    modal = EvidenceModal(services, source)
    modal.bank._value = "VCB"
    modal.account_no._value = account
    modal.scam_type._value = "impersonation_org"
    return modal


def _sent(interaction) -> str:
    """The one message the user saw, whichever way it was sent."""
    calls = interaction.followup.send.await_args_list + (
        interaction.response.send_message.await_args_list
    )
    assert len(calls) == 1, calls
    return calls[0].args[0]


def _started_bot(services) -> FraudWeaveBot:
    """A bot after setup_hook, as after a (re)start; no gateway, no command sync."""

    async def build() -> FraudWeaveBot:
        bot = FraudWeaveBot(services)
        bot.tree.sync = AsyncMock()
        await bot.setup_hook()
        return bot

    return asyncio.run(build())


def _component(custom_id: str, message: object | None = None, *, modal: bool = False):
    kind = discord.InteractionType.modal_submit if modal else discord.InteractionType.component
    data = {"custom_id": custom_id} if modal else {"custom_id": custom_id, "component_type": 2}
    return SimpleNamespace(type=kind, data=data, message=message)


def _legacy_message(*labels: str) -> SimpleNamespace:
    """A warning posted before the fix: random 32-hex custom_ids plus a link button."""
    buttons = [
        SimpleNamespace(custom_id=f"{i:032x}", label=label) for i, label in enumerate(labels)
    ]
    buttons.append(SimpleNamespace(custom_id=None, label="Mở SafeTransfer Check"))
    return SimpleNamespace(id=999, components=[SimpleNamespace(children=buttons)])


# --- persistent view and restart -------------------------------------------------------------


def test_warning_buttons_are_persistent_with_fixed_ids() -> None:
    async def scenario() -> None:
        view = WarningView(_services())
        assert view.timeout is None
        assert view.is_persistent()
        ids = {getattr(item, "custom_id", None) for item in view.children}
        assert {WARN_REPORT_ID, WARN_CONFIRM_ID} <= ids

    asyncio.run(scenario())


def test_button_on_an_alert_works_after_restart() -> None:
    services = _services(simulator=None)
    bot = _started_bot(services)  # a fresh process: nothing of the old one survives
    store = bot._connection._view_store
    message = SimpleNamespace(id=555, components=[])  # an alert posted by the previous process
    assert not _is_unrouted(bot, _component(WARN_CONFIRM_ID, message))
    item = store._views[None][(2, WARN_CONFIRM_ID)]

    async def scenario() -> None:
        moderator = _interaction(moderator=True)
        await item.callback(moderator)
        moderator.response.send_modal.assert_awaited_once()
        assert moderator.response.send_modal.await_args.args[0].source == "mod_confirmed"

    asyncio.run(scenario())


def test_stopping_a_sent_warning_keeps_the_registered_handler() -> None:
    """Each warning's own copy is stopped after sending (no unbounded memory); clicks on it
    must still reach the instance registered at start-up."""
    services = _services(simulator=None)
    bot = _started_bot(services)
    store = bot._connection._view_store

    async def scenario() -> None:
        sent = WarningView(services, "scr_1")
        store.add_view(sent, 555)  # what discord.py does when the warning is posted
        sent.stop()

    asyncio.run(scenario())
    assert 555 not in store._views
    assert (2, WARN_CONFIRM_ID) in store._views[None]
    assert not _is_unrouted(bot, _component(WARN_CONFIRM_ID, SimpleNamespace(id=555)))


def test_legacy_random_id_buttons_are_detected_as_unrouted() -> None:
    bot = _started_bot(_services(simulator=None))
    message = _legacy_message("Báo cáo", "Moderator xác nhận")
    assert _is_unrouted(bot, _component(f"{1:032x}", message))
    assert _is_unrouted(bot, _component("deadbeef" * 4, modal=True))


def test_dispatch_marks_unrouted_interactions_before_any_handler_runs() -> None:
    async def scenario() -> None:
        bot = FraudWeaveBot(_services(simulator=None))
        bot.tree.sync = AsyncMock()
        await bot.setup_hook()
        scheduled: list[tuple[str, bool]] = []

        def schedule(coro: object, event_name: str, *args: object, **kwargs: object) -> None:
            # the flag is already set when the on_interaction handler is scheduled
            scheduled.append((event_name, args[0].extras["fw_unrouted"]))

        bot._schedule_event = schedule
        for custom_id in (WARN_REPORT_ID, f"{7:032x}"):
            interaction = MagicMock(spec=discord.Interaction)
            interaction.type = discord.InteractionType.component
            interaction.data = {"custom_id": custom_id, "component_type": 2}
            interaction.message = SimpleNamespace(id=1, components=[])
            interaction.extras = {}
            bot.dispatch("interaction", interaction)
            assert interaction.extras["fw_unrouted"] is (custom_id != WARN_REPORT_ID)
        assert ("on_interaction", False) in scheduled
        assert ("on_interaction", True) in scheduled

    asyncio.run(scenario())


def test_old_alert_confirm_button_opens_the_form_for_a_moderator() -> None:
    async def scenario() -> None:
        services = _services()
        interaction = _interaction(moderator=True)
        interaction.type = discord.InteractionType.component
        interaction.message = _legacy_message("Báo cáo", "Moderator xác nhận")
        interaction.data = {"custom_id": f"{1:032x}", "component_type": 2}
        await _answer_unrouted(interaction, services)
        interaction.response.send_modal.assert_awaited_once()
        assert interaction.response.send_modal.await_args.args[0].source == "mod_confirmed"

    asyncio.run(scenario())


def test_old_alert_confirm_button_still_refuses_a_non_moderator() -> None:
    async def scenario() -> None:
        services = _services()
        interaction = _interaction(moderator=False)
        interaction.type = discord.InteractionType.component
        interaction.message = _legacy_message("Báo cáo", "Moderator xác nhận")
        interaction.data = {"custom_id": f"{1:032x}", "component_type": 2}
        await _answer_unrouted(interaction, services)
        interaction.response.send_modal.assert_not_awaited()
        assert _sent(interaction) == "Chỉ moderator được phép xác nhận."

    asyncio.run(scenario())


@pytest.mark.parametrize("label", ["Tiếp tục", "Dừng", "Xác nhận thay thế"])
def test_other_expired_buttons_get_a_clear_answer_not_a_timeout(label: str) -> None:
    async def scenario() -> None:
        interaction = _interaction(moderator=True)
        interaction.type = discord.InteractionType.component
        interaction.message = _legacy_message(label)
        interaction.data = {"custom_id": f"{0:032x}", "component_type": 2}
        await _answer_unrouted(interaction, _services())
        interaction.response.send_modal.assert_not_awaited()
        assert "hết hạn" in _sent(interaction)

    asyncio.run(scenario())


def test_form_opened_before_a_restart_is_answered_and_writes_nothing() -> None:
    async def scenario() -> None:
        services = _services()
        interaction = _interaction(moderator=True)
        interaction.type = discord.InteractionType.modal_submit
        interaction.message = None
        interaction.data = {"custom_id": "f" * 32}
        await _answer_unrouted(interaction, services)
        services.api.submit_evidence.assert_not_awaited()
        assert "chưa gửi gì" in _sent(interaction)

    asyncio.run(scenario())


# --- authorization ---------------------------------------------------------------------------


def test_non_moderator_cannot_open_or_submit_the_confirmation() -> None:
    async def scenario() -> None:
        services = _services()
        view = WarningView(services)
        clicker = _interaction(moderator=False)
        await view.confirm_button.callback(clicker)
        clicker.response.send_modal.assert_not_awaited()
        # a form opened while still moderator is checked again on submit
        submitter = _interaction(moderator=False)
        await _modal(services, "mod_confirmed").on_submit(submitter)
        services.api.submit_evidence.assert_not_awaited()
        assert "không còn hiệu lực" in _sent(submitter)

    asyncio.run(scenario())


def test_anyone_may_report_but_the_report_is_not_a_confirmation() -> None:
    async def scenario() -> None:
        services = _services(SimpleNamespace(submit_evidence=AsyncMock(return_value=_ok())))
        clicker = _interaction(moderator=False)
        await WarningView(services).report_button.callback(clicker)
        modal = clicker.response.send_modal.await_args.args[0]
        assert modal.source == "user_report"

    asyncio.run(scenario())


def test_buttons_and_confirm_work_in_the_moderator_channel_outside_the_list() -> None:
    settings = _settings(channel_ids=frozenset({CHANNEL}))
    assert _channel_allowed(settings, MOD_CHANNEL)
    assert not _channel_allowed(settings, 77)


# --- success, timing, idempotency ------------------------------------------------------------


def test_confirmation_success_shows_the_backend_result() -> None:
    async def scenario() -> None:
        api = SimpleNamespace(submit_evidence=AsyncMock(return_value=_ok(status="verified")))
        services = _services(api)
        interaction = _interaction(moderator=True)
        await _modal(services, "mod_confirmed").on_submit(interaction)
        request = api.submit_evidence.await_args.args[0]
        assert request.source == "mod_confirmed"
        assert request.reporter_hash == "r_mod42"
        text = _sent(interaction)
        assert text.startswith("Xác nhận moderator đã được ghi nhận.")
        assert "đã xác minh · 1 người báo cáo" in text

    asyncio.run(scenario())


def test_slow_backend_is_deferred_before_the_call_and_answered_by_followup() -> None:
    async def scenario() -> None:
        interaction = _interaction(moderator=True)

        async def slow(request: object) -> EvidenceCreateResponse:
            # Discord's 3-second window is already closed by defer() when the call starts
            assert interaction.response.defer.await_count == 1
            await asyncio.sleep(0.2)  # stands in for a backend slower than 3 s
            return _ok()

        services = _services(SimpleNamespace(submit_evidence=AsyncMock(side_effect=slow)))
        await _modal(services, "mod_confirmed").on_submit(interaction)
        interaction.response.defer.assert_awaited_once_with(ephemeral=True, thinking=True)
        interaction.followup.send.assert_awaited_once()
        interaction.response.send_message.assert_not_awaited()

    asyncio.run(scenario())


def test_double_submit_while_in_flight_writes_once() -> None:
    async def scenario() -> None:
        release = asyncio.Event()

        async def blocked(request: object) -> EvidenceCreateResponse:
            await release.wait()
            return _ok()

        api = SimpleNamespace(submit_evidence=AsyncMock(side_effect=blocked))
        services = _services(api)
        first, second = _interaction(moderator=True), _interaction(moderator=True)
        task = asyncio.create_task(_modal(services, "mod_confirmed").on_submit(first))
        await asyncio.sleep(0)
        await _modal(services, "mod_confirmed").on_submit(second)
        assert "đang được xử lý" in _sent(second)
        release.set()
        await task
        assert api.submit_evidence.await_count == 1
        assert "đã được ghi nhận" in _sent(first)
        assert not bot_module._evidence_in_flight

    asyncio.run(scenario())


def test_repeat_confirmation_is_reported_as_merged_not_as_new() -> None:
    async def scenario() -> None:
        api = SimpleNamespace(submit_evidence=AsyncMock(return_value=_ok(merged=True, reporters=1)))
        interaction = _interaction(moderator=True)
        await _modal(_services(api), "mod_confirmed").on_submit(interaction)
        text = _sent(interaction)
        assert "gộp vào hồ sơ có sẵn" in text
        assert "không tạo bản trùng" in text
        assert "đã được ghi nhận" not in text

    asyncio.run(scenario())


# --- backend failures ------------------------------------------------------------------------


@pytest.mark.parametrize(
    ("status", "code", "expected"),
    [
        (None, "engine_unavailable", "không phản hồi"),
        (401, "invalid_api_key", "không xác thực"),
        (403, "bad_request", "FW_EVIDENCE_GRANTS"),
        (422, "invalid_recipient", "Số tài khoản không hợp lệ"),
        (400, "bad_request", "từ chối dữ liệu"),
        (429, "rate_limited", "Thử lại sau 7 giây"),
        (500, "internal_error", "HTTP 500"),
        (503, "internal_error", "HTTP 503"),
    ],
)
def test_backend_failure_is_never_shown_as_success(
    status: int | None, code: str, expected: str
) -> None:
    async def scenario() -> None:
        failure = ApiFailure(status, code, "req_test", retry_after=7)
        api = SimpleNamespace(submit_evidence=AsyncMock(side_effect=failure))
        interaction = _interaction(moderator=True)
        await _modal(_services(api), "mod_confirmed").on_submit(interaction)
        text = _sent(interaction)
        assert expected in text
        assert text.startswith("⚠️")
        assert "đã được ghi nhận" not in text and "gộp vào hồ sơ" not in text
        assert "chưa được ghi" in text or "Không xác nhận được việc ghi" in text
        assert "req_test" in text
        assert not bot_module._evidence_in_flight  # a failure does not block a retry

    asyncio.run(scenario())


def test_crash_after_defer_still_answers_the_moderator() -> None:
    async def scenario() -> None:
        api = SimpleNamespace(submit_evidence=AsyncMock(side_effect=RuntimeError("boom")))
        interaction = _interaction(moderator=True)
        modal = _modal(_services(api), "mod_confirmed")
        with pytest.raises(RuntimeError):
            await modal.on_submit(interaction)
        interaction.response.is_done.return_value = True
        await modal.on_error(interaction, RuntimeError("boom"))
        assert "Lỗi nội bộ" in interaction.followup.send.await_args.args[0]

    asyncio.run(scenario())


def test_confirm_command_uses_the_same_pipeline() -> None:
    async def scenario() -> None:
        failure = ApiFailure(403, "bad_request", "req_cmd")
        api = SimpleNamespace(submit_evidence=AsyncMock(side_effect=failure))
        services = _services(api)
        interaction = _interaction(moderator=True)
        await SafeTransferCommands.confirm.callback(
            SimpleNamespace(services=services, _user_api_budget=AsyncMock(return_value=True)),
            interaction,
            "VCB",
            SYNTHETIC_ACCOUNT,
            app_commands.Choice(name="other", value="other"),
        )
        interaction.response.defer.assert_awaited_once()
        assert "FW_EVIDENCE_GRANTS" in _sent(interaction)

    asyncio.run(scenario())


# --- synthetic / live isolation and S05 ------------------------------------------------------


def test_simulation_channel_refuses_a_real_account_before_any_write() -> None:
    async def scenario() -> None:
        services = _services()
        for source in ("user_report", "mod_confirmed"):
            interaction = _interaction(moderator=True, channel=SIM_CHANNEL)
            await _modal(services, source, account=REAL_ACCOUNT).on_submit(interaction)
            assert "999000" in _sent(interaction)
        services.api.submit_evidence.assert_not_awaited()

    asyncio.run(scenario())


def test_s05_report_then_confirmation_in_the_simulation_channel() -> None:
    """S05: a fresh synthetic account is reported, then confirmed by a real moderator."""

    async def scenario() -> None:
        api = SimpleNamespace(
            submit_evidence=AsyncMock(
                side_effect=[
                    _ok(status="simulation", reporters=1),
                    _ok(status="simulation", merged=True, reporters=2),
                ]
            )
        )
        services = _services(api)
        reporter = _interaction(moderator=False, channel=SIM_CHANNEL, user_id=7)
        await _modal(services, "user_report").on_submit(reporter)
        moderator = _interaction(moderator=True, channel=SIM_CHANNEL, user_id=8)
        await _modal(services, "mod_confirmed").on_submit(moderator)
        sources = [call.args[0].source for call in api.submit_evidence.await_args_list]
        assert sources == ["user_report", "mod_confirmed"]
        accounts = {
            call.args[0].indicator_input.recipient.account_no
            for call in api.submit_evidence.await_args_list
        }
        assert accounts == {SYNTHETIC_ACCOUNT}
        assert "dữ liệu mô phỏng" in _sent(reporter)
        assert "2 người báo cáo" in _sent(moderator)

    asyncio.run(scenario())


def test_real_account_outside_the_simulation_channel_is_not_labelled_synthetic() -> None:
    async def scenario() -> None:
        api = SimpleNamespace(submit_evidence=AsyncMock(return_value=_ok()))
        interaction = _interaction(moderator=True, channel=MOD_CHANNEL)
        await _modal(_services(api), "mod_confirmed", account=REAL_ACCOUNT).on_submit(interaction)
        api.submit_evidence.assert_awaited_once()
        assert "mô phỏng" not in _sent(interaction)

    asyncio.run(scenario())
