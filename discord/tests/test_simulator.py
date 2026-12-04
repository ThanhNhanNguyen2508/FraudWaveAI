from __future__ import annotations

import asyncio
import json
from datetime import UTC, datetime
from types import SimpleNamespace
from unittest.mock import AsyncMock, MagicMock

import discord
import pytest

from fraudweave_tv2.api import ApiFailure
from fraudweave_tv2.bot import FraudWeaveBot, _screening_request
from fraudweave_tv2.config import Settings, SettingsError, SimulatorSettings
from fraudweave_tv2.contracts import ScreeningResponse
from fraudweave_tv2.identity import HmacIdentityProvider
from fraudweave_tv2.limits import DuplicateEventGuard, SlidingWindowLimiter
from fraudweave_tv2.simulator.cog import SafeCheck, SimulatorCog, amount_band, describe_outcome
from fraudweave_tv2.simulator.dispatcher import DispatchError, WebhookDispatcher
from fraudweave_tv2.simulator.loader import (
    FIXTURES_NAME,
    PACK_NAME,
    PROJECT_ROOT,
    ScenarioError,
    asset_path,
    load_scenario,
    scenario_titles,
)
from fraudweave_tv2.simulator.outcomes import OutcomeBoard, ScreenOutcome
from fraudweave_tv2.simulator.session import SessionManager

GUILD, CHANNEL, WEBHOOK = 11, 22, 33
SIMULATOR = SimulatorSettings(GUILD, CHANNEL, "https://discord.com/api/webhooks/33/x", WEBHOOK)
ALL_IDS = [f"S0{n}" for n in range(1, 8)]


def _settings(**overrides: object) -> SimpleNamespace:
    values = dict(
        guild_ids=frozenset({GUILD}),
        channel_ids=frozenset({CHANNEL}),
        mod_channel_id=None,
        safe_transfer_web_url="https://check.example.test/web",
        safe_transfer_mode="demo",
        delete_tier3_messages=False,
        simulator=SIMULATOR,
    )
    return SimpleNamespace(**(values | overrides))


# --- loader --------------------------------------------------------------------------------


def test_all_seven_scenarios_bind_without_placeholders() -> None:
    assert [key for key, _ in scenario_titles()] == ALL_IDS
    for key in ALL_IDS:
        scenario = load_scenario(key)
        assert "{{" not in json.dumps(scenario.steps, ensure_ascii=False)
        for item in scenario.fixtures.values():
            if "account_no" in item and not item.get("real_published"):
                assert item["account_no"].startswith("999000")


def test_community_report_account_is_fresh_per_run() -> None:
    first = load_scenario("S05", clock=lambda: 1_000_000.0)
    second = load_scenario("S05", clock=lambda: 1_000_001.0)
    assert (
        first.fixtures["community_report"]["account_no"]
        != second.fixtures["community_report"]["account_no"]
    )


def _copy_pack(tmp_path, fixtures: dict) -> None:
    (tmp_path / PACK_NAME).write_bytes((PROJECT_ROOT / PACK_NAME).read_bytes())
    (tmp_path / FIXTURES_NAME).write_text(json.dumps(fixtures), encoding="utf-8")


def test_loader_refuses_real_looking_account_and_missing_fixture(tmp_path) -> None:
    _copy_pack(tmp_path, {"job_deposit": {"bank": "VCB", "account_no": "1234567890"}})
    with pytest.raises(ScenarioError, match="not a synthetic"):
        load_scenario("S03", tmp_path)
    _copy_pack(tmp_path, {})
    with pytest.raises(ScenarioError, match="Missing fixture"):
        load_scenario("S03", tmp_path)
    assert load_scenario("S04", tmp_path).id == "S04"


def test_qr_images_still_match_the_shared_fixtures() -> None:
    """The PNGs encode these accounts: regenerate them if TV2's fixtures change."""
    fixtures = load_scenario("S02").fixtures
    assert fixtures["charity_official"] == {"bank": "VCB", "account_no": "9990000000001"}
    assert fixtures["charity_wrong"] == {"bank": "VCB", "account_no": "9990000000088"}
    assert asset_path("charity_official").is_file() and asset_path("charity_wrong").is_file()


def test_asset_path_cannot_leave_assets_directory() -> None:
    with pytest.raises(ScenarioError):
        asset_path("../loader")


# --- session and outcomes ------------------------------------------------------------------


def test_single_session_expires_after_inactivity() -> None:
    now = [0.0]
    manager = SessionManager(600, clock=lambda: now[0])
    scenario = load_scenario("S04")
    session = manager.start(scenario, 1)
    assert session is not None
    assert manager.start(scenario, 2) is None
    now[0] = 599
    manager.touch(session)
    now[0] = 1198
    assert manager.current() is session
    now[0] = 1199
    assert manager.current() is None
    assert manager.start(scenario, 2) is not None


async def test_outcome_board_handles_both_orders_and_timeout() -> None:
    board = OutcomeBoard()
    board.record(1, ScreenOutcome("ok", tier=0))
    assert (await board.wait(1, 0.01)).tier == 0
    waiter = asyncio.create_task(board.wait(2, 1))
    await asyncio.sleep(0)
    board.record(2, ScreenOutcome("error", error="x"))
    assert (await waiter).status == "error"
    assert (await board.wait(3, 0.01)).status == "not_received"


def test_failures_are_never_described_as_tier_zero() -> None:
    assert "Tier 0 (không cảnh báo)" in describe_outcome(ScreenOutcome("ok", tier=0))
    for outcome in (ScreenOutcome("error", error="timeout"), ScreenOutcome("not_received")):
        assert "Đây không phải Tier 0" in describe_outcome(outcome)


# --- bot pipeline --------------------------------------------------------------------------


def _message(*, webhook_id: int | None, bot: bool, channel_id: int = CHANNEL, message_id: int = 5):
    author = MagicMock(spec=discord.User)
    author.id = webhook_id or 99
    author.bot = bot
    return SimpleNamespace(
        id=message_id,
        guild=SimpleNamespace(id=GUILD, me=None),
        channel=SimpleNamespace(id=channel_id),
        webhook_id=webhook_id,
        author=author,
        content="synthetic",
        attachments=[],
        edited_at=None,
        reply=AsyncMock(),
    )


def _bot(api: SimpleNamespace, **overrides: object) -> FraudWeaveBot:
    services = SimpleNamespace(
        settings=_settings(**overrides),
        api=api,
        identity=HmacIdentityProvider(b"k" * 32),
        user_limiter=SlidingWindowLimiter(10, 60),
        global_limiter=SlidingWindowLimiter(60, 60),
        duplicate_guard=DuplicateEventGuard(),
    )
    return FraudWeaveBot(services)


def _api(**kwargs: object) -> SimpleNamespace:
    return SimpleNamespace(screen=AsyncMock(**kwargs))


async def test_allowlisted_npc_is_screened_without_invented_member_data() -> None:
    api = _api(return_value=ScreeningResponse(tier=0, screening_id=None))
    bot = _bot(api)
    await bot.on_message(_message(webhook_id=WEBHOOK, bot=True))
    sender = api.screen.await_args.args[0].sender
    assert sender["sender_hash"].startswith("m_")
    assert sender["is_anchor"] is False
    assert "account_age_days" not in sender and "joined_age_days" not in sender
    assert (await bot.npc_outcomes.wait(5, 0.01)).tier == 0


@pytest.mark.parametrize(
    ("message", "overrides"),
    [
        (_message(webhook_id=44, bot=True), {}),
        (_message(webhook_id=None, bot=True), {}),
        (_message(webhook_id=WEBHOOK, bot=True, channel_id=23), {}),
        (_message(webhook_id=WEBHOOK, bot=True), {"simulator": None}),
    ],
    ids=["other-webhook", "bot", "other-channel", "simulator-off"],
)
async def test_other_automated_messages_stay_ignored(message, overrides) -> None:
    api = _api()
    bot = _bot(api, **overrides)
    await bot.on_message(message)
    api.screen.assert_not_awaited()


async def test_npc_edit_is_ignored() -> None:
    api = _api()
    message = _message(webhook_id=WEBHOOK, bot=True)
    await _bot(api).on_message_edit(message, message)
    api.screen.assert_not_awaited()


async def test_npc_api_failure_is_recorded_as_error_without_reply() -> None:
    api = _api(side_effect=ApiFailure(None, "engine_unavailable", "req_x"))
    bot = _bot(api)
    message = _message(webhook_id=WEBHOOK, bot=True)
    await bot.on_message(message)
    outcome = await bot.npc_outcomes.wait(5, 0.01)
    assert outcome.status == "error" and outcome.tier is None
    message.reply.assert_not_awaited()


async def test_npc_warning_uses_the_normal_guardian_reply() -> None:
    api = _api(
        return_value=ScreeningResponse(
            tier=2,
            screening_id="scr_" + "a" * 22,
            contradictions=[{"code": "C1", "message_vi": "synthetic"}],
        )
    )
    bot = _bot(api)
    message = _message(webhook_id=WEBHOOK, bot=True)
    await bot.on_message(message)
    message.reply.assert_awaited_once()
    assert (await bot.npc_outcomes.wait(5, 0.01)).codes == ("C1",)


def test_non_member_human_is_still_rejected() -> None:
    message = _message(webhook_id=None, bot=False)
    with pytest.raises(ValueError):
        _screening_request(message, HmacIdentityProvider(b"k" * 32), edited=False)


# --- cog -----------------------------------------------------------------------------------


class _Dispatcher:
    def __init__(self, board: OutcomeBoard, outcome: ScreenOutcome) -> None:
        self.board, self.outcome = board, outcome
        self.sent: list[tuple[str, str, int]] = []
        self.verify = AsyncMock()

    async def send(self, name: str, text: str, files=()) -> int:
        self.sent.append((name, text, len(files)))
        message_id = len(self.sent)
        self.board.record(message_id, self.outcome)
        return message_id


def _cog(outcome: ScreenOutcome | None = None) -> tuple[SimulatorCog, _Dispatcher]:
    board = OutcomeBoard()
    dispatcher = _Dispatcher(board, outcome or ScreenOutcome("ok", tier=0))
    cog = SimulatorCog(MagicMock(), _settings(), board, dispatcher=dispatcher)
    return cog, dispatcher


@pytest.fixture(autouse=True)
def _no_delay(monkeypatch: pytest.MonkeyPatch) -> None:
    real_sleep = asyncio.sleep

    async def instant(_seconds: float, *args: object) -> None:
        await real_sleep(0)

    monkeypatch.setattr("fraudweave_tv2.simulator.cog.asyncio.sleep", instant)


def _interaction(user_id: int, *, channel: object, moderator: bool = False) -> SimpleNamespace:
    return SimpleNamespace(
        guild_id=GUILD,
        channel_id=CHANNEL,
        channel=channel,
        user=SimpleNamespace(
            id=user_id, guild_permissions=SimpleNamespace(manage_messages=moderator)
        ),
        response=SimpleNamespace(defer=AsyncMock(), send_message=AsyncMock()),
        followup=SimpleNamespace(send=AsyncMock()),
    )


def _posted(channel: SimpleNamespace) -> str:
    return "\n".join(call.args[0] for call in channel.send.await_args_list)


@pytest.mark.parametrize("scenario_id", ALL_IDS)
async def test_every_scenario_runs_to_the_end(scenario_id: str) -> None:
    cog, dispatcher = _cog()
    channel = SimpleNamespace(send=AsyncMock())
    interaction = _interaction(1, channel=channel)
    await SimulatorCog.demo.callback(cog, interaction, SimpleNamespace(value=scenario_id))
    for _ in range(10):
        session = cog.sessions.current()
        if session is None:
            break
        await session.task
        if cog.sessions.current() is session:
            await cog.handle_next(interaction)
    assert cog.sessions.current() is None
    scenario = load_scenario(scenario_id)
    assert len(dispatcher.sent) == sum(s["type"] == "npc_message" for s in scenario.steps)
    assert f"Kết thúc {scenario_id}" in _posted(channel)


async def test_s04_sends_four_messages_from_two_npcs() -> None:
    cog, dispatcher = _cog()
    channel = SimpleNamespace(send=AsyncMock())
    await SimulatorCog.demo.callback(
        cog, _interaction(1, channel=channel), SimpleNamespace(value="S04")
    )
    await cog.sessions.current().task
    assert len(dispatcher.sent) == 4
    assert len({name for name, _, _ in dispatcher.sent}) == 2


async def test_only_owner_continues_and_stale_button_is_rejected() -> None:
    cog, _ = _cog()
    channel = SimpleNamespace(send=AsyncMock())
    await SimulatorCog.demo.callback(
        cog, _interaction(1, channel=channel), SimpleNamespace(value="S04")
    )
    session = cog.sessions.current()
    await session.task
    index = session.index
    await cog.handle_next(_interaction(2, channel=channel))
    await cog.handle_next(_interaction(1, channel=channel), expected=(session.id, index - 1))
    await cog.handle_stop(_interaction(2, channel=channel))
    assert cog.sessions.current() is session and session.index == index
    await cog.handle_stop(_interaction(2, channel=channel, moderator=True))
    assert cog.sessions.current() is None


async def test_stop_cancels_a_running_scenario() -> None:
    cog, dispatcher = _cog()
    cog.board = OutcomeBoard()  # no outcome will arrive: the run is waiting
    channel = SimpleNamespace(send=AsyncMock())
    await SimulatorCog.demo.callback(
        cog, _interaction(1, channel=channel), SimpleNamespace(value="S04")
    )
    task = cog.sessions.current().task
    while not dispatcher.sent:  # asyncio.sleep is patched, so yield until the first send
        await asyncio.sleep(0)
    await cog.handle_stop(_interaction(1, channel=channel))
    with pytest.raises(asyncio.CancelledError):
        await task
    assert len(dispatcher.sent) == 1


async def test_second_user_is_told_the_simulator_is_busy() -> None:
    cog, _ = _cog()
    channel = SimpleNamespace(send=AsyncMock())
    await SimulatorCog.demo.callback(
        cog, _interaction(1, channel=channel), SimpleNamespace(value="S04")
    )
    second = _interaction(2, channel=channel)
    await SimulatorCog.demo.callback(cog, second, SimpleNamespace(value="S04"))
    assert "phiên mô phỏng khác" in second.followup.send.await_args.args[0]
    await cog.cog_unload()


async def test_dispatcher_refuses_webhook_of_another_channel() -> None:
    webhook = SimpleNamespace(
        fetch=AsyncMock(return_value=SimpleNamespace(guild_id=GUILD, channel_id=999))
    )
    with pytest.raises(DispatchError):
        await WebhookDispatcher(webhook, guild_id=GUILD, channel_id=CHANNEL).verify()


# --- settings ------------------------------------------------------------------------------


def _env(monkeypatch: pytest.MonkeyPatch, **extra: str) -> None:
    base = {
        "DISCORD_BOT_TOKEN": "test-token",
        "API_BASE_URL": "http://localhost:8000",
        "API_KEY": "test-api-key",
        "FW_IDENTITY_HMAC_KEY": "test-identity-key-at-least-32-chars",
        "DISCORD_GUILD_IDS": "11",
        "DISCORD_CHANNEL_IDS": "22",
        "DISCORD_MOD_CHANNEL_ID": "",
        "SIMULATOR_ENABLED": "true",
        "SIM_GUILD_A_ID": "11",
        "SIM_CHANNEL_A_ID": "22",
        "SIM_WEBHOOK_A_URL": "https://discord.com/api/webhooks/33/secret-part",
        "SIM_SESSION_TIMEOUT_SECONDS": "",
        "SIM_DEMO_GROUP_HASH": "",
        "DISCORD_SCREEN_SCOPE": "",
        "DISCORD_MOD_ROLE_ID": "",
    }
    for name, value in (base | extra).items():
        monkeypatch.setenv(name, value)


def test_simulator_settings_parse_and_hide_webhook(monkeypatch: pytest.MonkeyPatch) -> None:
    _env(monkeypatch)
    settings = Settings.from_env()
    assert settings.simulator.webhook_id == 33
    assert settings.simulator.session_timeout_seconds == 600
    assert "secret-part" not in repr(settings)
    _env(monkeypatch, SIMULATOR_ENABLED="false")
    assert Settings.from_env().simulator is None


@pytest.mark.parametrize(
    "extra",
    [
        {"SIM_CHANNEL_A_ID": "23", "DISCORD_SCREEN_SCOPE": "channels"},
        {"SIM_GUILD_A_ID": "12"},
        {"SIM_DEMO_GROUP_HASH": "123456"},
        {"DISCORD_MOD_CHANNEL_ID": "22"},
        {"SIM_WEBHOOK_A_URL": "https://example.test/secret-part"},
        {"SIM_SESSION_TIMEOUT_SECONDS": "5"},
    ],
)
def test_simulator_settings_fail_closed(monkeypatch: pytest.MonkeyPatch, extra: dict) -> None:
    _env(monkeypatch, **extra)
    with pytest.raises(SettingsError) as error:
        Settings.from_env()
    assert "secret-part" not in str(error.value)


async def test_simulator_webhook_wins_over_the_demo_webhook_allowlist() -> None:
    """Listing the same webhook in both settings must not send invented sender ages."""
    api = _api(return_value=ScreeningResponse(tier=0))
    bot = _bot(api, demo_webhook_ids=frozenset({WEBHOOK}))
    await bot.on_message(_message(webhook_id=WEBHOOK, bot=True))
    assert "joined_age_days" not in api.screen.await_args.args[0].sender


@pytest.mark.parametrize("channel_id", [CHANNEL, 777])
async def test_all_channels_mode_screens_any_channel_of_the_guild(channel_id: int) -> None:
    api = _api(return_value=ScreeningResponse(tier=0))
    bot = _bot(api, all_channels=True, channel_ids=frozenset(), mod_channel_id=888)
    message = _message(webhook_id=44, bot=False, channel_id=channel_id)
    message.webhook_id = None
    message.author = MagicMock(spec=discord.Member)
    message.author.bot = False
    message.author.id = 99
    message.author.created_at = message.author.joined_at = datetime.now(UTC)
    await bot.on_message(message)
    api.screen.assert_awaited_once()


@pytest.mark.parametrize(
    ("channel_id", "guild_id"), [(888, GUILD), (777, 12)], ids=["mod-channel", "other-guild"]
)
async def test_all_channels_mode_keeps_its_limits(channel_id: int, guild_id: int) -> None:
    api = _api()
    bot = _bot(api, all_channels=True, channel_ids=frozenset(), mod_channel_id=888)
    message = _message(webhook_id=None, bot=False, channel_id=channel_id)
    message.guild.id = guild_id
    await bot.on_message(message)
    api.screen.assert_not_awaited()


def test_star_enables_all_channels(monkeypatch: pytest.MonkeyPatch) -> None:
    _env(monkeypatch, DISCORD_CHANNEL_IDS="*")
    settings = Settings.from_env()
    assert settings.all_channels and settings.simulator is not None
    assert settings.simulator.channel_id == CHANNEL


# --- Task 1: channel scope, skip logging and moderator alerts --------------------------------


def _human(channel_id: int = CHANNEL, message_id: int = 5):
    message = _message(webhook_id=None, bot=False, channel_id=channel_id, message_id=message_id)
    message.author = MagicMock(spec=discord.Member)
    message.author.bot = False
    message.author.id = 99
    message.author.created_at = message.author.joined_at = datetime.now(UTC)
    message.jump_url = "https://discord.com/channels/synthetic"
    return message


async def test_new_channel_is_screened_in_default_guild_scope() -> None:
    api = _api(return_value=ScreeningResponse(tier=0))
    bot = _bot(api, all_channels=True, channel_ids=frozenset(), screen_scope="guild")
    await bot.on_message(_human(channel_id=123456))  # a channel created after start-up
    api.screen.assert_awaited_once()


async def test_out_of_scope_channel_is_logged_not_silently_dropped(caplog) -> None:
    api = _api()
    bot = _bot(api)  # explicit channel list
    with caplog.at_level("INFO"):
        await bot.on_message(_human(channel_id=123456))
    api.screen.assert_not_awaited()
    assert "reason=channel_out_of_scope" in caplog.text
    assert "123456" not in caplog.text and "synthetic" not in caplog.text


def _mod_bot(api, monkeypatch, *, role: int | None = 77):
    bot = _bot(api, mod_channel_id=888, mod_role_id=role)
    mod_channel = MagicMock(spec=discord.TextChannel)
    mod_channel.send = AsyncMock()
    monkeypatch.setattr(bot, "get_channel", lambda channel_id: mod_channel)
    return bot, mod_channel


async def test_tier2_pings_the_moderator_role_once_per_message(monkeypatch) -> None:
    api = _api(return_value=ScreeningResponse(tier=2, screening_id="scr_" + "a" * 22))
    bot, mod_channel = _mod_bot(api, monkeypatch)
    message = _human()
    await bot.on_message(message)
    message.edited_at = datetime.now(UTC)
    await bot.on_message_edit(message, message)  # screened again after an edit
    assert api.screen.await_count == 2
    mod_channel.send.assert_awaited_once()
    content = mod_channel.send.await_args.args[0]
    assert content.startswith("<@&77> ")
    mentions = mod_channel.send.await_args.kwargs["allowed_mentions"]
    assert mentions.everyone is False and mentions.users is False
    assert [role.id for role in mentions.roles] == [77]
    message.reply.assert_awaited()  # the public warning is still posted


async def test_tier1_notifies_moderators_without_a_ping(monkeypatch) -> None:
    api = _api(return_value=ScreeningResponse(tier=1))
    bot, mod_channel = _mod_bot(api, monkeypatch)
    message = _human()
    await bot.on_message(message)
    assert not mod_channel.send.await_args.args[0].startswith("<@&")
    message.reply.assert_not_awaited()


async def test_tier0_and_npc_warnings_do_not_page_moderators(monkeypatch) -> None:
    api = _api(return_value=ScreeningResponse(tier=0))
    bot, mod_channel = _mod_bot(api, monkeypatch)
    await bot.on_message(_human())
    api.screen.return_value = ScreeningResponse(tier=3, screening_id="scr_" + "b" * 22)
    await bot.on_message(_message(webhook_id=WEBHOOK, bot=True, message_id=6))
    mod_channel.send.assert_not_awaited()


async def test_moderator_channel_is_never_screened(monkeypatch) -> None:
    api = _api()
    bot = _bot(api, all_channels=True, channel_ids=frozenset(), mod_channel_id=888)
    await bot.on_message(_human(channel_id=888))
    api.screen.assert_not_awaited()


# --- Task 3: NPC lines in the synthetic data scope -------------------------------------------


async def test_npc_is_screened_in_demo_scope_inside_the_synthetic_group() -> None:
    api = _api(return_value=ScreeningResponse(tier=2, screening_id="scr_" + "c" * 22))
    bot = _bot(api)
    message = _message(webhook_id=WEBHOOK, bot=True)
    await bot.on_message(message)
    request = api.screen.await_args.args[0]
    assert request.mode == "demo" and request.guild_hash == "g_demo_lop5a"
    outcome = await bot.npc_outcomes.wait(5, 0.01)
    assert outcome.scope == "demo" and outcome.screening_id
    # the public warning must not carry a demo screening_id to the live web page
    view = message.reply.await_args.kwargs["view"]
    assert all("#sid=" not in (getattr(item, "url", None) or "") for item in view.children)


async def test_human_messages_keep_the_server_mode_and_real_guild() -> None:
    api = _api(return_value=ScreeningResponse(tier=0))
    bot = _bot(api, all_channels=True, channel_ids=frozenset())
    await bot.on_message(_human())
    request = api.screen.await_args.args[0]
    assert request.mode is None and request.guild_hash != "g_demo_lop5a"
    assert "mode" not in request.model_dump(exclude_none=True)


async def test_old_backend_without_demo_scope_falls_back_once() -> None:
    api = _api(
        side_effect=[
            ApiFailure(400, "bad_request", "req_a"),
            ScreeningResponse(tier=0),
            ScreeningResponse(tier=0),
        ]
    )
    bot = _bot(api)
    await bot.on_message(_message(webhook_id=WEBHOOK, bot=True, message_id=5))
    await bot.on_message(_message(webhook_id=WEBHOOK, bot=True, message_id=6))
    calls = [call.args[0] for call in api.screen.await_args_list]
    assert [c.mode for c in calls] == ["demo", None, None]
    assert calls[1].guild_hash != "g_demo_lop5a"
    assert (await bot.npc_outcomes.wait(5, 0.01)).scope == "server"
    assert bot.demo_scope_supported is False


async def test_bad_request_after_demo_scope_worked_is_an_error_not_a_fallback() -> None:
    api = _api(side_effect=[ScreeningResponse(tier=0), ApiFailure(400, "bad_request", "req_b")])
    bot = _bot(api)
    await bot.on_message(_message(webhook_id=WEBHOOK, bot=True, message_id=5))
    await bot.on_message(_message(webhook_id=WEBHOOK, bot=True, message_id=6))
    assert api.screen.await_count == 2
    assert (await bot.npc_outcomes.wait(6, 0.01)).status == "error"


async def test_npc_qr_attachment_is_decoded_and_sent_to_guardian() -> None:
    from fraudweave_tv2.limits import QrRequestGate

    api = _api(return_value=ScreeningResponse(tier=0))
    api.decode_qr = AsyncMock(return_value={"vietqr_payload": "000201synthetic"})
    bot = _bot(api)
    bot.services.qr_gate = QrRequestGate()
    message = _message(webhook_id=WEBHOOK, bot=True)
    png = asset_path("charity_wrong").read_bytes()
    message.attachments = [SimpleNamespace(size=len(png), read=AsyncMock(return_value=png))]
    await bot.on_message(message)
    api.decode_qr.assert_awaited_once()
    assert api.screen.await_args.args[0].message["qr_payloads"] == ["000201synthetic"]


# --- Task 2: SafeTransfer checks from the simulator ------------------------------------------


def _check_cog(outcome: ScreenOutcome):
    from fraudweave_tv2.contracts import TransferRiskResponse
    from fraudweave_tv2.limits import QrRequestGate

    cog, dispatcher = _cog(outcome)
    result = TransferRiskResponse(
        verdict="red",
        recommended_action="cancel",
        recipient={"bank_short": "VCB", "account_masked": "*********0088"},
        contradictions=[],
        reason_codes=[],
        demo_data_used=True,
    )
    cog.bot.services = SimpleNamespace(
        api=SimpleNamespace(
            transfer_risk=AsyncMock(return_value=result),
            decode_qr=AsyncMock(return_value={"vietqr_payload": "000201qr"}),
        ),
        user_limiter=SlidingWindowLimiter(10, 60),
        global_limiter=SlidingWindowLimiter(60, 60),
        qr_gate=QrRequestGate(),
    )
    return cog, dispatcher


async def _run_until_checkpoint(cog, scenario_id: str, *, user: int = 1):
    channel = SimpleNamespace(send=AsyncMock())
    await SimulatorCog.demo.callback(
        cog, _interaction(user, channel=channel), SimpleNamespace(value=scenario_id)
    )
    await cog.sessions.current().task
    return channel


def _last_view(channel):
    return channel.send.await_args_list[-1].kwargs.get("view")


async def test_s02_check_uses_real_screening_id_and_the_qr_in_demo_scope() -> None:
    sid = "scr_" + "d" * 22
    cog, _ = _check_cog(ScreenOutcome("ok", tier=2, screening_id=sid, scope="demo"))
    channel = await _run_until_checkpoint(cog, "S02")
    check = _last_view(channel).check
    assert check.screening_id == sid and check.qr_fixture == "charity_wrong"
    clicker = _interaction(1, channel=channel)
    clicker.response.defer = AsyncMock()
    await cog.handle_check(clicker, cog.sessions.current().id, check)
    request = cog.bot.services.api.transfer_risk.await_args.args[0]
    assert request.mode == "demo" and request.screening_id == sid
    assert request.recipient.vietqr_payload == "000201qr" and request.claim_context is None
    assert "phạm vi dữ liệu mô phỏng" in clicker.followup.send.await_args.args[0]


async def test_s06_group_branch_is_blocked_without_a_real_screening_id() -> None:
    cog, _ = _check_cog(ScreenOutcome("ok", tier=0, screening_id=None, scope="demo"))
    channel = await _run_until_checkpoint(cog, "S06")
    session = cog.sessions.current()
    await cog.handle_next(_interaction(1, channel=channel))
    await session.task
    text = channel.send.await_args_list[-1].args[0]
    assert "BLOCKED nhánh này" in text
    assert _last_view(channel).check is None


async def test_s06_org_check_without_id_uses_the_scenario_declared_claim() -> None:
    cog, _ = _check_cog(ScreenOutcome("ok", tier=0, screening_id=None, scope="demo"))
    channel = await _run_until_checkpoint(cog, "S06")
    check = _last_view(channel).check
    assert check.screening_id is None
    # the org the scenario names for the published account, as one picks it on the web form
    assert check.claim == {
        "source": "user_declared",
        "claimed_org_raw": "Công ty Điện lực Tây Ninh",
    }
    assert (check.bank, check.account_no, check.qr_fixture) == (
        "ABBANK",
        "0471000647007",
        "public_official",
    )


async def test_s05_baseline_check_has_no_context_and_a_fresh_account() -> None:
    cog, _ = _check_cog(ScreenOutcome("ok", tier=2, screening_id="scr_" + "e" * 22, scope="demo"))
    channel = await _run_until_checkpoint(cog, "S05")
    check = _last_view(channel).check
    assert check.screening_id is None and check.claim is None and check.qr_fixture is None
    assert check.account_no.startswith("999000") and check.account_no != "9990000000066"


async def test_only_owner_or_moderator_can_run_a_check() -> None:
    cog, _ = _check_cog(ScreenOutcome("ok", tier=0, scope="demo"))
    channel = await _run_until_checkpoint(cog, "S07")
    check = _last_view(channel).check
    stranger = _interaction(2, channel=channel)
    await cog.handle_check(stranger, cog.sessions.current().id, check)
    cog.bot.services.api.transfer_risk.assert_not_awaited()
    assert "Chỉ người bắt đầu" in stranger.response.send_message.await_args.args[0]


async def test_check_failure_is_never_shown_as_a_verdict() -> None:
    cog, _ = _check_cog(ScreenOutcome("ok", tier=0, scope="demo"))
    cog.bot.services.api.transfer_risk.side_effect = ApiFailure(None, "engine_unavailable", "r")
    channel = await _run_until_checkpoint(cog, "S07")
    clicker = _interaction(1, channel=channel)
    await cog.handle_check(clicker, cog.sessions.current().id, _last_view(channel).check)
    sent = clicker.followup.send.await_args
    assert "KHÔNG KIỂM TRA ĐƯỢC" in sent.args[0] and "embed" not in sent.kwargs


def test_amount_bands() -> None:
    assert amount_band(50_000) == "lt_1m" and amount_band(2_000_000) == "1m_10m"
    assert SafeCheck("VCB", "9990000000001", "lt_1m").screening_id is None
