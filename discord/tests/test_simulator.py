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
from fraudweave_tv2.simulator.cog import SimulatorCog, describe_outcome, web_blocker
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
            if "account_no" in item:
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


def test_public_web_blocks_synthetic_scenarios_only() -> None:
    assert "BLOCKED" in web_blocker(_settings(), "S02")
    assert web_blocker(_settings(), "S07") is None
    local = _settings(safe_transfer_web_url="http://localhost:8000/web")
    assert web_blocker(local, "S02") is None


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
        {"SIM_CHANNEL_A_ID": "23"},
        {"SIM_GUILD_A_ID": "12"},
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
