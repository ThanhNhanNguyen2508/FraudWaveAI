"""`/demo`, `/demo_next`, `/demo_stop` and the scenario runner.

Cards show the real Guardian outcome. Expected values from the scenario pack are printed only as a
test oracle next to it; they never decide what is shown.
"""

from __future__ import annotations

import asyncio
import logging
from typing import Any
from urllib.parse import urlsplit

import discord
from discord import app_commands
from discord.ext import commands

from fraudweave_tv2.config import Settings, SimulatorSettings
from fraudweave_tv2.flows import SafeTransferHandoff
from fraudweave_tv2.simulator.dispatcher import DispatchError, WebhookDispatcher
from fraudweave_tv2.simulator.loader import (
    ScenarioError,
    asset_path,
    load_scenario,
    scenario_titles,
)
from fraudweave_tv2.simulator.outcomes import OutcomeBoard, ScreenOutcome
from fraudweave_tv2.simulator.session import Session, SessionManager

logger = logging.getLogger(__name__)

# Must exceed the screening request timeout (15 s in api.py), or a slow answer looks lost.
OUTCOME_TIMEOUT_SECONDS = 20.0
_LOOPBACK = frozenset({"localhost", "127.0.0.1", "::1"})
# Scenarios whose SafeTransfer result depends on synthetic data or on a demo-mode screening ID.
_NEEDS_SYNTHETIC_WEB = frozenset({"S01", "S02", "S05", "S06"})

_PREREQUISITES = {
    "S01": "Cần admin chạy `/setup` khai báo tài khoản quỹ {group_fund}.",
    "S02": "Backend cần có tổ chức synthetic EVN-demo và Guardian ở chế độ demo.",
    "S05": "Cần moderator thật bấm `/confirm`. Chỉ có một server: chưa chứng minh liên cộng đồng.",
    "S06": (
        "Cần EVN-demo (Guardian demo) và `/setup` tài khoản quỹ {group_fund}. "
        "NPC thủ quỹ chỉ là mô phỏng, không phải danh tính đã xác thực."
    ),
}


def web_blocker(settings: Settings, scenario_id: str) -> str | None:
    """Why the public Web Check cannot verify a synthetic scenario for an ordinary visitor."""
    url = settings.safe_transfer_web_url
    if not url:
        return "BLOCKED: chưa cấu hình SAFE_TRANSFER_WEB_URL."
    if scenario_id not in _NEEDS_SYNTHETIC_WEB or urlsplit(url).hostname in _LOOPBACK:
        return None
    return (
        "BLOCKED trên web công khai: dữ liệu synthetic và screening_id demo chỉ được đọc trong "
        "phiên kiểm thử có mã truy cập. Kết quả web ở bước này không dùng để nghiệm thu."
    )


def describe_outcome(outcome: ScreenOutcome) -> str:
    if outcome.status == "ok":
        codes = ", ".join(outcome.codes) or "không có"
        label = "Tier 0 (không cảnh báo)" if outcome.tier == 0 else f"Tier {outcome.tier}"
        return f"Guardian đã phân tích: **{label}** · mã: {codes}"
    if outcome.status == "error":
        return f"⚠️ **KHÔNG KIỂM TRA ĐƯỢC** ({outcome.error}). Đây không phải Tier 0."
    return "⚠️ **KHÔNG NHẬN ĐƯỢC KẾT QUẢ** từ pipeline của bot. Đây không phải Tier 0."


def _handoff_url(settings: Settings, screening_id: str | None) -> str | None:
    try:
        return SafeTransferHandoff(settings.safe_transfer_web_url).build_url(screening_id)
    except ValueError:
        return None


class CheckpointView(discord.ui.View):
    def __init__(self, cog: SimulatorCog, session: Session, url: str | None) -> None:
        super().__init__(timeout=cog.simulator.session_timeout_seconds)
        self.cog = cog
        self.session_id = session.id
        self.index = session.index
        if url:
            self.add_item(discord.ui.Button(label="Mở SafeTransfer Check", url=url))

    @discord.ui.button(label="Tiếp tục", style=discord.ButtonStyle.primary)
    async def proceed(self, interaction: discord.Interaction, button: discord.ui.Button) -> None:
        del button
        await self.cog.handle_next(interaction, expected=(self.session_id, self.index))

    @discord.ui.button(label="Dừng", style=discord.ButtonStyle.secondary)
    async def stop_demo(self, interaction: discord.Interaction, button: discord.ui.Button) -> None:
        del button
        await self.cog.handle_stop(interaction, session_id=self.session_id)


class SimulatorCog(commands.Cog):
    def __init__(
        self,
        bot: commands.Bot,
        settings: Settings,
        board: OutcomeBoard,
        *,
        dispatcher: WebhookDispatcher | None = None,
    ) -> None:
        if settings.simulator is None:
            raise ValueError("Simulator is not configured")
        self.bot = bot
        self.settings = settings
        self.simulator: SimulatorSettings = settings.simulator
        self.board = board
        self.sessions = SessionManager(self.simulator.session_timeout_seconds)
        self.dispatcher = dispatcher or WebhookDispatcher(
            discord.Webhook.from_url(self.simulator.webhook_url, client=bot),
            guild_id=self.simulator.guild_id,
            channel_id=self.simulator.channel_id,
        )
        self._start_lock = asyncio.Lock()

    async def cog_unload(self) -> None:
        session = self.sessions.current()
        if session is not None:
            self.sessions.close(session)

    async def _in_demo_channel(self, interaction: discord.Interaction) -> bool:
        if (
            interaction.guild_id == self.simulator.guild_id
            and interaction.channel_id == self.simulator.channel_id
        ):
            return True
        await interaction.response.send_message(
            "Lệnh demo chỉ dùng trong kênh mô phỏng.", ephemeral=True
        )
        return False

    @app_commands.command(name="demo", description="Chạy một kịch bản mô phỏng FraudWave")
    @app_commands.choices(
        scenario=[
            app_commands.Choice(name=f"{key} - {title}"[:100], value=key)
            for key, title in scenario_titles()
        ]
    )
    async def demo(
        self, interaction: discord.Interaction, scenario: app_commands.Choice[str]
    ) -> None:
        if not await self._in_demo_channel(interaction):
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        async with self._start_lock:
            if self.sessions.current() is not None:
                await interaction.followup.send(
                    "Đang có một phiên mô phỏng khác. Phiên tự hết hạn khi không có thao tác.",
                    ephemeral=True,
                )
                return
            try:
                loaded = load_scenario(scenario.value)
                await self.dispatcher.verify()
            except (ScenarioError, DispatchError) as exc:
                await interaction.followup.send(f"BLOCKED: {exc}.", ephemeral=True)
                return
            session = self.sessions.start(loaded, interaction.user.id)
        if session is None:
            return
        await interaction.followup.send("Đã bắt đầu kịch bản.", ephemeral=True)
        self._launch(session, interaction.channel, intro=True)

    @app_commands.command(name="demo_next", description="Tiếp tục kịch bản mô phỏng")
    async def demo_next(self, interaction: discord.Interaction) -> None:
        await self.handle_next(interaction)

    @app_commands.command(name="demo_stop", description="Dừng kịch bản mô phỏng")
    async def demo_stop(self, interaction: discord.Interaction) -> None:
        await self.handle_stop(interaction)

    async def handle_next(
        self, interaction: discord.Interaction, *, expected: tuple[str, int] | None = None
    ) -> None:
        if not await self._in_demo_channel(interaction):
            return
        session = self.sessions.current()
        if session is None or (expected and expected != (session.id, session.index)):
            reply = "Bước này đã hết hạn hoặc đã được xử lý."
        elif interaction.user.id != session.owner_id:
            reply = "Chỉ người bắt đầu phiên được tiếp tục."
        elif session.running:
            reply = "Kịch bản đang chạy, vui lòng chờ."
        else:
            self.sessions.touch(session)
            await interaction.response.send_message("Tiếp tục.", ephemeral=True)
            self._launch(session, interaction.channel)
            return
        await interaction.response.send_message(reply, ephemeral=True)

    async def handle_stop(
        self, interaction: discord.Interaction, *, session_id: str | None = None
    ) -> None:
        if not await self._in_demo_channel(interaction):
            return
        session = self.sessions.current()
        permissions = getattr(interaction.user, "guild_permissions", None)
        moderator = bool(permissions and permissions.manage_messages)
        if session is None or (session_id and session.id != session_id):
            reply = "Không có phiên nào để dừng."
        elif interaction.user.id != session.owner_id and not moderator:
            reply = "Chỉ người bắt đầu phiên hoặc moderator được dừng."
        else:
            self.sessions.close(session)
            reply = "Đã dừng phiên. Evidence đã gửi không bị xóa."
        await interaction.response.send_message(reply, ephemeral=True)

    def _launch(self, session: Session, channel: Any, *, intro: bool = False) -> None:
        session.task = asyncio.create_task(self._run(session, channel, intro=intro))

    async def _run(self, session: Session, channel: Any, *, intro: bool) -> None:
        try:
            if intro:
                await self._post(channel, self._intro(session))
            await self._advance(session, channel)
        except asyncio.CancelledError:
            raise
        except (DispatchError, ScenarioError, discord.HTTPException) as exc:
            logger.warning("Simulator run blocked: %s", type(exc).__name__)
            self.sessions.close(session)
            try:
                await self._post(channel, "BLOCKED: không gửi được tin. Phiên đã dừng.")
            except discord.HTTPException:
                logger.warning("Simulator could not report the blocked run")

    async def _post(self, channel: Any, text: str, *, view: discord.ui.View | None = None) -> None:
        extra = {"view": view} if view is not None else {}
        await channel.send(text[:2000], allowed_mentions=discord.AllowedMentions.none(), **extra)

    def _account(self, session: Session, key: str) -> str:
        item = session.scenario.fixtures.get(key, {})
        return f"{item.get('bank')} `{item.get('account_no')}`"

    def _intro(self, session: Session) -> str:
        scenario = session.scenario
        lines = [
            f"## {scenario.id} · {scenario.title}",
            "Toàn bộ nhân vật và tài khoản là **mô phỏng**. Không chuyển tiền thật.",
        ]
        note = _PREREQUISITES.get(scenario.id)
        if note:
            lines.append(note.format(group_fund=self._account(session, "group_fund")))
        blocker = web_blocker(self.settings, scenario.id)
        if blocker:
            lines.append(blocker)
        if self.settings.safe_transfer_mode != "demo" and scenario.id in _NEEDS_SYNTHETIC_WEB:
            lines.append("SAFE_TRANSFER_MODE đang là `live`: `/check-qr` bỏ qua dữ liệu synthetic.")
        return "\n".join(lines)

    async def _advance(self, session: Session, channel: Any) -> None:
        steps = session.scenario.steps
        while session.index < len(steps):
            step = steps[session.index]
            kind = step["type"]
            self.sessions.touch(session)
            if kind == "npc_message":
                await self._send_npc(session, channel, step)
                session.index += 1
            elif kind == "observe_guardian":
                await self._post(channel, self._observation(session, step))
                session.index += 1
            else:
                await self._checkpoint(session, channel, step)
                return
        await self._post(channel, self._summary(session))
        self.sessions.close(session)

    async def _send_npc(self, session: Session, channel: Any, step: dict[str, Any]) -> None:
        scenario = session.scenario
        await asyncio.sleep(step.get("delay_ms", 0) / 1000)
        files = [asset_path(a["fixture"]) for a in step.get("attachments", [])]
        message_id = await self.dispatcher.send(scenario.actors[step["actor"]], step["text"], files)
        outcome = await self.board.wait(message_id, OUTCOME_TIMEOUT_SECONDS)
        session.outcomes[step["id"]] = outcome
        url = _handoff_url(self.settings, outcome.screening_id) if outcome.screening_id else None
        view = None
        if url:
            view = discord.ui.View(timeout=self.simulator.session_timeout_seconds)
            view.add_item(discord.ui.Button(label="SafeTransfer (kèm ngữ cảnh)", url=url))
        await self._post(channel, f"`{step['id']}` {describe_outcome(outcome)}", view=view)

    def _observation(self, session: Session, step: dict[str, Any]) -> str:
        outcome = session.outcomes.get(step["message_ref"])
        actual = describe_outcome(outcome) if outcome else "chưa có tin tương ứng"
        expected = "\n".join(f"- {item}" for item in step.get("expected_checks", []))
        return (
            f"**Đối chiếu `{step['message_ref']}`**\nThực tế: {actual}\n"
            f"Kỳ vọng (chỉ để đối chiếu):\n{expected}"
        )

    async def _checkpoint(self, session: Session, channel: Any, step: dict[str, Any]) -> None:
        steps = session.scenario.steps
        lines = ["**Đến lượt bạn**"]
        url = None
        if step["type"] == "user_action":
            lines.append(step["instruction_vi"])
            if step.get("community") == "B":
                lines.append("(Chỉ có một server: thực hiện ngay tại đây.)")
            if step.get("recipient_fixture"):
                account = self._account(session, step["recipient_fixture"])
                lines.append(f"Tài khoản mô phỏng: {account}")
            if step.get("amount_vnd"):
                lines.append(f"Số tiền mô phỏng: {step['amount_vnd']:,} đồng")
            action = step.get("action", "")
            if "safetransfer" in action or "transfer_link" in action:
                reference = step.get("message_ref") or step.get("attachment_ref")
                if action == "open_safetransfer_with_group_context":
                    reference = "m3"
                outcome = session.outcomes.get(reference) if reference else None
                screening_id = outcome.screening_id if outcome else None
                url = _handoff_url(self.settings, screening_id)
                if reference and not screening_id:
                    lines.append(
                        "Guardian không cấp screening_id cho tin này: link không kèm ngữ cảnh."
                    )
            session.index += 1
        following = steps[session.index] if session.index < len(steps) else None
        if following and following["type"] == "observe_safetransfer":
            verdicts = ", ".join(following.get("expected_verdicts", []))
            lines.append(
                f"Kỳ vọng (chỉ để đối chiếu): {verdicts}. {following['expected_behavior_vi']}"
            )
            blocker = web_blocker(self.settings, session.scenario.id)
            if blocker:
                lines.append(blocker)
            session.index += 1
        lines.append("Bấm **Tiếp tục** (hoặc `/demo_next`) khi xong.")
        await self._post(channel, "\n".join(lines), view=CheckpointView(self, session, url))

    def _summary(self, session: Session) -> str:
        outcomes = session.outcomes.values()
        analysed = sum(item.status == "ok" for item in outcomes)
        return (
            f"**Kết thúc {session.scenario.id}.** Guardian phân tích được "
            f"{analysed}/{len(session.outcomes)} tin. "
            "Đây chưa phải kết quả PASS: hãy đối chiếu thực tế với kỳ vọng."
        )
