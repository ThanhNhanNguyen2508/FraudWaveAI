"""`/demo`, `/demo_next`, `/demo_stop` and the scenario runner.

Cards show the real Guardian outcome. Expected values from the scenario pack are printed only as a
test oracle next to it; they never decide what is shown.
"""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from typing import Any

import discord
from discord import app_commands
from discord.ext import commands
from pydantic import ValidationError

from fraudweave_tv2.api import ApiFailure
from fraudweave_tv2.config import Settings, SimulatorSettings
from fraudweave_tv2.contracts import RecipientInput, TransferRiskRequest
from fraudweave_tv2.limits import QrQueueFull
from fraudweave_tv2.rendering import transfer_embed
from fraudweave_tv2.simulator.dispatcher import DispatchError, WebhookDispatcher
from fraudweave_tv2.simulator.loader import (
    SYNTHETIC_PREFIX,
    ScenarioError,
    asset_path,
    load_scenario,
    published_fixtures,
    scenario_titles,
)
from fraudweave_tv2.simulator.outcomes import OutcomeBoard, ScreenOutcome
from fraudweave_tv2.simulator.session import Session, SessionManager

logger = logging.getLogger(__name__)

# Must exceed the screening request timeout (15 s in api.py), or a slow answer looks lost.
OUTCOME_TIMEOUT_SECONDS = 20.0
# Every simulator check runs in the synthetic data scope: it can read only seeded registry rows,
# groups and evidence on 999000 accounts, and a live check never sees what it touches.
CHECK_MODE = "demo"

_PREREQUISITES = {
    "S01": (
        "Bối cảnh: nhóm mô phỏng **Lớp 5A (demo)**, tài khoản quỹ đã khai báo {group_fund}. "
        "Không cần `/setup`; Group Trust thật của server không bị đọc hay ghi."
    ),
    "S02": (
        "Tổ chức mô phỏng **{charity}** (tên khác của EVN-demo trong registry synthetic). "
        "Tài khoản nhận tiền là tài khoản mô phỏng không chính thức."
    ),
    "S05": (
        "Cần một moderator thật bấm **Moderator xác nhận** hoặc `/confirm`. Tài khoản báo cáo "
        "được tạo mới cho lượt này. Chỉ có một server: chưa chứng minh liên cộng đồng."
    ),
    "S06": (
        "Nhóm mô phỏng **Lớp 5A (demo)**, quỹ {group_fund}. "
        "NPC thủ quỹ chỉ là nhân vật mô phỏng, không phải danh tính đã xác thực."
    ),
}
_SAFETRANSFER_ACTIONS = frozenset(
    {
        "open_guardian_transfer_link",
        "open_safetransfer_manual",
        "open_safetransfer_with_claim",
        "open_safetransfer_with_group_context",
        "open_safetransfer_fixture",
        "discord_report",
        "discord_confirm",
    }
)


@dataclass(frozen=True)
class SafeCheck:
    """One SafeTransfer request the simulator may send. Built from the scenario, never typed."""

    bank: str
    account_no: str
    amount_band: str
    screening_id: str | None = None
    claim: dict[str, str] | None = None
    qr_fixture: str | None = None
    note: str = ""


def amount_band(amount_vnd: int | None) -> str:
    amount = amount_vnd or 0
    if amount < 1_000_000:
        return "lt_1m"
    if amount < 10_000_000:
        return "1m_10m"
    return "10m_50m" if amount < 50_000_000 else "gt_50m"


def describe_outcome(outcome: ScreenOutcome) -> str:
    if outcome.status == "ok":
        codes = ", ".join(outcome.codes) or "không có"
        label = "Tier 0 (không cảnh báo)" if outcome.tier == 0 else f"Tier {outcome.tier}"
        scope = " · phạm vi dữ liệu mô phỏng" if outcome.scope == "demo" else ""
        return f"Guardian đã phân tích: **{label}** · mã: {codes}{scope}"
    if outcome.status == "error":
        return f"⚠️ **KHÔNG KIỂM TRA ĐƯỢC** ({outcome.error}). Đây không phải Tier 0."
    return "⚠️ **KHÔNG NHẬN ĐƯỢC KẾT QUẢ** từ pipeline của bot. Đây không phải Tier 0."


class CheckpointView(discord.ui.View):
    def __init__(self, cog: SimulatorCog, session: Session, check: SafeCheck | None) -> None:
        super().__init__(timeout=cog.simulator.session_timeout_seconds)
        self.cog = cog
        self.session_id = session.id
        self.index = session.index
        self.check = check
        if check is None:
            self.remove_item(self.run_check)

    @discord.ui.button(label="Kiểm tra SafeTransfer", style=discord.ButtonStyle.success)
    async def run_check(self, interaction: discord.Interaction, button: discord.ui.Button) -> None:
        del button
        await self.cog.handle_check(interaction, self.session_id, self.check)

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
        published = published_fixtures(scenario)
        lines = [f"## {scenario.id} · {scenario.title}"]
        if published:
            lines.append("Toàn bộ nhân vật là **mô phỏng**. Không chuyển tiền thật.")
            for item in published.values():
                lines.append(
                    f"Tài khoản **thật đã công bố** của {item['org_name']}: "
                    f"{item['bank']} `{item['account_no']}` (nguồn: <{item['source_url']}>). "
                    "Chỉ dùng để kiểm tra; kịch bản không báo cáo hay xác nhận tài khoản này."
                )
        else:
            lines.append("Toàn bộ nhân vật và tài khoản là **mô phỏng**. Không chuyển tiền thật.")
        note = _PREREQUISITES.get(scenario.id)
        if note:
            lines.append(
                note.format(
                    group_fund=self._account(session, "group_fund"),
                    charity=scenario.fixtures.get("charity", {}).get("name", ""),
                )
            )
        lines.append(
            "Guardian và SafeTransfer chạy thật trên backend, trong **phạm vi dữ liệu mô phỏng**: "
            "không thay đổi dữ liệu và giao dịch thật."
            + (
                " Tài khoản đã công bố được đối chiếu với registry thật (chỉ đọc)."
                if published
                else ""
            )
        )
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
        session.attachments[step["id"]] = tuple(a["fixture"] for a in step.get("attachments", []))
        await self._post(channel, f"`{step['id']}` {describe_outcome(outcome)}")

    def _observation(self, session: Session, step: dict[str, Any]) -> str:
        outcome = session.outcomes.get(step["message_ref"])
        actual = describe_outcome(outcome) if outcome else "chưa có tin tương ứng"
        expected = "\n".join(f"- {item}" for item in step.get("expected_checks", []))
        return (
            f"**Đối chiếu `{step['message_ref']}`**\nThực tế: {actual}\n"
            f"Kỳ vọng (chỉ để đối chiếu):\n{expected}"
        )

    def _safe_check(
        self, session: Session, step: dict[str, Any], lines: list[str]
    ) -> SafeCheck | None:
        """The check a SafeTransfer step asks for, from the scenario and real Guardian output."""
        action = step.get("action", "")
        key = step.get("recipient_fixture")
        if action not in _SAFETRANSFER_ACTIONS or not key:
            return None
        recipient = session.scenario.fixtures.get(key, {})
        reference = step.get("message_ref") or step.get("attachment_ref")
        if action == "open_safetransfer_with_group_context":
            # The group claim must come from the fund holder's own message (m3), never be typed.
            reference = "m3"
        if action in {"open_safetransfer_manual", "open_safetransfer_fixture", "discord_report"}:
            reference = None  # the scenario asks for a check without conversation context
        if action == "discord_confirm":
            return None
        outcome = session.outcomes.get(reference) if reference else None
        screening_id = None
        if outcome is not None and outcome.scope == "demo":
            screening_id = outcome.screening_id
        claim = None
        note = ""
        if reference and screening_id:
            note = f"Ngữ cảnh: screening_id thật Guardian cấp cho `{reference}`."
        elif reference and outcome is not None and outcome.scope == "server":
            lines.append(
                "Backend Guardian chưa hỗ trợ phạm vi dữ liệu mô phỏng: kiểm tra này không kèm "
                "ngữ cảnh hội thoại (cập nhật backend để có ngữ cảnh)."
            )
            if action == "open_safetransfer_with_group_context":
                return None
        elif reference:
            if action == "open_safetransfer_with_group_context":
                lines.append(
                    "BLOCKED nhánh này: Guardian không cấp ngữ cảnh nhóm cho `m3`; "
                    "không thay bằng claim tự nhập."
                )
                return None
            if action == "open_safetransfer_with_claim":
                # The org the scenario names for this account, as one picks it on the web form.
                org = recipient.get("org_name") or session.scenario.fixtures["charity"]["name"]
                claim = {"source": "user_declared", "claimed_org_raw": str(org)}
                note = "Không có screening_id: dùng claim tổ chức nhập tay như kịch bản mô tả."
            else:
                note = (
                    f"Guardian không cấp screening_id cho `{reference}`: "
                    "kiểm tra không kèm ngữ cảnh."
                )
        elif action == "discord_report":
            note = "Kiểm tra trước khi báo cáo, để so sánh với sau khi báo cáo và xác nhận."
        attachments = session.attachments.get(step.get("attachment_ref") or "", ())
        return SafeCheck(
            bank=str(recipient.get("bank")),
            account_no=str(recipient.get("account_no")),
            amount_band=amount_band(step.get("amount_vnd")),
            screening_id=screening_id,
            claim=claim,
            qr_fixture=attachments[0] if attachments else None,
            note=note,
        )

    async def _checkpoint(self, session: Session, channel: Any, step: dict[str, Any]) -> None:
        steps = session.scenario.steps
        lines = ["**Đến lượt bạn**"]
        check = None
        if step["type"] == "user_action":
            lines.append(step["instruction_vi"])
            if step.get("community") == "B":
                lines.append("(Chỉ có một server: thực hiện ngay tại đây.)")
            if step.get("recipient_fixture"):
                account = self._account(session, step["recipient_fixture"])
                lines.append(f"Tài khoản mô phỏng: {account}")
            if step.get("amount_vnd"):
                lines.append(f"Số tiền mô phỏng: {step['amount_vnd']:,} đồng")
            if step.get("action") == "discord_report":
                lines.append(
                    "Bấm **Báo cáo** dưới cảnh báo của Guardian (nếu có) hoặc dùng `/report` với "
                    "tài khoản trên, loại `other`."
                )
            check = self._safe_check(session, step, lines)
            if check is not None and check.note:
                lines.append(check.note)
            session.index += 1
        following = steps[session.index] if session.index < len(steps) else None
        if following and following["type"] == "observe_safetransfer":
            verdicts = ", ".join(following.get("expected_verdicts", []))
            lines.append(
                f"Kỳ vọng (chỉ để đối chiếu): {verdicts}. {following['expected_behavior_vi']}"
            )
            session.index += 1
        if check is not None:
            lines.append("Bấm **Kiểm tra SafeTransfer** để xem kết quả thật.")
        lines.append("Bấm **Tiếp tục** (hoặc `/demo_next`) khi xong.")
        await self._post(channel, "\n".join(lines), view=CheckpointView(self, session, check))

    async def handle_check(
        self, interaction: discord.Interaction, session_id: str, check: SafeCheck | None
    ) -> None:
        if not await self._in_demo_channel(interaction):
            return
        session = self.sessions.current()
        permissions = getattr(interaction.user, "guild_permissions", None)
        moderator = bool(permissions and permissions.manage_messages)
        if check is None or session is None or session.id != session_id:
            await interaction.response.send_message("Phiên này đã kết thúc.", ephemeral=True)
            return
        if interaction.user.id != session.owner_id and not moderator:
            await interaction.response.send_message(
                "Chỉ người bắt đầu phiên hoặc moderator được kiểm tra.", ephemeral=True
            )
            return
        services = self.bot.services
        for limiter, key in (
            (services.user_limiter, interaction.user.id),
            (services.global_limiter, "api"),
        ):
            allowed, retry_after = limiter.consume(key)
            if not allowed:
                await interaction.response.send_message(
                    f"Đang giới hạn yêu cầu. Thử lại sau {retry_after} giây.", ephemeral=True
                )
                return
        self.sessions.touch(session)
        await interaction.response.defer(thinking=True)
        try:
            result, via_qr = await self._run_check(services, check)
        except (ApiFailure, ValidationError, ValueError, QrQueueFull) as exc:
            message = exc.user_message if isinstance(exc, ApiFailure) else "Không kiểm tra được."
            await interaction.followup.send(
                f"⚠️ **KHÔNG KIỂM TRA ĐƯỢC**: {message} Đây không phải kết quả đánh giá."
            )
            return
        source = "mã VietQR" if via_qr else "số tài khoản"
        context = "có screening_id" if check.screening_id else "không có screening_id"
        scope = (
            "phạm vi dữ liệu mô phỏng"
            if check.account_no.startswith(SYNTHETIC_PREFIX)
            else "tài khoản thật đã công bố, registry thật (chỉ đọc)"
        )
        await interaction.followup.send(
            f"Kết quả SafeTransfer thật · {scope} · nhập bằng {source} · {context}",
            embed=transfer_embed(result),
            allowed_mentions=discord.AllowedMentions.none(),
        )

    async def _run_check(self, services: Any, check: SafeCheck) -> tuple[Any, bool]:
        recipient = None
        if check.qr_fixture:
            image = asset_path(check.qr_fixture).read_bytes()
            async with services.qr_gate.slot():
                decoded = await services.api.decode_qr(image, "image/png")
            payload = decoded.get("vietqr_payload")
            if isinstance(payload, str) and payload:
                recipient = RecipientInput(vietqr_payload=payload)
        via_qr = recipient is not None
        if recipient is None:
            recipient = RecipientInput(bank=check.bank, account_no=check.account_no)
        request = TransferRiskRequest(
            recipient=recipient,
            amount_band=check.amount_band,
            screening_id=check.screening_id,
            claim_context=check.claim,
            mode=CHECK_MODE,
        )
        return await services.api.transfer_risk(request), via_qr

    def _summary(self, session: Session) -> str:
        outcomes = session.outcomes.values()
        analysed = sum(item.status == "ok" for item in outcomes)
        return (
            f"**Kết thúc {session.scenario.id}.** Guardian phân tích được "
            f"{analysed}/{len(session.outcomes)} tin. "
            "Đây chưa phải kết quả PASS: hãy đối chiếu thực tế với kỳ vọng."
        )
