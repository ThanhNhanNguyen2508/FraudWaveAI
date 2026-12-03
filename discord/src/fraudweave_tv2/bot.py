from __future__ import annotations

import json
import logging
import re
from datetime import UTC, datetime
from typing import Literal

import discord
from discord import app_commands
from discord.ext import commands
from pydantic import ValidationError

from fraudweave_tv2.api import ApiFailure
from fraudweave_tv2.config import Settings
from fraudweave_tv2.contracts import (
    GroupTrustRequest,
    RecipientInput,
    ScreeningRequest,
    ScreeningResponse,
    TransferRiskRequest,
)
from fraudweave_tv2.flows import (
    SafeTransferHandoff,
    build_group_trust_request,
    build_moderator_confirmation,
    build_user_report,
)
from fraudweave_tv2.identity import ContractPendingError, IdentityProvider, MessageIdentity
from fraudweave_tv2.limits import DuplicateEventGuard, QrQueueFull, SlidingWindowLimiter
from fraudweave_tv2.rendering import guardian_embed, transfer_embed, warning_action
from fraudweave_tv2.services import BotServices
from fraudweave_tv2.simulator.cog import SimulatorCog
from fraudweave_tv2.simulator.outcomes import OutcomeBoard, ScreenOutcome

logger = logging.getLogger(__name__)
_HASH_PATTERNS = {
    "g": re.compile(r"^g_[A-Za-z0-9_-]{1,62}$"),
    "c": re.compile(r"^c_[A-Za-z0-9_-]{1,62}$"),
    "m": re.compile(r"^m_[A-Za-z0-9_-]{1,62}$"),
}
_SCAM_TYPES = (
    "impersonation_org",
    "impersonation_role",
    "fake_fundraising",
    "investment",
    "job_task",
    "phishing_link",
    "loan",
    "other",
)
_AMOUNT_BANDS = ("lt_1m", "1m_10m", "10m_50m", "gt_50m")


class FraudWeaveBot(commands.Bot):
    def __init__(self, services: BotServices) -> None:
        intents = discord.Intents.default()
        intents.guilds = True
        intents.messages = True
        intents.message_content = True
        super().__init__(command_prefix=commands.when_mentioned, intents=intents)
        self.services = services
        self._pending_notice_sent = False
        self.npc_outcomes = OutcomeBoard()
        # NPCs have their own budget so a scenario never spends a real user's quota.
        self.npc_limiter = SlidingWindowLimiter(30, 60)
        # One moderator alert per message (edits are screened again), and no ping storm.
        self.mod_alerted = DuplicateEventGuard(ttl_seconds=3600)
        self.mod_alert_limiter = SlidingWindowLimiter(20, 60)
        # None until the backend first answers a demo-scope NPC screening.
        self.demo_scope_supported: bool | None = None

    async def setup_hook(self) -> None:
        await self.add_cog(SafeTransferCommands(self))
        if self.services.settings.simulator is not None:
            await self.add_cog(SimulatorCog(self, self.services.settings, self.npc_outcomes))
        for guild_id in self.services.settings.guild_ids:
            guild = discord.Object(id=guild_id)
            self.tree.copy_global_to(guild=guild)
            await self.tree.sync(guild=guild)

    async def close(self) -> None:
        try:
            await super().close()
        finally:
            await self.services.api.close()

    async def on_ready(self) -> None:
        logger.info("Discord bot connected")
        settings = self.services.settings
        for guild_id in settings.guild_ids:
            guild = self.get_guild(guild_id)
            if guild is None:
                logger.warning("Configured guild is not available to the bot")
                continue
            channels = [c for c in guild.text_channels if c.permissions_for(guild.me).view_channel]
            screened = [c for c in channels if _screens_channel(settings, c.id)]
            mute = [c for c in screened if not c.permissions_for(guild.me).send_messages]
            logger.info(
                "Guardian scope=%s visible_text_channels=%s screened=%s cannot_reply=%s",
                getattr(settings, "screen_scope", "channels"),
                len(channels),
                len(screened),
                len(mute),
            )

    async def on_message(self, message: discord.Message) -> None:
        await self._screen_message(message, edited=False)

    async def on_message_edit(self, before: discord.Message, after: discord.Message) -> None:
        del before
        await self._screen_message(after, edited=True)

    async def _screen_message(self, message: discord.Message, *, edited: bool) -> None:
        npc = _is_npc(self.services.settings, message)
        is_demo_webhook = not npc and _is_allowed_demo_webhook(message, self.services.settings)
        bot_user = getattr(self, "user", None)
        is_self = bot_user is not None and message.author.id == bot_user.id
        if (
            message.guild is None
            or is_self
            or (message.author.bot and not (npc or is_demo_webhook))
            or message.guild.id not in self.services.settings.guild_ids
            or (npc and edited)
        ):
            return
        if not _screens_channel(self.services.settings, message.channel.id):
            # Logged so "not screened" can never be mistaken for Tier 0. No IDs, no text.
            mod = message.channel.id == getattr(self.services.settings, "mod_channel_id", None)
            if not mod:
                logger.info("screen skipped reason=channel_out_of_scope")
            return
        event_id = message.id
        if edited:
            edited_at = message.edited_at.isoformat() if message.edited_at else "unknown"
            event_id = hash((message.id, edited_at))
        if not self.services.duplicate_guard.first_seen(event_id):
            return
        limiter = self.npc_limiter if npc else self.services.user_limiter
        permitted, _ = limiter.consume(message.author.id)
        if not permitted:
            logger.info("screen skipped reason=sender_rate_limited")
            _record_npc(self, message, npc, ScreenOutcome("error", error="bot_rate_limited"))
            return
        permitted, retry_after = self.services.global_limiter.consume("api")
        if not permitted:
            if npc:
                _record_npc(self, message, npc, ScreenOutcome("error", error="bot_rate_limited"))
                return
            await _safe_reply(
                message,
                f"Bot đang giới hạn yêu cầu. Thử lại sau {retry_after} giây.",
            )
            return
        try:
            request = _screening_request(
                message,
                self.services.identity,
                edited=edited,
                allow_webhook=is_demo_webhook,
                npc=npc,
                qr_payloads=await self._npc_qr_payloads(message) if npc else (),
            )
            scope = None
            if npc:
                result, scope = await self._screen_npc(request)
            else:
                result = await self.services.api.screen(request)
        except ContractPendingError as exc:
            logger.warning("Guardian adapter unavailable: contract=%s", exc.contract_id)
            _record_npc(self, message, npc, ScreenOutcome("error", error="not_configured"))
            if not npc and not self._pending_notice_sent:
                self._pending_notice_sent = True
                await _safe_reply(
                    message,
                    "Bot chưa được cấu hình đầy đủ để kiểm tra; không có kết quả đánh giá.",
                )
            return
        except ApiFailure as exc:
            logger.warning(
                "Guardian request failed: status=%s code=%s request_id=%s",
                exc.status_code,
                exc.code,
                exc.request_id,
            )
            error = f"{exc.code}, HTTP {exc.status_code or 'không phản hồi'}"
            _record_npc(self, message, npc, ScreenOutcome("error", error=error))
            if npc or exc.status_code in {None, 429, 503} or exc.code == "engine_unavailable":
                return
            await _safe_reply(message, exc.user_message)
            return
        except (ValidationError, ValueError):
            logger.warning("Guardian request or response did not match the draft contract")
            _record_npc(self, message, npc, ScreenOutcome("error", error="contract_mismatch"))
            if not npc:
                await _safe_reply(
                    message,
                    "Bot chưa thể kiểm tra theo contract hiện tại; không có kết quả đánh giá.",
                )
            return
        _record_npc(
            self,
            message,
            npc,
            ScreenOutcome(
                "ok",
                tier=result.tier,
                codes=tuple(item.code for item in result.contradictions),
                screening_id=result.screening_id,
                scope=scope,
            ),
        )
        await self._present_screening(message, result, npc=npc)

    async def _screen_npc(self, request: ScreeningRequest) -> tuple[ScreeningResponse, str]:
        """Screen an NPC line in the synthetic data scope, never in the live one.

        The synthetic group stands in for the guild, so the seeded Group Trust and registry apply
        and nothing real is read or written. A backend that does not know `mode` yet (HTTP 400)
        is detected once; NPCs are then screened as before and the card says so.
        """
        simulator = self.services.settings.simulator
        if self.demo_scope_supported is not False:
            demo = request.model_copy(
                update={"mode": "demo", "guild_hash": simulator.demo_group_hash}
            )
            try:
                result = await self.services.api.screen(demo)
            except ApiFailure as exc:
                if not (
                    self.demo_scope_supported is None
                    and exc.status_code in {400, 422}
                    and exc.code == "bad_request"
                ):
                    raise
                self.demo_scope_supported = False
                logger.warning("Guardian backend has no demo scope yet; NPCs use the server mode")
            else:
                self.demo_scope_supported = True
                return result, "demo"
        return await self.services.api.screen(request), "server"

    async def _npc_qr_payloads(self, message: discord.Message) -> tuple[str, ...]:
        """Decode VietQR images an NPC attached, through the backend decoder (memory only)."""
        payloads: list[str] = []
        for attachment in message.attachments[:5]:
            if attachment.size > 5 * 1024 * 1024:
                continue
            try:
                image = await attachment.read()
                content_type = _image_content_type(image)
                if content_type is None:
                    continue
                async with self.services.qr_gate.slot():
                    decoded = await self.services.api.decode_qr(image, content_type)
            except (discord.HTTPException, ApiFailure, QrQueueFull, ValueError):
                logger.info("NPC QR attachment could not be decoded")
                continue
            payload = decoded.get("vietqr_payload")
            if isinstance(payload, str) and 0 < len(payload) <= 512:
                payloads.append(payload)
        return tuple(payloads)

    async def _alert_moderators(
        self, message: discord.Message, result: ScreeningResponse, embed: discord.Embed
    ) -> None:
        """Post one alert per message to the moderator channel, pinging the moderator role."""
        settings = self.services.settings
        channel_id = settings.mod_channel_id
        if channel_id is None or not self.mod_alerted.first_seen(message.id):
            return
        permitted, _ = self.mod_alert_limiter.consume("mod")
        if not permitted:
            logger.warning("Guardian moderation alert suppressed: alert rate limit")
            return
        channel = self.get_channel(channel_id)
        if not isinstance(channel, discord.TextChannel):
            logger.warning("Guardian moderation alert not routed: mod channel unavailable")
            return
        role_id = getattr(settings, "mod_role_id", None)
        ping = f"<@&{role_id}> " if role_id and result.tier >= 2 else ""
        mentions = (
            discord.AllowedMentions(everyone=False, users=False, roles=[discord.Object(role_id)])
            if ping
            else discord.AllowedMentions.none()
        )
        try:
            await channel.send(
                f"{ping}Guardian cảnh báo mức {result.tier} trong <#{message.channel.id}>: "
                f"{message.jump_url}",
                embed=embed,
                view=WarningView(self.services, result.screening_id),
                allowed_mentions=mentions,
            )
        except discord.HTTPException:
            logger.warning("Guardian moderation alert could not be delivered")

    async def _present_screening(
        self, message: discord.Message, result: ScreeningResponse, *, npc: bool = False
    ) -> None:
        action = warning_action(result.tier)
        logger.info(
            "screen result tier=%s action=%s text_len=%s",
            result.tier,
            action,
            len(message.content),
        )
        if action == "silent":
            return
        embed = guardian_embed(result)
        # An NPC's screening_id belongs to the synthetic scope; the public live page cannot read
        # it, so the warning links the plain page and the simulator offers its own check.
        view = WarningView(self.services, None if npc else result.screening_id)
        if action == "moderator":
            if not npc:
                await self._alert_moderators(message, result, embed)
            return
        if action == "delete_and_reply" and self.services.settings.delete_tier3_messages:
            bot_member = message.guild.me
            permissions = (
                message.channel.permissions_for(bot_member) if bot_member is not None else None
            )
            if permissions is not None and permissions.manage_messages:
                try:
                    await message.delete()
                except discord.HTTPException:
                    logger.warning("Tier 3 message deletion failed; warning remains visible")
        await _safe_reply(message, embed=embed, view=view)
        if not npc:  # simulated conversations do not page real moderators
            await self._alert_moderators(message, result, embed)


class SafeTransferCommands(commands.Cog):
    def __init__(self, bot: FraudWeaveBot) -> None:
        self.bot = bot
        self.services = bot.services

    @app_commands.command(name="transfer", description="Mở SafeTransfer Check")
    async def transfer(self, interaction: discord.Interaction) -> None:
        if not await _require_allowed_interaction(interaction, self.services):
            return
        try:
            url = SafeTransferHandoff(self.services.settings.safe_transfer_web_url).build_url()
        except ValueError:
            await interaction.response.send_message(
                "SafeTransfer Check chưa được cấu hình.", ephemeral=True
            )
            return
        view = discord.ui.View(timeout=120)
        view.add_item(discord.ui.Button(label="Mở SafeTransfer Check", url=url))
        await interaction.response.send_message(
            "Tiếp tục kiểm tra người nhận trong SafeTransfer Check.", view=view, ephemeral=True
        )

    @app_commands.command(name="report", description="Gửi báo cáo tài khoản đáng ngờ")
    @app_commands.choices(
        scam_type=[app_commands.Choice(name=value, value=value) for value in _SCAM_TYPES]
    )
    async def report(
        self,
        interaction: discord.Interaction,
        bank: str,
        account_no: str,
        scam_type: app_commands.Choice[str],
    ) -> None:
        if not await _require_allowed_interaction(interaction, self.services):
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        if not await self._user_api_budget(interaction):
            return
        try:
            reporter_hash = self.services.identity.reporter_hash(interaction.user.id)
            request = build_user_report(bank, account_no, scam_type.value, reporter_hash)
            response = await self.services.api.submit_evidence(request)
        except (ApiFailure, ContractPendingError, ValidationError, ValueError) as exc:
            await _send_failure(interaction, exc)
            return
        merged = response.merged
        await interaction.followup.send(
            "Báo cáo đã được ghi nhận." if not merged else "Báo cáo đã được gộp với hồ sơ hiện có.",
            ephemeral=True,
        )

    @app_commands.command(name="confirm", description="Moderator xác nhận báo cáo")
    @app_commands.choices(
        scam_type=[app_commands.Choice(name=value, value=value) for value in _SCAM_TYPES]
    )
    async def confirm(
        self,
        interaction: discord.Interaction,
        bank: str,
        account_no: str,
        scam_type: app_commands.Choice[str],
    ) -> None:
        if not await _require_allowed_interaction(interaction, self.services):
            return
        if not _is_moderator(interaction.user):
            await interaction.response.send_message(
                "Chỉ moderator được phép xác nhận.", ephemeral=True
            )
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        if not await self._user_api_budget(interaction):
            return
        if interaction.guild_id is None:
            await interaction.followup.send("Lệnh này chỉ dùng trong server.", ephemeral=True)
            return
        try:
            reporter_hash = self.services.identity.reporter_hash(interaction.user.id)
            request = build_moderator_confirmation(
                bank,
                account_no,
                scam_type.value,
                reporter_hash,
            )
            response = await self.services.api.submit_evidence(request)
        except (ApiFailure, ContractPendingError, ValidationError, ValueError) as exc:
            await _send_failure(interaction, exc)
            return
        merged = response.merged
        await interaction.followup.send(
            "Xác nhận moderator đã được ghi nhận."
            if not merged
            else "Xác nhận đã được gộp với hồ sơ hiện có.",
            ephemeral=True,
        )

    @app_commands.command(name="setup", description="Cấu hình Group Trust cho server")
    @app_commands.choices(
        payment_policy=[
            app_commands.Choice(name="Chỉ tài khoản đã khai báo", value="declared_accounts_only"),
            app_commands.Choice(name="Không giới hạn theo tài khoản", value="none"),
        ]
    )
    async def setup(
        self,
        interaction: discord.Interaction,
        payment_policy: app_commands.Choice[str],
        anchors_json: str,
        fund_accounts_json: str,
    ) -> None:
        if not await _require_allowed_interaction(interaction, self.services):
            return
        if not _is_server_admin(interaction.user):
            await interaction.response.send_message(
                "Chỉ administrator của server được phép cấu hình.", ephemeral=True
            )
            return
        if interaction.guild_id is None:
            await interaction.response.send_message(
                "Lệnh này chỉ dùng trong server.", ephemeral=True
            )
            return
        try:
            anchors = _parse_anchors(anchors_json)
            accounts = _parse_fund_accounts(fund_accounts_json)
            guild_hash, request = build_group_trust_request(
                guild_id=interaction.guild_id,
                actor_id=interaction.user.id,
                anchors=anchors,
                declared_fund_accounts=accounts,
                payment_policy=payment_policy.value,
                identity=self.services.identity,
            )
        except (ContractPendingError, ValidationError, ValueError) as exc:
            await _send_failure(interaction, exc)
            return
        view = GroupTrustConfirmView(
            self,
            guild_hash=guild_hash,
            request=request,
            owner_id=interaction.user.id,
        )
        await interaction.response.send_message(
            "Xác nhận thay thế toàn bộ cấu hình Group Trust hiện tại bằng cấu hình mới?",
            view=view,
            ephemeral=True,
        )

    @app_commands.command(name="check-qr", description="Kiểm tra VietQR trước khi chuyển")
    @app_commands.choices(
        amount_band=[app_commands.Choice(name=value, value=value) for value in _AMOUNT_BANDS]
    )
    async def check_qr(
        self,
        interaction: discord.Interaction,
        image: discord.Attachment,
        amount_band: app_commands.Choice[str],
    ) -> None:
        if not await _require_allowed_interaction(interaction, self.services):
            return
        if image.size > 5 * 1024 * 1024:
            await interaction.response.send_message(
                "Ảnh vượt giới hạn 5 MiB. Hãy chọn ảnh nhỏ hơn.", ephemeral=True
            )
            return
        allowed, retry_after = self.services.qr_limiter.consume(interaction.user.id)
        if not allowed:
            await interaction.response.send_message(
                f"Bạn đã dùng hết lượt QR. Thử lại sau {retry_after} giây.", ephemeral=True
            )
            return
        if not await self._user_api_budget(interaction, use_followup=False):
            return
        await interaction.response.defer(ephemeral=True, thinking=True)
        try:
            image_bytes = await image.read()
        except discord.HTTPException:
            await interaction.followup.send(
                "Không tải được ảnh từ Discord. Hãy thử lại hoặc nhập thông tin thủ công.",
                ephemeral=True,
            )
            return
        decoded: dict[str, object] | None = None
        decoded_payload: str | None = None
        request: TransferRiskRequest | None = None
        try:
            if len(image_bytes) > 5 * 1024 * 1024:
                await interaction.followup.send(
                    "Ảnh vượt giới hạn 5 MiB. Hãy chọn ảnh nhỏ hơn.", ephemeral=True
                )
                return
            content_type = _image_content_type(image_bytes)
            if content_type is None:
                await interaction.followup.send("Ảnh QR phải là PNG hoặc JPEG.", ephemeral=True)
                return
            async with self.services.qr_gate.slot():
                decoded = await self.services.api.decode_qr(image_bytes, content_type)
            decoded_payload = decoded.get("vietqr_payload")
            if not isinstance(decoded_payload, str) or not decoded_payload:
                raise ApiFailure(502, "invalid_response", "req_qr_response")
            allowed, retry_after = self.services.global_limiter.consume("api")
            if not allowed:
                await interaction.followup.send(
                    f"Bot đang giới hạn yêu cầu. Thử lại sau {retry_after} giây.",
                    ephemeral=True,
                )
                return
            request = TransferRiskRequest(
                recipient=RecipientInput(vietqr_payload=decoded_payload),
                amount_band=amount_band.value,
                mode=self.services.settings.safe_transfer_mode,
            )
            result = await self.services.api.transfer_risk(request)
        except QrQueueFull:
            await interaction.followup.send(
                "Hàng đợi đọc QR đang đầy. Thử lại sau vài giây.", ephemeral=True
            )
            return
        except (ApiFailure, ValidationError, ValueError) as exc:
            await _send_failure(interaction, exc)
            return
        finally:
            del image_bytes
            decoded_payload = None
            if decoded is not None:
                del decoded
            if request is not None:
                del request
        await interaction.followup.send(
            embed=transfer_embed(result),
            ephemeral=True,
            allowed_mentions=discord.AllowedMentions.none(),
        )

    async def _user_api_budget(
        self, interaction: discord.Interaction, *, use_followup: bool = True
    ) -> bool:
        allowed, retry_after = self.services.user_limiter.consume(interaction.user.id)
        if not allowed:
            message = f"Bạn đã dùng hết lượt. Thử lại sau {retry_after} giây."
            await _send_interaction_message(interaction, message, followup=use_followup)
            return False
        allowed, retry_after = self.services.global_limiter.consume("api")
        if not allowed:
            message = f"Bot đang giới hạn yêu cầu. Thử lại sau {retry_after} giây."
            await _send_interaction_message(interaction, message, followup=use_followup)
            return False
        return True


class WarningView(discord.ui.View):
    def __init__(self, services: BotServices, screening_id: str | None = None) -> None:
        super().__init__(timeout=300)
        self.services = services
        if services.settings.safe_transfer_web_url:
            try:
                url = SafeTransferHandoff(services.settings.safe_transfer_web_url).build_url(
                    screening_id or None
                )
            except ValueError:
                url = None
            if url:
                self.add_item(discord.ui.Button(label="Mở SafeTransfer Check", url=url))

    @discord.ui.button(label="Báo cáo", style=discord.ButtonStyle.secondary)
    async def report_button(
        self, interaction: discord.Interaction, button: discord.ui.Button
    ) -> None:
        del button
        if not await _require_allowed_interaction(interaction, self.services):
            return
        await interaction.response.send_modal(EvidenceModal(self.services, "user_report"))

    @discord.ui.button(label="Moderator xác nhận", style=discord.ButtonStyle.danger)
    async def confirm_button(
        self, interaction: discord.Interaction, button: discord.ui.Button
    ) -> None:
        del button
        if not await _require_allowed_interaction(interaction, self.services):
            return
        if not _is_moderator(interaction.user):
            await interaction.response.send_message(
                "Chỉ moderator được phép xác nhận.", ephemeral=True
            )
            return
        await interaction.response.send_modal(EvidenceModal(self.services, "mod_confirmed"))


class GroupTrustConfirmView(discord.ui.View):
    def __init__(
        self,
        commands: SafeTransferCommands,
        *,
        guild_hash: str,
        request: GroupTrustRequest,
        owner_id: int,
    ) -> None:
        super().__init__(timeout=120)
        self.commands = commands
        self.services = commands.services
        self.guild_hash = guild_hash
        self.request = request
        self.owner_id = owner_id
        self._submitting = False

    @discord.ui.button(label="Xác nhận thay thế", style=discord.ButtonStyle.danger)
    async def confirm(self, interaction: discord.Interaction, button: discord.ui.Button) -> None:
        del button
        if interaction.user.id != self.owner_id:
            await interaction.response.send_message(
                "Chỉ administrator khởi tạo cấu hình mới được xác nhận.", ephemeral=True
            )
            return
        if not await _require_allowed_interaction(interaction, self.services):
            return
        if not _is_server_admin(interaction.user):
            await interaction.response.send_message(
                "Quyền administrator không còn hiệu lực.", ephemeral=True
            )
            return
        if self._submitting:
            await interaction.response.send_message(
                "Yêu cầu cấu hình đang được xử lý.", ephemeral=True
            )
            return
        if not await self.commands._user_api_budget(interaction):
            return
        self._submitting = True
        await interaction.response.defer(ephemeral=True, thinking=True)
        try:
            response = await self.services.api.put_group_trust(self.guild_hash, self.request)
        except (ApiFailure, ValidationError, ValueError) as exc:
            self._submitting = False
            await _send_failure(interaction, exc)
            return
        self.stop()
        for item in self.children:
            item.disabled = True
        count = len(response.anchors)
        await interaction.edit_original_response(
            content=f"Cấu hình được thay thế toàn bộ ({count} anchor).",
            view=self,
        )

    @discord.ui.button(label="Hủy", style=discord.ButtonStyle.secondary)
    async def cancel(self, interaction: discord.Interaction, button: discord.ui.Button) -> None:
        del button
        if interaction.user.id != self.owner_id:
            await interaction.response.send_message(
                "Chỉ administrator khởi tạo cấu hình mới được hủy.", ephemeral=True
            )
            return
        if self._submitting:
            await interaction.response.send_message(
                "Yêu cầu cấu hình đang được xử lý.", ephemeral=True
            )
            return
        self.stop()
        for item in self.children:
            item.disabled = True
        await interaction.response.edit_message(content="Đã hủy cấu hình.", view=self)


class EvidenceModal(discord.ui.Modal):
    def __init__(self, services: BotServices, source: Literal["user_report", "mod_confirmed"]):
        super().__init__(title="Báo cáo tài khoản")
        self.services = services
        self.source = source
        self.bank = discord.ui.TextInput(label="Ngân hàng", max_length=40)
        self.account_no = discord.ui.TextInput(label="Số tài khoản", max_length=19)
        self.scam_type = discord.ui.TextInput(
            label="Loại lừa đảo",
            max_length=40,
            default="other",
            placeholder=", ".join(_SCAM_TYPES)[:100],
        )
        self.add_item(self.bank)
        self.add_item(self.account_no)
        self.add_item(self.scam_type)

    async def on_submit(self, interaction: discord.Interaction) -> None:
        if self.source == "mod_confirmed" and not _is_moderator(interaction.user):
            await interaction.response.send_message(
                "Quyền moderator không còn hiệu lực.", ephemeral=True
            )
            return
        if interaction.guild_id is None:
            await interaction.response.send_message(
                "Báo cáo chỉ dùng trong server.", ephemeral=True
            )
            return
        if not await _require_allowed_interaction(interaction, self.services):
            return
        allowed, retry_after = self.services.user_limiter.consume(interaction.user.id)
        if not allowed:
            await interaction.response.send_message(
                f"Bạn đã dùng hết lượt. Thử lại sau {retry_after} giây.", ephemeral=True
            )
            return
        allowed, retry_after = self.services.global_limiter.consume("api")
        if not allowed:
            await interaction.response.send_message(
                f"Bot đang giới hạn yêu cầu. Thử lại sau {retry_after} giây.", ephemeral=True
            )
            return
        if self.scam_type.value.strip() not in _SCAM_TYPES:
            await interaction.response.send_message(
                "Loại lừa đảo phải là một trong: " + ", ".join(_SCAM_TYPES), ephemeral=True
            )
            return
        # The API call can take longer than Discord's 3-second answer window.
        await interaction.response.defer(ephemeral=True, thinking=True)
        try:
            if self.source == "user_report":
                reporter_hash = self.services.identity.reporter_hash(interaction.user.id)
                request = build_user_report(
                    self.bank.value,
                    self.account_no.value,
                    self.scam_type.value.strip(),
                    reporter_hash,
                )
            else:
                reporter_hash = self.services.identity.reporter_hash(interaction.user.id)
                request = build_moderator_confirmation(
                    self.bank.value,
                    self.account_no.value,
                    self.scam_type.value.strip(),
                    reporter_hash,
                )
            response = await self.services.api.submit_evidence(request)
        except (ApiFailure, ContractPendingError, ValidationError, ValueError) as exc:
            await _send_failure(interaction, exc)
            return
        status = "đã được gộp" if response.merged else "đã được ghi nhận"
        await interaction.followup.send(f"Báo cáo {status}.", ephemeral=True)


def _channel_allowed(settings: object, channel_id: int | None) -> bool:
    """Commands and buttons. The guild allowlist is checked separately and always applies."""
    return getattr(settings, "all_channels", False) or channel_id in settings.channel_ids


def _screens_channel(settings: object, channel_id: int) -> bool:
    """With `*`, the moderator channel is still not screened: alerts are discussed there."""
    if getattr(settings, "all_channels", False):
        return channel_id != getattr(settings, "mod_channel_id", None)
    return channel_id in settings.channel_ids


def _is_npc(settings: object, message: discord.Message) -> bool:
    """True only for the approved webhook in the approved demo guild and channel."""
    simulator = getattr(settings, "simulator", None)
    return (
        simulator is not None
        and message.guild is not None
        and message.webhook_id == simulator.webhook_id
        and message.guild.id == simulator.guild_id
        and message.channel.id == simulator.channel_id
    )


def _record_npc(
    bot: FraudWeaveBot, message: discord.Message, npc: bool, outcome: ScreenOutcome
) -> None:
    if npc:
        bot.npc_outcomes.record(message.id, outcome)


async def _safe_reply(
    message: discord.Message,
    content: str | None = None,
    *,
    embed: discord.Embed | None = None,
    view: discord.ui.View | None = None,
) -> None:
    try:
        await message.reply(
            content,
            embed=embed,
            view=view,
            mention_author=False,
            allowed_mentions=discord.AllowedMentions.none(),
        )
    except discord.HTTPException:
        logger.warning("Discord reply could not be delivered")


async def _send_failure(interaction: discord.Interaction, exc: Exception) -> None:
    if isinstance(exc, ApiFailure):
        logger.warning(
            "API action failed: status=%s code=%s request_id=%s",
            exc.status_code,
            exc.code,
            exc.request_id,
        )
        message = exc.user_message
    elif isinstance(exc, ContractPendingError):
        logger.warning("Action disabled: contract=%s", exc.contract_id)
        message = "Tính năng đang chờ chốt contract; chưa gửi yêu cầu."
    elif isinstance(exc, ValidationError):
        message = "Dữ liệu không hợp lệ. Không có yêu cầu nào được gửi."
    elif isinstance(exc, ValueError):
        message = "Dữ liệu không hợp lệ. Không có yêu cầu nào được gửi."
    else:
        raise TypeError("Unsupported failure type")
    if interaction.response.is_done():
        await interaction.followup.send(message, ephemeral=True)
    else:
        await interaction.response.send_message(message, ephemeral=True)


async def _send_interaction_message(
    interaction: discord.Interaction, message: str, *, followup: bool
) -> None:
    if followup and interaction.response.is_done():
        await interaction.followup.send(message, ephemeral=True)
    else:
        await interaction.response.send_message(message, ephemeral=True)


def _is_server_admin(user: discord.abc.User) -> bool:
    return isinstance(user, discord.Member) and user.guild_permissions.administrator


def _is_moderator(user: discord.abc.User) -> bool:
    if not isinstance(user, discord.Member):
        return False
    permissions = user.guild_permissions
    return permissions.administrator or permissions.manage_messages


def _is_allowed_demo_webhook(message: discord.Message, settings: Settings) -> bool:
    webhook_id = getattr(message, "webhook_id", None)
    return (
        getattr(settings, "safe_transfer_mode", "live") == "demo"
        and isinstance(webhook_id, int)
        and webhook_id in getattr(settings, "demo_webhook_ids", frozenset())
    )


def _screening_request(
    message: discord.Message,
    identity_provider: IdentityProvider,
    *,
    edited: bool,
    allow_webhook: bool = False,
    npc: bool = False,
    qr_payloads: tuple[str, ...] = (),
) -> ScreeningRequest:
    """`npc` is the simulator webhook (SIM_*); `allow_webhook` is DISCORD_DEMO_WEBHOOK_IDS."""
    if allow_webhook or npc:
        if message.guild is None or message.webhook_id is None:
            raise ValueError("A guild webhook message is required")
    elif message.guild is None or not isinstance(message.author, discord.Member):
        raise ValueError("A guild member message is required")
    identity = identity_provider.for_message(
        message.guild.id, message.channel.id, message.author.id
    )
    _validate_identity(identity)
    sender: dict[str, object] = {
        "sender_hash": identity.sender_hash,
        "is_anchor": False if npc else identity.is_anchor,
    }
    if not npc:  # the simulator webhook has no account or join age; none is invented
        now = datetime.now(UTC)
        created_at = getattr(message.author, "created_at", None)
        sender["account_age_days"] = (
            max(0, (now - created_at).days) if created_at is not None else 0
        )
        if allow_webhook:
            sender["joined_age_days"] = 0
        else:
            joined_at = message.author.joined_at
            if joined_at is None:
                raise ContractPendingError("K08 missing member join metadata")
            sender["joined_age_days"] = max(0, (now - joined_at).days)
    return ScreeningRequest(
        guild_hash=identity.guild_hash,
        channel_hash=identity.channel_hash,
        message={
            "text": message.content,
            "edited": edited,
            "qr_payloads": list(qr_payloads),
            "has_attachments": bool(message.attachments),
        },
        sender=sender,
    )


def _validate_identity(identity: MessageIdentity) -> None:
    for prefix, value in (
        ("g", identity.guild_hash),
        ("c", identity.channel_hash),
        ("m", identity.sender_hash),
    ):
        if not _HASH_PATTERNS[prefix].fullmatch(value):
            raise ContractPendingError(f"K01 invalid {prefix}_ hash")


def _parse_anchors(value: str) -> list[tuple[int, str]]:
    try:
        payload = json.loads(value)
    except json.JSONDecodeError:
        raise ValueError("Invalid anchors JSON") from None
    if not isinstance(payload, list) or len(payload) > 20:
        raise ValueError("Anchors must be a list with at most 20 entries")
    parsed: list[tuple[int, str]] = []
    for item in payload:
        if (
            not isinstance(item, dict)
            or set(item) != {"user_id", "role"}
            or not isinstance(item["user_id"], (str, int))
            or not str(item["user_id"]).isdigit()
            or not isinstance(item["role"], str)
        ):
            raise ValueError("Each anchor needs a numeric user_id and role")
        user_id = int(item["user_id"])
        if user_id <= 0:
            raise ValueError("Anchor user IDs must be positive")
        parsed.append((user_id, item["role"]))
    return parsed


def _parse_fund_accounts(value: str) -> list[tuple[str, str]]:
    try:
        payload = json.loads(value)
    except json.JSONDecodeError:
        raise ValueError("Invalid fund accounts JSON") from None
    if not isinstance(payload, list) or len(payload) > 10:
        raise ValueError("Fund accounts must be a list with at most 10 entries")
    parsed: list[tuple[str, str]] = []
    for item in payload:
        if (
            not isinstance(item, dict)
            or set(item) != {"bank", "account_no"}
            or not isinstance(item["bank"], str)
            or not isinstance(item["account_no"], str)
        ):
            raise ValueError("Each fund account needs bank and account_no")
        parsed.append((item["bank"], item["account_no"]))
    return parsed


def _image_content_type(image: bytes) -> str | None:
    if image.startswith(b"\x89PNG\r\n\x1a\n"):
        return "image/png"
    if image.startswith(b"\xff\xd8\xff"):
        return "image/jpeg"
    return None


async def _require_allowed_interaction(
    interaction: discord.Interaction, services: BotServices
) -> bool:
    if interaction.guild_id in services.settings.guild_ids and _channel_allowed(
        services.settings, interaction.channel_id
    ):
        return True
    if interaction.response.is_done():
        await interaction.followup.send("Lệnh này không được bật ở đây.", ephemeral=True)
    else:
        await interaction.response.send_message("Lệnh này không được bật ở đây.", ephemeral=True)
    return False
