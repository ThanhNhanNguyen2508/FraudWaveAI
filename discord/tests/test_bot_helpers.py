from __future__ import annotations

import json
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from unittest.mock import MagicMock

import discord
import pytest

from fraudweave_tv2.api import ApiFailure
from fraudweave_tv2.bot import (
    FraudWeaveBot,
    WarningView,
    _image_content_type,
    _is_allowed_demo_webhook,
    _is_moderator,
    _is_server_admin,
    _parse_anchors,
    _parse_fund_accounts,
    _screening_request,
)
from fraudweave_tv2.identity import MessageIdentity
from fraudweave_tv2.limits import DuplicateEventGuard, SlidingWindowLimiter


class FakeIdentity:
    def for_message(self, guild_id: int, channel_id: int, user_id: int) -> MessageIdentity:
        return MessageIdentity("g_safehash", "c_safehash", "m_safehash", False)

    def guild_hash(self, guild_id: int) -> str:
        return "g_safehash"

    def member_hash(self, guild_id: int, user_id: int) -> str:
        return "m_safehash"

    def reporter_hash(self, user_id: int) -> str:
        return "r_safehash"


def _member(*, administrator: bool, manage_messages: bool) -> MagicMock:
    member = MagicMock(spec=discord.Member)
    member.guild_permissions = SimpleNamespace(
        administrator=administrator,
        manage_messages=manage_messages,
    )
    return member


def test_setup_permission_checks_are_fail_closed() -> None:
    admin = _member(administrator=True, manage_messages=True)
    moderator = _member(administrator=False, manage_messages=True)
    ordinary_member = _member(administrator=False, manage_messages=False)
    assert _is_server_admin(admin)
    assert not _is_server_admin(moderator)
    assert _is_moderator(moderator)
    assert not _is_moderator(ordinary_member)
    assert not _is_moderator(MagicMock())


def test_anchor_and_account_json_are_strict_and_bounded() -> None:
    anchors = _parse_anchors(json.dumps([{"user_id": "123456789012345678", "role": "teacher"}]))
    accounts = _parse_fund_accounts(json.dumps([{"bank": "MB", "account_no": "9990000000001"}]))
    assert anchors == [(123456789012345678, "teacher")]
    assert accounts == [("MB", "9990000000001")]
    with pytest.raises(ValueError):
        _parse_anchors('[{"user_id":"1","role":"teacher","display_name":"secret"}]')
    with pytest.raises(ValueError):
        _parse_fund_accounts('[{"bank":"MB","account_no":"1","status":"verified"}]')


def test_qr_mime_type_uses_file_signature_not_user_filename() -> None:
    assert _image_content_type(b"\x89PNG\r\n\x1a\nrest") == "image/png"
    assert _image_content_type(b"\xff\xd8\xffrest") == "image/jpeg"
    assert _image_content_type(b"not an image") is None


def test_guardian_request_uses_hashes_and_keeps_raw_message_only_in_memory_payload() -> None:
    message = MagicMock(spec=discord.Message)
    message.guild = MagicMock(spec=discord.Guild)
    message.guild.id = 123456789012345678
    message.channel = MagicMock(spec=discord.TextChannel)
    message.channel.id = 234567890123456789
    message.author = _member(administrator=False, manage_messages=False)
    message.author.id = 345678901234567890
    message.author.display_name = "Synthetic Sender"
    message.author.created_at = datetime.now(UTC) - timedelta(days=20)
    message.author.joined_at = datetime.now(UTC) - timedelta(days=10)
    message.content = "synthetic message text"
    message.attachments = []

    request = _screening_request(message, FakeIdentity(), edited=False)
    body = request.model_dump()
    assert request.guild_hash == "g_safehash"
    assert request.channel_hash == "c_safehash"
    assert body["sender"]["sender_hash"] == "m_safehash"
    assert "display_name" not in body["sender"]
    assert body["message"]["text"] == "synthetic message text"
    assert all(
        str(raw_id) not in str(body)
        for raw_id in (123456789012345678, 234567890123456789, 345678901234567890)
    )


@pytest.mark.parametrize(
    ("status_code", "code"),
    [(None, "engine_unavailable"), (429, "rate_limited"), (503, "engine_unavailable")],
)
async def test_guardian_api_outages_do_not_send_a_user_message(
    status_code: int | None, code: str
) -> None:
    message = MagicMock(spec=discord.Message)
    message.id = 456
    message.guild = MagicMock(spec=discord.Guild)
    message.guild.id = 123456789012345678
    message.channel = MagicMock(spec=discord.TextChannel)
    message.channel.id = 234567890123456789
    message.author = _member(administrator=False, manage_messages=False)
    message.author.bot = False
    message.author.id = 345678901234567890
    message.author.created_at = datetime.now(UTC) - timedelta(days=20)
    message.author.joined_at = datetime.now(UTC) - timedelta(days=10)
    message.content = "synthetic message"
    message.attachments = []
    message.reply = MagicMock()

    services = SimpleNamespace(
        settings=SimpleNamespace(
            guild_ids=frozenset({message.guild.id}),
            channel_ids=frozenset({message.channel.id}),
        ),
        duplicate_guard=DuplicateEventGuard(),
        user_limiter=SlidingWindowLimiter(10, 60),
        global_limiter=SlidingWindowLimiter(60, 60),
        identity=FakeIdentity(),
        api=SimpleNamespace(
            screen=MagicMock(side_effect=ApiFailure(status_code, code, "req_synthetic"))
        ),
    )
    bot = SimpleNamespace(services=services, _pending_notice_sent=False)

    await FraudWeaveBot._screen_message(bot, message, edited=False)

    message.reply.assert_not_called()


def test_warning_handoff_button_includes_screening_id_as_fragment() -> None:
    services = SimpleNamespace(
        settings=SimpleNamespace(safe_transfer_web_url="https://check.example.test/web")
    )
    view = WarningView(services, "screening-synthetic")

    button = next(
        item
        for item in view.children
        if isinstance(item, discord.ui.Button) and item.url is not None
    )
    assert button.url == "https://check.example.test/web#sid=screening-synthetic"


def test_demo_webhook_allowlist_and_screening_request() -> None:
    message = MagicMock(spec=discord.Message)
    message.guild = MagicMock(spec=discord.Guild)
    message.guild.id = 123456789012345678
    message.channel = MagicMock(spec=discord.TextChannel)
    message.channel.id = 234567890123456789
    message.webhook_id = 999888777666555444
    message.author = MagicMock(spec=discord.User)
    message.author.bot = True
    message.author.id = 999888777666555444
    message.author.created_at = datetime.now(UTC) - timedelta(days=5)
    message.content = "synthetic webhook message"
    message.attachments = []

    demo_settings = SimpleNamespace(
        safe_transfer_mode="demo",
        demo_webhook_ids=frozenset({999888777666555444}),
    )
    live_settings = SimpleNamespace(
        safe_transfer_mode="live",
        demo_webhook_ids=frozenset({999888777666555444}),
    )
    other_settings = SimpleNamespace(
        safe_transfer_mode="demo",
        demo_webhook_ids=frozenset({111222333444555666}),
    )

    assert _is_allowed_demo_webhook(message, demo_settings)
    assert not _is_allowed_demo_webhook(message, live_settings)
    assert not _is_allowed_demo_webhook(message, other_settings)

    request = _screening_request(message, FakeIdentity(), edited=False, allow_webhook=True)
    body = request.model_dump()
    assert body["sender"]["sender_hash"] == "m_safehash"
    assert body["sender"]["joined_age_days"] == 0
    assert body["message"]["text"] == "synthetic webhook message"
