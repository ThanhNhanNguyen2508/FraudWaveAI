from __future__ import annotations

import pytest

from fraudweave_tv2.flows import (
    SafeTransferHandoff,
    build_group_trust_request,
    build_moderator_confirmation,
    build_user_report,
)
from fraudweave_tv2.identity import (
    ContractPendingError,
    MessageIdentity,
    UnconfiguredIdentityProvider,
)


class FakeIdentity:
    def for_message(self, guild_id: int, channel_id: int, user_id: int) -> MessageIdentity:
        return MessageIdentity("g_group", "c_channel", "s_sender", False)

    def guild_hash(self, guild_id: int) -> str:
        return "g_group"

    def member_hash(self, guild_id: int, user_id: int) -> str:
        return "m_member_hash"

    def reporter_hash(self, user_id: int) -> str:
        return "r_reporter_hash"


def test_unconfigured_identity_adapter_fails_closed_without_raw_ids() -> None:
    provider = UnconfiguredIdentityProvider()
    with pytest.raises(ContractPendingError, match="K01"):
        provider.guild_hash(123456789012345678)


def test_group_setup_hashes_discord_ids_before_building_api_payload() -> None:
    guild_hash, request = build_group_trust_request(
        guild_id=123456789012345678,
        actor_id=234567890123456789,
        anchors=[(345678901234567890, "teacher")],
        declared_fund_accounts=[("MB", "9990000000001")],
        payment_policy="declared_accounts_only",
        identity=FakeIdentity(),
    )
    body = request.model_dump(exclude_none=True)
    assert guild_hash == "g_group"
    assert body["set_by_hash"] == "m_member_hash"
    assert body["anchors"][0]["member_hash"] == "m_member_hash"
    assert all(
        str(raw_id) not in str(body)
        for raw_id in (123456789012345678, 234567890123456789, 345678901234567890)
    )
    assert "display_name" not in body["anchors"][0]


def test_group_setup_rejects_invalid_hash_prefix() -> None:
    class BadIdentity(FakeIdentity):
        def guild_hash(self, guild_id: int) -> str:
            return str(guild_id)

    with pytest.raises(ContractPendingError, match="K01 invalid g_ hash"):
        build_group_trust_request(
            guild_id=1,
            actor_id=2,
            anchors=[],
            declared_fund_accounts=[],
            payment_policy="none",
            identity=BadIdentity(),
        )


def test_user_report_uses_hashed_reporter_and_never_accepts_status() -> None:
    request = build_user_report("VCB", "9990000000001", "impersonation_role", "r_synthetic")
    body = request.model_dump(exclude_none=True)
    assert body["source"] == "user_report"
    assert body["reporter_hash"] == "r_synthetic"
    assert "status" not in body


def test_moderator_confirmation_requires_hashed_reporter() -> None:
    with pytest.raises(ContractPendingError, match="K01 invalid r_ hash"):
        build_moderator_confirmation(
            "VCB", "9990000000001", "impersonation_role", "123456789012345678"
        )
    request = build_moderator_confirmation(
        "VCB", "9990000000001", "impersonation_role", "r_reporter"
    )
    assert request.source == "mod_confirmed"


def test_transfer_handoff_places_screening_id_in_fragment_only() -> None:
    handoff = SafeTransferHandoff("https://check.example.test/web")
    assert handoff.build_url() == "https://check.example.test/web"
    assert handoff.build_url("scr_sensitive") == "https://check.example.test/web#sid=scr_sensitive"
    assert handoff.build_url("scr/id?") == "https://check.example.test/web#sid=scr%2Fid%3F"
    with pytest.raises(ValueError, match="must not be empty"):
        handoff.build_url("")


def test_transfer_handoff_rejects_query_or_credentials() -> None:
    with pytest.raises(ValueError):
        SafeTransferHandoff("https://user:pass@check.example.test/web").build_url()
    with pytest.raises(ValueError):
        SafeTransferHandoff("https://check.example.test/web?token=x").build_url()


def test_contradiction_accepts_message_longer_than_draft_limit() -> None:
    from fraudweave_tv2.contracts import Contradiction

    message = "cảnh báo " * 100
    assert len(Contradiction(code="C2", message_vi=message).message_vi) > 500
