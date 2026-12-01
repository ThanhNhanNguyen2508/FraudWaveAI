"""Shared test helpers. Keys and hashes here are fake and must never be reused outside tests."""

from datetime import UTC, datetime
from pathlib import Path

import pytest
from fraudweave.common.contracts import ClaimContext

from fraudweave_guardian.claim_frame import FramePrediction, Span
from fraudweave_guardian.contracts import ScreenRequest
from fraudweave_guardian.registry import JsonDirectory

ROOT = Path(__file__).resolve().parents[1]
TEST_KEY = b"test-only-hmac-key-0123456789abcdef-guardian"
NOW = datetime(2026, 12, 1, 9, 0, tzinfo=UTC)

LURES = (
    "none",
    "fake_reward",
    "account_locked_verify",
    "authority_impersonation",
    "delivery_or_order",
    "tech_support_app",
    "fake_fund_or_payee_change",
    "relative_or_acquaintance",
    "trade_deposit_or_fake_bill",
    "fake_job",
    "investment",
    "loan",
    "other_scam",
)
ACTIONS = (
    "click_link",
    "call_number",
    "add_contact",
    "transfer_money",
    "give_otp_or_credentials",
    "install_app",
    "send_personal_docs",
    "reply_or_confirm",
)
PRESSURES = ("urgency", "threat", "secrecy", "authority", "reward")


def frame(
    text: str,
    *,
    voice: str = "speaks_as",
    lure: str = "none",
    p_scam: float = 0.0,
    actions: tuple[str, ...] = (),
    pressures: tuple[str, ...] = (),
    spans: tuple[tuple[str, str], ...] = (),
) -> FramePrediction:
    """Build a model reading; spans are (type, substring of text)."""
    found = []
    for kind, part in spans:
        start = text.index(part)
        found.append(Span(start, start + len(part), kind, part))
    lure_probs = {name: 0.0 for name in LURES}
    lure_probs["none"] = 1.0 - p_scam
    if lure != "none":
        lure_probs[lure] = p_scam
    return FramePrediction(
        spans=tuple(found),
        voice=voice,
        voice_probs={voice: 1.0},
        lure=lure if p_scam >= 0.5 else "none",
        lure_probs=lure_probs,
        action_probs={a: (0.9 if a in actions else 0.1) for a in ACTIONS},
        pressure_probs={p: (0.9 if p in pressures else 0.1) for p in PRESSURES},
    )


class FakePredictor:
    model_version = "fake-claimframe"

    def __init__(self) -> None:
        self.frames: dict[str, FramePrediction] = {}

    def add(self, text: str, **kwargs) -> str:  # noqa: ANN003
        self.frames[text] = frame(text, **kwargs)
        return text

    def predict(self, text: str) -> FramePrediction:
        return self.frames.get(text) or frame(text, voice="none")


class RecordingCache:
    def __init__(self) -> None:
        self.items: dict[str, ClaimContext] = {}

    def put(self, screening_id: str, context: ClaimContext, now: datetime) -> None:
        self.items[screening_id] = context


@pytest.fixture
def directory() -> JsonDirectory:
    return JsonDirectory.from_files(
        ROOT / "data/registry/guardian-demo-orgs.json",
        TEST_KEY,
        include_synthetic=True,
        groups_file=ROOT / "data/registry/guardian-demo-groups.json",
    )


def screen_request(
    text: str,
    *,
    guild: str = "g_demo_lop5a",
    account_age: int | None = 400,
    joined_age: int | None = 100,
    qr: list[str] | None = None,
) -> ScreenRequest:
    return ScreenRequest.model_validate(
        {
            "guild_hash": guild,
            "channel_hash": "c_test",
            "message": {"text": text, "qr_payloads": qr or []},
            "sender": {
                "sender_hash": "s_test",
                "display_name": "Co Lan GVCN",
                "account_age_days": account_age,
                "joined_age_days": joined_age,
            },
        }
    )
