"""The SafeTransfer check in Discord must read exactly like the web page.

The copy is compared with safetransfer/src/fraudweave/common/reasons.py, the module the web route
POST /web/api/check uses, by parsing it (the bot does not depend on the backend package).
"""

from __future__ import annotations

import ast
from pathlib import Path

import pytest

from fraudweave_tv2 import rendering
from fraudweave_tv2.contracts import Contradiction, NormalizedRecipient, TransferRiskResponse

REASONS = Path(__file__).resolve().parents[2] / "safetransfer/src/fraudweave/common/reasons.py"


def _web_constants() -> dict[str, object]:
    if not REASONS.is_file():
        pytest.skip("safetransfer sources are not next to discord/")
    values: dict[str, object] = {}
    for node in ast.parse(REASONS.read_text(encoding="utf-8")).body:
        if not (isinstance(node, ast.Assign) and len(node.targets) == 1):
            continue
        target = node.targets[0]
        if not isinstance(target, ast.Name):
            continue
        value = node.value
        if isinstance(value, ast.Call) and getattr(value.func, "id", "") == "MappingProxyType":
            value = value.args[0]
        try:
            values[target.id] = ast.literal_eval(value)
        except ValueError:
            continue
    return values


@pytest.mark.parametrize(
    ("bot_name", "web_name"),
    [
        ("VERDICT_LABELS", "VERDICT_LABELS_VI"),
        ("NO_KNOWN_RISK_LABEL", "NO_KNOWN_RISK_LABEL_VI"),
        ("REGISTRY_OFFICIAL_LABEL", "REGISTRY_OFFICIAL_LABEL_VI"),
        ("GREEN_DISCLAIMER", "GREEN_DISCLAIMER_VI"),
        ("ACTION_LABELS", "ACTION_LABELS_VI"),
        ("REASON_MESSAGES", "MESSAGES_VI"),
        ("DEFAULT_SUBJECT", "DEFAULT_SUBJECT"),
        ("DEFAULT_SOURCE", "DEFAULT_SOURCE"),
    ],
)
def test_bot_copy_is_the_web_copy(bot_name: str, web_name: str) -> None:
    assert getattr(rendering, bot_name) == _web_constants()[web_name]


def _result(**overrides: object) -> TransferRiskResponse:
    values: dict[str, object] = {
        "verdict": "green",
        "recommended_action": "proceed",
        "recipient": NormalizedRecipient(bank_short="ABB", account_masked="*********7007"),
        "contradictions": [],
        "reason_codes": ["matches_official_account"],
        "demo_data_used": False,
        "official_alternative": {"org_name": "Công ty Điện lực Tây Ninh", "source_url": "x"},
        "registry_match": {"org_id": "dien_luc_tay_ninh", "org_name": "Công ty Điện lực Tây Ninh"},
    }
    return TransferRiskResponse.model_validate(values | overrides)


def test_s06_green_reads_like_the_web() -> None:
    embed = rendering.transfer_embed(_result()).to_dict()
    assert embed["title"] == "Xanh: khớp thông tin đã biết"
    assert embed["description"] == (
        "Khớp tài khoản chính thức của Công ty Điện lực Tây Ninh (nguồn: danh sách đã kiểm chứng)."
    )
    fields = {item["name"]: item["value"] for item in embed["fields"]}
    assert fields["Tổ chức"] == "Công ty Điện lực Tây Ninh"
    assert fields["Lưu ý"] == rendering.GREEN_DISCLAIMER
    assert embed["footer"]["text"] == rendering.ACTION_LABELS["proceed"]


def test_s02_red_shows_the_contradiction_and_the_web_label() -> None:
    result = _result(
        verdict="red",
        recommended_action="cancel",
        reason_codes=[],
        contradictions=[
            Contradiction(
                code="C2",
                message_vi=(
                    "Tài khoản này không nằm trong danh sách tài khoản chính thức của EVN-demo."
                ),
            )
        ],
        official_alternative={"org_name": "EVN-demo", "source_url": "x"},
        registry_match=None,
        demo_data_used=True,
    )
    embed = rendering.transfer_embed(result).to_dict()
    assert embed["title"] == "Đỏ: không nên chuyển"
    assert "không nằm trong danh sách tài khoản chính thức của EVN-demo" in embed["description"]
    assert "Lưu ý" not in {item["name"] for item in embed["fields"]}
    assert embed["footer"]["text"] == "Dừng lại, đừng chuyển khoản."


@pytest.mark.parametrize(
    ("codes", "label"),
    [
        (["registry_official_account"], "Xanh: tài khoản chính thức của tổ chức"),
        (["no_known_risk"], "Xanh: chưa phát hiện dấu hiệu lừa đảo"),
        (["matches_declared_account"], "Xanh: khớp thông tin đã biết"),
    ],
)
def test_green_labels_follow_the_web_rules(codes: list[str], label: str) -> None:
    assert rendering.verdict_label(_result(reason_codes=codes)) == label


def test_reason_without_an_org_uses_the_web_default_subject() -> None:
    result = _result(
        verdict="amber",
        recommended_action="verify_by_call",
        reason_codes=["org_not_in_registry"],
        official_alternative=None,
        registry_match=None,
    )
    embed = rendering.transfer_embed(result).to_dict()
    assert embed["title"] == "Vàng: cần kiểm tra thêm"
    assert embed["description"] == rendering.REASON_MESSAGES["org_not_in_registry"]
    assert "Tổ chức" not in {item["name"] for item in embed["fields"]}


def test_old_backend_without_org_fields_still_renders() -> None:
    result = TransferRiskResponse.model_validate(
        {
            "verdict": "grey",
            "recommended_action": "verify_by_call",
            "recipient": {"bank_short": "VCB", "account_masked": "*********0055"},
            "contradictions": [],
            "reason_codes": ["no_data"],
            "demo_data_used": False,
        }
    )
    embed = rendering.transfer_embed(result).to_dict()
    assert embed["title"] == "Xám: chưa đủ dữ liệu"
    assert "không có nghĩa là an toàn" in embed["description"]
