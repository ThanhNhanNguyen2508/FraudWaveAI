"""The BTC TestKit cases and how each one is sent to the real web API (T-44).

`contracts/fixtures/btc_testkit/cases.json` holds the scenarios and their *intended* verdicts,
written from the decision table, never copied from a run. The golden test and the TestKit builder
both send every case through `/web/api/qr` and `/web/api/check` and compare with those labels.

Rendering QR images needs `qrcode` and `pillow` (`fraudweave[release]`), imported on use.
"""

import io
import json
from collections.abc import Mapping
from dataclasses import dataclass, replace
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field, model_validator

from fraudweave.common.banks import resolve_bank
from fraudweave.common.golden import SYNTHETIC_ACCOUNT_PREFIX
from fraudweave.common.vietqr.encode import encode_vietqr

TEST_ONLY_CAPTION = "CHỈ ĐỂ KIỂM THỬ – KHÔNG CHUYỂN TIỀN"
MAX_REAL_CASES = 3
InputKind = Literal["manual", "qr_upload", "camera"]


class TestKitCase(BaseModel):
    __test__ = False  # not a pytest class
    model_config = ConfigDict(extra="forbid", frozen=True)

    case_id: str
    group: str
    qr_fraud_id: str | None
    scenario_vi: str
    data_scope: Literal["synthetic", "real"]
    # Scope the server should answer from, when it differs: a synthetic account without a test
    # session is looked up in real data (the isolation case).
    expected_scope: Literal["synthetic", "real"] | None = None
    needs_test_session: bool
    bank: str | None = None
    account_no: str | None = Field(default=None, repr=False)
    real_record_id: str | None = None
    input_kinds: tuple[InputKind, ...]
    amount: int
    amount_band: str
    claim_org: str = ""
    screening_id: str | None = None
    intended_verdict: Literal["green", "amber", "red", "grey"]
    intended_reasons: tuple[str, ...]
    notes_vi: str = ""

    @model_validator(mode="after")
    def _safe_accounts_only(self) -> "TestKitCase":
        if self.data_scope == "synthetic":
            if not (self.account_no or "").startswith(SYNTHETIC_ACCOUNT_PREFIX):
                raise ValueError("a synthetic case must use the 999000 range")
            if self.real_record_id:
                raise ValueError("a synthetic case cannot name a real record")
        else:
            if self.real_record_id and self.input_kinds != ("manual",):
                raise ValueError("a real account is typed by hand only: no QR is made for it")
            if self.account_no and not self.account_no.startswith(SYNTHETIC_ACCOUNT_PREFIX):
                raise ValueError("a real account number is never written into the case file")
        return self


def load_cases(path: Path) -> tuple[TestKitCase, ...]:
    data = json.loads(path.read_text(encoding="utf-8"))
    cases = tuple(TestKitCase.model_validate(item) for item in data["cases"])
    if len({c.case_id for c in cases}) != len(cases):
        raise ValueError("a case_id appears twice")
    if sum(c.real_record_id is not None for c in cases) > MAX_REAL_CASES:
        raise ValueError("too many real examples")
    return cases


def resolve_real(case: TestKitCase, records: Mapping[str, tuple[str, str, str]]) -> TestKitCase:
    """Fill a real case from the approved registry: `record_id -> (bank, account, org name)`."""
    bank, account, _ = records[case.real_record_id or ""]
    claim = case.claim_org
    if claim.startswith("record:"):
        claim = records[claim.removeprefix("record:")][2]
    return case.model_copy(update={"bank": bank, "account_no": account, "claim_org": claim})


def qr_payload(case: TestKitCase) -> str:
    assert case.account_no and case.account_no.startswith(SYNTHETIC_ACCOUNT_PREFIX)
    return encode_vietqr(resolve_bank(case.bank or "").bank_bin, case.account_no)


def qr_png(case: TestKitCase, font_path: Path) -> bytes:
    """The VietQR of a synthetic case with the test-only warning printed under it."""
    import qrcode
    from PIL import Image, ImageDraw, ImageFont
    from qrcode.constants import ERROR_CORRECT_M

    code = qrcode.make(qr_payload(case), error_correction=ERROR_CORRECT_M, box_size=10, border=4)
    code = code.get_image().convert("RGB")
    canvas = Image.new("RGB", (code.width, code.height + 90), "white")
    canvas.paste(code, (0, 0))
    draw = ImageDraw.Draw(canvas)
    for offset, (text, size) in enumerate(
        ((TEST_ONLY_CAPTION, 17), (f"{case.case_id} · dữ liệu mô phỏng", 16))
    ):
        font = ImageFont.truetype(str(font_path), size)
        width = draw.textlength(text, font=font)
        draw.text(((canvas.width - width) / 2, code.height + offset * 34), text, "black", font=font)
    buffer = io.BytesIO()
    canvas.save(buffer, "PNG")
    return buffer.getvalue()


def camera_frame(png: bytes) -> bytes:
    """What the page sends after a camera scan: one downscaled JPEG frame."""
    from PIL import Image

    image = Image.open(io.BytesIO(png)).convert("RGB")
    image.thumbnail((720, 720))
    buffer = io.BytesIO()
    image.save(buffer, "JPEG", quality=85)
    return buffer.getvalue()


@dataclass(frozen=True)
class Observed:
    input_kind: str
    scope: str
    verdict: str
    codes: tuple[str, ...]
    verdict_label_vi: str
    messages_vi: tuple[str, ...]
    sources_vi: tuple[str, ...]
    disclaimer_vi: str

    def same_answer(self, other: "Observed") -> bool:
        return replace(self, input_kind="") == replace(other, input_kind="")


def _observed(kind: str, data: Mapping[str, Any]) -> Observed:
    result = data["result"]
    codes = [*result["reason_codes"], *(c["code"] for c in result["contradictions"])]
    messages = [
        *(c["message_vi"] for c in result["contradictions"]),
        *(
            data["reason_messages_vi"][code]
            for code in result["reason_codes"]
            if code in data["reason_messages_vi"]
        ),
    ]
    notes = [data.get("disclaimer_vi"), data.get("public_warning_note_vi")]
    return Observed(
        input_kind=kind,
        scope=data["scope"],
        verdict=result["verdict"],
        codes=tuple(codes),
        verdict_label_vi=data["verdict_label_vi"],
        messages_vi=tuple(messages),
        sources_vi=tuple(data["evidence_source_labels_vi"].values()),
        disclaimer_vi=" ".join(n for n in notes if n),
    )


def run_case(
    client: Any,
    case: TestKitCase,
    kind: str,
    *,
    headers: Mapping[str, str],
    font_path: Path | None = None,
) -> Observed:
    """Send one case the way the page would and return what the page would show."""
    if kind == "manual":
        recipient: dict[str, str] = {"bank": case.bank or "", "account_no": case.account_no or ""}
    else:
        assert font_path is not None
        image = qr_png(case, font_path)
        name, mime = "qr.png", "image/png"
        if kind == "camera":
            image, name, mime = camera_frame(image), "frame.jpg", "image/jpeg"
        decoded = client.post("/web/api/qr", files={"image": (name, image, mime)}, headers=headers)
        decoded.raise_for_status()
        recipient = {"vietqr_payload": decoded.json()["vietqr_payload"]}
    body: dict[str, Any] = {"recipient": recipient, "amount_band": case.amount_band}
    if case.claim_org:
        body["claimed_org_raw"] = case.claim_org
    if case.screening_id:
        body["screening_id"] = case.screening_id
    answer = client.post("/web/api/check", json=body, headers=headers)
    answer.raise_for_status()
    return _observed(kind, answer.json())


def mismatches(case: TestKitCase, observed: Observed) -> list[str]:
    """Differences between a run and the independent label (empty = as intended)."""
    found = []
    if observed.verdict != case.intended_verdict:
        found.append(f"verdict {observed.verdict} != {case.intended_verdict}")
    missing = [code for code in case.intended_reasons if code not in observed.codes]
    if missing:
        found.append(f"missing {','.join(missing)} in {','.join(observed.codes)}")
    wanted = case.expected_scope or case.data_scope
    if observed.scope != wanted:
        found.append(f"scope {observed.scope} != {wanted}")
    return [f"{case.case_id} {observed.input_kind}: {text}" for text in found]
