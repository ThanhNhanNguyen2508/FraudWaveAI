"""Build FraudWave_BTC_TestKit.zip for the organisers and judges (T-44).

Usage (DATABASE_URL and FW_HMAC_KEY of a database built by deploy_bootstrap.py or seed_db.py):
    uv run --extra release python scripts/build_btc_testkit.py [--out FILE] [--site-url URL]
        [--include-real-examples --real-staging DIR --real-approval FILE]
        [--discord-scenarios FILE]

Every case is run through the real web API (in process, live mode, a test session issued here,
no real account lookup). The build stops if any answer differs from the intended label in
contracts/fixtures/btc_testkit/cases.json: the CSV is never edited by hand and labels are never
taken from the run. The archive is byte-for-byte reproducible for the same inputs.

Real examples (at most three official accounts of organisations that publish them, typed by hand,
never turned into a QR) are included only with --include-real-examples: pass it only once the
right to redistribute those numbers is confirmed. The kit never holds access codes or secrets.
"""

import argparse
import csv
import io
import json
import re
import secrets
import sys
import zipfile
from pathlib import Path

from fastapi.testclient import TestClient
from httpx2 import HTTPStatusError

from fraudweave.api import web_session
from fraudweave.api.main import create_app
from fraudweave.api.web_guard import WEB_REQUEST_HEADER, WEB_REQUEST_HEADER_VALUE
from fraudweave.common.banks import bank_by_bin
from fraudweave.common.hashing import hmac_key_from_env
from fraudweave.config import Settings, WebSettings
from fraudweave.dataset.approval import load_approval
from fraudweave.dataset.handoff import load_handoff
from fraudweave.eval.testkit import (
    TEST_ONLY_CAPTION,
    Observed,
    TestKitCase,
    load_cases,
    mismatches,
    qr_png,
    resolve_real,
    run_case,
)
from fraudweave.safetransfer.account_lookup import DisabledAccountLookup
from fraudweave.safetransfer.policy import POLICY_VERSION
from fraudweave.storage.db import database_url_from_env

ROOT = Path(__file__).resolve().parents[1]
CASES = ROOT / "contracts" / "fixtures" / "btc_testkit" / "cases.json"
FONT = ROOT / "assets" / "fonts" / "DejaVuSans.ttf"
TOP = "FraudWave_BTC_TestKit/"
ORIGIN = "http://localhost:8000"
URL_PLACEHOLDER = "<ĐỊA CHỈ WEBSITE – điền trước khi gửi BTC>"
FIXED_TIME = (2026, 12, 3, 0, 0, 0)
VERDICT_VI = {"green": "XANH", "amber": "VÀNG", "red": "ĐỎ", "grey": "XÁM"}
KIND_VI = {"manual": "nhập tay", "qr_upload": "tải ảnh QR", "camera": "quét camera"}
GROUPS = (
    "01_GREEN",
    "02_YELLOW",
    "03_RED",
    "04_GRAY",
    "05_IMPERSONATION",
    "07_CAMERA_QR",
)
COLUMNS = (
    "case_id",
    "group",
    "qr_fraud_id",
    "scenario",
    "data_scope",
    "needs_test_session",
    "bank",
    "input_kinds",
    "account_or_qr_file",
    "amount_vnd",
    "claim_organisation",
    "screening_id",
    "expected_verdict",
    "expected_reason_codes",
    "expected_label",
    "expected_explanation",
    "evidence_source",
    "disclaimer",
    "notes",
)


def run_all(cases: list[TestKitCase]) -> dict[str, Observed]:
    """Run every case and input kind; raise if one differs from its label."""
    secret = secrets.token_bytes(32)
    settings = Settings(
        database_url=database_url_from_env(),
        hmac_key=hmac_key_from_env(),
        api_keys={"web": secrets.token_hex(24)},
        web=WebSettings(
            mode="live",
            checks_per_visitor=1000,
            qr_per_visitor=1000,
            checks_global=1000,
            qr_global=1000,
            test_session_secret=secret,
            test_access_code_digests=frozenset({"0" * 64}),
        ),
    )
    app = create_app(settings=settings, account_lookup=DisabledAccountLookup())
    base = {WEB_REQUEST_HEADER: WEB_REQUEST_HEADER_VALUE, "Origin": ORIGIN}
    answers: dict[str, Observed] = {}
    problems: list[str] = []
    with TestClient(app, base_url=ORIGIN) as client:
        for case in cases:
            headers = dict(base)
            if case.needs_test_session:
                token = web_session.issue_token(secret, web_session.now_seconds())
                headers["Cookie"] = f"{web_session.COOKIE_NAME}={token}"
            try:
                seen = [
                    run_case(client, case, kind, headers=headers, font_path=FONT)
                    for kind in case.input_kinds
                ]
            except HTTPStatusError as exc:
                raise SystemExit(
                    f"FAILED {case.case_id}: the API answered {exc.response.status_code}; "
                    "check the database (503 = unavailable or too slow) and run again"
                ) from None
            problems += [m for observed in seen for m in mismatches(case, observed)]
            if any(not o.same_answer(seen[0]) for o in seen):
                problems.append(f"{case.case_id}: input kinds disagree")
            answers[case.case_id] = seen[0]
    if problems:
        raise SystemExit("FAILED pipeline differs from the labels:\n  " + "\n  ".join(problems))
    return answers


def real_records(staging: Path, approval_file: Path) -> dict[str, tuple[str, str, str]]:
    handoff = load_handoff(staging)
    approval = load_approval(handoff, json.loads(approval_file.read_bytes().decode("utf-8-sig")))
    orgs = {org.org_id: org.canonical_name for org in handoff.orgs}
    return {
        r.record_id: (bank_by_bin(r.bank_bin).short_name, r.account_number, orgs[r.org_id])
        for r in handoff.records
        if r.record_id in approval.record_ids
    }


def has_qr(case: TestKitCase) -> bool:
    return case.data_scope == "synthetic" and set(case.input_kinds) != {"manual"}


def row(case: TestKitCase, seen: Observed) -> dict[str, str]:
    target = case.account_no or ""
    if has_qr(case):
        target = f"{target} | {case.group}/{case.case_id}.png"
    return {
        "case_id": case.case_id,
        "group": case.group,
        "qr_fraud_id": case.qr_fraud_id or "",
        "scenario": case.scenario_vi,
        "data_scope": "mô phỏng" if case.data_scope == "synthetic" else "thật",
        "needs_test_session": "CÓ" if case.needs_test_session else "KHÔNG",
        "bank": case.bank or "",
        "input_kinds": ", ".join(KIND_VI[k] for k in case.input_kinds),
        "account_or_qr_file": target,
        "amount_vnd": str(case.amount),
        "claim_organisation": case.claim_org,
        "screening_id": case.screening_id or "",
        "expected_verdict": VERDICT_VI[seen.verdict],
        "expected_reason_codes": " ".join(seen.codes),
        "expected_label": seen.verdict_label_vi,
        "expected_explanation": " | ".join(seen.messages_vi),
        "evidence_source": " | ".join(seen.sources_vi),
        "disclaimer": seen.disclaimer_vi,
        "notes": case.notes_vi,
    }


def csv_bytes(rows: list[dict[str, str]]) -> bytes:
    buffer = io.StringIO()
    writer = csv.DictWriter(buffer, fieldnames=COLUMNS, lineterminator="\r\n")
    writer.writeheader()
    writer.writerows(rows)
    return buffer.getvalue().encode("utf-8-sig")  # Excel needs the BOM for Vietnamese


def _fixed_zip(entries: list[tuple[str, bytes]]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w") as archive:
        for name, data in entries:
            info = zipfile.ZipInfo(name, date_time=FIXED_TIME)
            info.compress_type = zipfile.ZIP_DEFLATED
            info.create_system = 0
            archive.writestr(info, data)
    return buffer.getvalue()


def xlsx_bytes(rows: list[dict[str, str]]) -> bytes:
    from openpyxl import Workbook
    from openpyxl.styles import Alignment, Font, PatternFill

    book = Workbook()
    sheet = book.active
    sheet.title = "TEST_CASES"
    sheet.append(list(COLUMNS))
    for item in rows:
        sheet.append([item[column] for column in COLUMNS])
    fills = {"XANH": "C6EFCE", "VÀNG": "FFEB9C", "ĐỎ": "FFC7CE", "XÁM": "D9D9D9"}
    verdict_column = COLUMNS.index("expected_verdict")
    for cells in sheet.iter_rows():
        for cell in cells:
            cell.alignment = Alignment(wrap_text=True, vertical="top")
            cell.data_type = "s"
    for cells in sheet.iter_rows(min_row=2):
        colour = fills[cells[verdict_column].value]
        cells[verdict_column].fill = PatternFill("solid", fgColor=colour)
    for cell in sheet[1]:
        cell.font = Font(bold=True)
    for index, column in enumerate(COLUMNS):
        letter = sheet.cell(row=1, column=index + 1).column_letter
        wide = column in ("scenario", "expected_explanation", "disclaimer", "notes")
        sheet.column_dimensions[letter].width = 48 if wide else 18
    sheet.freeze_panes = "B2"
    raw = io.BytesIO()
    book.save(raw)
    with zipfile.ZipFile(raw) as source:
        entries = [(n, source.read(n)) for n in source.namelist()]
    stamp = b"2026-12-03T00:00:00Z"  # openpyxl writes the current time into the properties
    entries = [
        (n, re.sub(rb"\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?Z", stamp, data))
        if n == "docProps/core.xml"
        else (n, data)
        for n, data in entries
    ]
    return _fixed_zip(entries)


def _styles():
    from reportlab.lib.styles import ParagraphStyle
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont

    pdfmetrics.registerFont(TTFont("DejaVu", str(FONT)))
    title = ParagraphStyle("t", fontName="DejaVu", fontSize=15, leading=20, spaceAfter=8)
    head = ParagraphStyle("h", fontName="DejaVu", fontSize=12, leading=16, spaceBefore=8)
    body = ParagraphStyle("b", fontName="DejaVu", fontSize=10, leading=14, spaceAfter=3)
    return title, head, body


def readme_pdf(site_url: str, include_real: bool) -> bytes:
    from xml.sax.saxutils import escape

    from reportlab.lib.pagesizes import A4
    from reportlab.platypus import Paragraph, SimpleDocTemplate

    title, head, body = _styles()
    real = (
        "Một vài ca dùng tài khoản chính thức do tổ chức tự công bố (cột data_scope = thật): "
        "chỉ nhập tay, không bật phiên kiểm thử."
        if include_real
        else "Bộ này chỉ có tài khoản mô phỏng (bắt đầu bằng 999000)."
    )
    blocks = [
        (title, "SafeTransfer – Bộ thử nghiệm dành cho Ban Tổ chức"),
        (body, f"{TEST_ONLY_CAPTION}. Không chuyển tiền tới bất kỳ mã nào trong bộ này."),
        (head, "SafeTransfer làm gì"),
        (
            body,
            "Kiểm tra người nhận TRƯỚC khi chuyển khoản và trả lời bằng bốn mức: "
            "XANH, VÀNG, ĐỎ, XÁM, kèm lý do và nguồn bằng chứng. XANH không phải lời bảo đảm.",
        ),
        (head, "Bước 1. Mở website"),
        (body, escape(site_url) + " (cần HTTPS để dùng camera)."),
        (head, "Bước 2. Bật phiên kiểm thử (cho ca mô phỏng)"),
        (
            body,
            "Nhập mã truy cập vào ô “phiên kiểm thử” trên trang. Mã được gửi riêng cho Ban "
            "Tổ chức, không nằm trong bộ này. Phiên kéo dài 2 giờ; hết phiên thì nhập lại.",
        ),
        (body, "Ca ghi needs_test_session = KHÔNG thì phải tắt phiên (hoặc dùng cửa sổ ẩn danh)."),
        (head, "Bước 3. Chọn một ca trong TEST_CASES.xlsx"),
        (
            body,
            "Nhập tay: chọn ngân hàng, nhập số tài khoản, chọn khoảng số tiền. Nếu cột "
            "claim_organisation có chữ, nhập đúng chữ đó vào ô tổ chức được tự xưng.",
        ),
        (
            body,
            "QR: tải ảnh PNG trong thư mục cùng nhóm, hoặc bấm quét camera và đưa camera vào "
            "ảnh trên màn hình hay bản in 07_CAMERA_QR/print_sheet.pdf.",
        ),
        (body, "Ca có screening_id: thêm “#sid=” và mã đó vào cuối địa chỉ trang, rồi tải lại."),
        (head, "Bước 4. So kết quả"),
        (
            body,
            "Mức màu và giải thích phải khớp cột expected_verdict và expected_explanation. "
            "Khác nhau thì ghi lại case_id và ảnh chụp màn hình.",
        ),
        (head, "Điều cần biết"),
        (body, real),
        (
            body,
            "Dữ liệu lừa đảo trong bộ này là mô phỏng, không nói về người hay tổ chức thật. "
            "Cảnh báo công khai không phải kết luận pháp lý về chủ tài khoản.",
        ),
        (
            body,
            "Kịch bản Discord → Guardian (thư mục 06) chưa được kiểm thử đầu-cuối. "
            "Camera trên điện thoại qua tên miền thật cần được kiểm tra riêng.",
        ),
    ]
    buffer = io.BytesIO()
    document = SimpleDocTemplate(buffer, pagesize=A4, invariant=1, title="README_FIRST")
    document.build([Paragraph(text, style) for style, text in blocks])
    return buffer.getvalue()


def print_sheet_pdf(cases: list[TestKitCase], images: dict[str, bytes]) -> bytes:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.utils import ImageReader
    from reportlab.pdfgen.canvas import Canvas

    _styles()
    buffer = io.BytesIO()
    page = Canvas(buffer, pagesize=A4, invariant=1)
    width, height = A4
    camera = [c for c in cases if "camera" in c.input_kinds]
    for index, case in enumerate(camera):
        if index % 4 == 0:
            if index:
                page.showPage()
            page.setFont("DejaVu", 11)
            page.drawString(40, height - 40, f"{TEST_ONLY_CAPTION} · bật phiên kiểm thử trước")
        column, line = index % 2, (index % 4) // 2
        x, y = 40 + column * (width / 2 - 20), height - 330 - line * 330
        page.drawImage(
            ImageReader(io.BytesIO(images[case.case_id])), x, y, 230, 275, preserveAspectRatio=True
        )
        page.setFont("DejaVu", 9)
        page.drawString(x, y - 12, f"{case.case_id}: kỳ vọng {VERDICT_VI[case.intended_verdict]}")
    page.save()
    return buffer.getvalue()


def provenance(include_real: bool, omitted: list[str]) -> str:
    lines = [
        "# Nguồn dữ liệu và giới hạn",
        "",
        f"- Policy: `{POLICY_VERSION}`.",
        "- Mọi ca mô phỏng dùng dải tài khoản `999000…`, không thuộc ai; cảnh báo và tổ chức "
        "mô phỏng có nguồn `example.invalid`.",
        "- Không có bất kỳ tài khoản nào từ dataset cảnh báo công khai thật (T-43).",
        "- Kết quả trong `expected_results.csv` được tạo bằng cách chạy từng ca qua API thật, "
        "đối chiếu với nhãn viết độc lập trước đó; không gọi dịch vụ tra tên tài khoản thật.",
        "- Chưa kiểm thử: camera và HTTPS trên domain triển khai, Casso thật, Discord → "
        "Guardian → SafeTransfer đầu-cuối.",
        "- Website thật có thể cho kết quả khác nếu dữ liệu đã đổi hoặc cảnh báo mô phỏng đã "
        "quá hạn so với ngày dựng database.",
    ]
    if include_real:
        lines.append(
            "- Ca `thật`: số tài khoản chính thức do chính tổ chức công bố (dataset registry đã "
            "duyệt). Chỉ dùng để kiểm thử, không chuyển tiền."
        )
    if omitted:
        lines.append(f"- Ca dùng tài khoản thật không được đóng gói: {', '.join(omitted)}.")
    return "\n".join(lines) + "\n"


def discord_readme(has_scenarios: bool) -> str:
    first = (
        "Kịch bản: `fraudwave_discord_scenarios_v1.json` (dữ liệu mô phỏng, của TV2)."
        if has_scenarios
        else "Kịch bản Discord chưa được đưa vào bộ này (đang chờ rà soát bảo mật)."
    )
    return (
        "# Discord → Guardian → SafeTransfer\n\n" + first + "\n\n"
        "**Trạng thái: CHƯA kiểm thử đầu-cuối.** Không coi các kịch bản này là kết quả đã đạt.\n"
    )


def build_entries(
    cases: list[TestKitCase],
    answers: dict[str, Observed],
    *,
    site_url: str,
    include_real: bool,
    omitted: list[str],
    scenarios: bytes | None,
) -> list[tuple[str, bytes]]:
    rows = [row(case, answers[case.case_id]) for case in cases]
    images = {c.case_id: qr_png(c, FONT) for c in cases if has_qr(c)}
    files: dict[str, bytes] = {
        "README_FIRST.pdf": readme_pdf(site_url, include_real),
        "TEST_CASES.xlsx": xlsx_bytes(rows),
        "expected_results.csv": csv_bytes(rows),
        "DATA_PROVENANCE.md": provenance(include_real, omitted).encode("utf-8"),
        "06_DISCORD_GUARDIAN/README.md": discord_readme(scenarios is not None).encode("utf-8"),
        "07_CAMERA_QR/print_sheet.pdf": print_sheet_pdf(cases, images),
    }
    if scenarios is not None:
        files["06_DISCORD_GUARDIAN/fraudwave_discord_scenarios_v1.json"] = scenarios
    for case in cases:
        if case.case_id in images:
            files[f"{case.group}/{case.case_id}.png"] = images[case.case_id]
    for group in GROUPS:
        listed = [r for r in rows if r["group"] == group]
        if listed:
            text = "".join(
                f"## {r['case_id']}: kỳ vọng {r['expected_verdict']}\n\n{r['scenario']}\n\n"
                f"- Cách nhập: {r['input_kinds']}\n- Phiên kiểm thử: {r['needs_test_session']}\n"
                f"- Ngân hàng / tài khoản hoặc ảnh: {r['bank']} / {r['account_or_qr_file']}\n"
                f"- Tổ chức tự xưng: {r['claim_organisation'] or '(để trống)'}\n\n"
                for r in listed
            )
            files[f"{group}/CASES.md"] = text.encode("utf-8")
    return [(TOP + name, files[name]) for name in sorted(files)]


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter
    )
    parser.add_argument("--out", type=Path, default=ROOT / "FraudWave_BTC_TestKit.zip")
    parser.add_argument("--site-url", default=URL_PLACEHOLDER)
    parser.add_argument("--include-real-examples", action="store_true")
    parser.add_argument("--real-staging", type=Path)
    parser.add_argument("--real-approval", type=Path)
    parser.add_argument("--discord-scenarios", type=Path)
    args = parser.parse_args(argv)
    if args.include_real_examples and not (args.real_staging and args.real_approval):
        parser.error("--include-real-examples needs --real-staging and --real-approval")

    cases = list(load_cases(CASES))
    omitted: list[str] = []
    if args.include_real_examples:
        records = real_records(args.real_staging, args.real_approval)
        cases = [resolve_real(c, records) if c.real_record_id else c for c in cases]
    else:
        omitted = [c.case_id for c in cases if c.real_record_id]
        cases = [c for c in cases if not c.real_record_id]
    answers = run_all(cases)
    scenarios = args.discord_scenarios.read_bytes() if args.discord_scenarios else None
    entries = build_entries(
        cases,
        answers,
        site_url=args.site_url,
        include_real=args.include_real_examples,
        omitted=omitted,
        scenarios=scenarios,
    )
    data = _fixed_zip(entries)
    args.out.parent.mkdir(parents=True, exist_ok=True)
    args.out.write_bytes(data)
    import hashlib

    print(f"written: cases={len(cases)} omitted_real={len(omitted)} files={len(entries)}")
    print(f"bytes={len(data)} sha256={hashlib.sha256(data).hexdigest()}")
    if args.site_url == URL_PLACEHOLDER:
        print("WARNING site URL is a placeholder: rebuild with --site-url before sending to BTC")
    return 0


if __name__ == "__main__":
    sys.exit(main())
