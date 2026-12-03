"""T-44: QR-to-Fraud Detection. Every synthetic TestKit case through the real web pipeline.

QR image -> decode -> normalise -> recipient_key -> registry/evidence -> policy -> verdict, on a
seeded Postgres, in a controlled test session, with no real account lookup. The labels come from
`contracts/fixtures/btc_testkit/cases.json`. A decoded JPEG frame stands for the camera here: it
says nothing about a real camera or browser.
"""

from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from fraudweave.api import web_session
from fraudweave.api.main import create_app
from fraudweave.api.web_guard import WEB_REQUEST_HEADER, WEB_REQUEST_HEADER_VALUE
from fraudweave.common.vietqr.decode_image import decode_qr_image
from fraudweave.config import Settings, WebSettings
from fraudweave.eval.testkit import load_cases, mismatches, run_case
from fraudweave.registry.service import OrgRegistryService
from fraudweave.safetransfer.account_lookup import DisabledAccountLookup
from fraudweave.storage.db import make_session_factory

ROOT = Path(__file__).resolve().parents[2]
FONT = ROOT / "assets" / "fonts" / "DejaVuSans.ttf"
CASES = [
    c
    for c in load_cases(ROOT / "contracts" / "fixtures" / "btc_testkit" / "cases.json")
    if c.real_record_id is None
]
SECRET = b"s" * 32
ORIGIN = "http://localhost:8000"
HEADERS = {WEB_REQUEST_HEADER: WEB_REQUEST_HEADER_VALUE, "Origin": ORIGIN}


class InlineQrDecoder:
    async def decode(self, data: bytes) -> str:
        return decode_qr_image(data)


@pytest.fixture
def client(seeded_db, make_service, hmac_key):
    settings = Settings(
        database_url="postgresql://u:p@localhost:1/none",
        hmac_key=hmac_key,
        api_keys={"web": "test-only-web-key-0123456789"},
        web=WebSettings(
            mode="live",
            checks_per_visitor=1000,
            qr_per_visitor=1000,
            checks_global=1000,
            qr_global=1000,
            test_session_secret=SECRET,
            test_access_code_digests=frozenset({"0" * 64}),
        ),
    )
    app = create_app(
        settings=settings,
        service=make_service(),
        registry_service=OrgRegistryService(make_session_factory(seeded_db)),
        qr_decoder=InlineQrDecoder(),
        account_lookup=DisabledAccountLookup(),
    )
    return TestClient(app, base_url=ORIGIN)


def _headers(case) -> dict[str, str]:
    if not case.needs_test_session:
        return HEADERS
    token = web_session.issue_token(SECRET, web_session.now_seconds())
    return {**HEADERS, "Cookie": f"{web_session.COOKIE_NAME}={token}"}


@pytest.mark.parametrize("case", CASES, ids=[c.case_id for c in CASES])
def test_every_input_kind_gives_the_labelled_answer(client, case) -> None:
    seen = [
        run_case(client, case, kind, headers=_headers(case), font_path=FONT)
        for kind in case.input_kinds
    ]

    assert [m for observed in seen for m in mismatches(case, observed)] == []
    assert all(observed.same_answer(seen[0]) for observed in seen)  # upload = camera = manual


def test_the_cases_cover_every_verdict_and_every_qr_fraud_id() -> None:
    assert {c.intended_verdict for c in CASES} == {"green", "amber", "red", "grey"}
    assert {c.qr_fraud_id for c in CASES} == {f"QR_FRAUD_{n:02d}" for n in range(1, 15)}
    assert any("camera" in c.input_kinds for c in CASES)
    assert any(not c.needs_test_session for c in CASES)


def test_without_a_session_a_synthetic_warning_is_never_used(client) -> None:
    warned = next(c for c in CASES if c.case_id == "R-01")

    observed = run_case(client, warned, "manual", headers=HEADERS)

    assert observed.scope == "real" and observed.verdict == "grey" and observed.sources_vi == ()
