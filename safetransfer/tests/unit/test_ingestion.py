"""Evidence ingestion (T-21, K05): status rules, TTL, dedup and merge.

Tests without the `clean_db` fixture need no database; the rest run on the throwaway Postgres
and are skipped without FW_TEST_DATABASE_URL.
"""

import logging
import threading
from concurrent.futures import ThreadPoolExecutor
from datetime import UTC, datetime, timedelta
from types import SimpleNamespace
from typing import get_args
from uuid import uuid4

import pytest
from sqlalchemy import Engine, func, select
from sqlalchemy.exc import OperationalError
from sqlalchemy.orm import Session

from fraudweave.api.errors import ApiError
from fraudweave.common.contracts import (
    EvidenceCreateRequest,
    EvidenceSource,
    IndicatorInput,
    RecipientInput,
)
from fraudweave.common.hashing import recipient_key
from fraudweave.common.vietqr.encode import encode_vietqr
from fraudweave.evidence.ingestion import EvidenceIngestionService, status_for
from fraudweave.evidence.lifecycle import (
    SIMULATION_EXPIRES_AT,
    UNVERIFIED_TTL,
    VERIFIED_TTL,
    expires_at,
)
from fraudweave.evidence.repository import lookup_account_evidence
from fraudweave.storage.db import make_session_factory
from fraudweave.storage.models import Evidence, EvidenceReporter

NOW = datetime(2026, 11, 28, 12, 0, tzinfo=UTC)
ACCOUNT = "9991000000042"  # real range (D-088: only 999000... is synthetic; test DB only)
OTHER_ACCOUNT = "9991000000043"
SYN_ACCOUNT = "9990000000042"  # synthetic range: the server marks its evidence synthetic
SYN_OTHER = "9990000000043"
R1, R2 = "r_aaaaaaaa01", "r_aaaaaaaa02"


def _request(
    source: str = "mod_confirmed",
    *,
    account: str | None = None,
    scam_type: str = "impersonation_role",
    **fields,
) -> EvidenceCreateRequest:
    if account is None:  # simulation evidence may only describe a synthetic account
        account = SYN_ACCOUNT if source == "simulation" else ACCOUNT
    return EvidenceCreateRequest(
        indicator_input=IndicatorInput(recipient=RecipientInput(bank="VCB", account_no=account)),
        scam_type=scam_type,  # type: ignore[arg-type]
        source=source,  # type: ignore[arg-type]
        **fields,
    )


ALL_SOURCES = frozenset(get_args(EvidenceSource))
BOT = "bot"  # a client granted every source; identity comes from the API key, never the body
GRANTS = {BOT: ALL_SOURCES}


class _AsBot:
    """Calls the real service as the authenticated client `bot`."""

    def __init__(self, service: EvidenceIngestionService) -> None:
        self._service = service

    def ingest(self, request: EvidenceCreateRequest, request_id: str):
        return self._service.ingest(request, request_id, BOT)


def _service(engine: Engine, hmac_key: bytes, clock=lambda: NOW) -> _AsBot:
    return _AsBot(
        EvidenceIngestionService(make_session_factory(engine), hmac_key, GRANTS, clock=clock)
    )


class _Reached(Exception):
    """Raised by the session factory below: the request passed every check before the database."""


def _reaching_session():
    raise _Reached


def _pre_db_service(hmac_key: bytes, grants=GRANTS) -> EvidenceIngestionService:
    return EvidenceIngestionService(_reaching_session, hmac_key, grants)  # type: ignore[arg-type]


def _rows(engine: Engine) -> list[Evidence]:
    with Session(engine) as session:
        return list(session.scalars(select(Evidence)))


# --- rules that need no database ---------------------------------------------------------------


@pytest.mark.parametrize(
    ("source", "source_url", "expected"),
    [
        ("mod_confirmed", None, "verified"),
        ("public_warning", "https://example.invalid/w", "verified"),
        ("user_report", None, "unverified"),
        ("curated_feed", None, "verified"),
        ("simulation", None, "simulation"),
    ],
)
def test_status_is_set_by_the_server_from_the_source(source, source_url, expected) -> None:
    assert status_for(source) == expected


def test_lifetimes_follow_the_status() -> None:
    assert expires_at("verified", NOW) == NOW + VERIFIED_TTL == NOW + timedelta(days=180)
    assert expires_at("unverified", NOW) == NOW + UNVERIFIED_TTL == NOW + timedelta(days=30)
    assert expires_at("simulation", NOW) == SIMULATION_EXPIRES_AT


_PHONE = EvidenceCreateRequest(
    indicator_input=IndicatorInput(phone="0900000000"), scam_type="other", source="mod_confirmed"
)
_URL = EvidenceCreateRequest(
    indicator_input=IndicatorInput(url="https://scam.example.invalid"),
    scam_type="phishing_link",
    source="mod_confirmed",
)


@pytest.mark.parametrize(
    "request_",
    [
        _PHONE,
        _URL,
        _request("public_warning"),  # public_warning needs a source_url
        _request("public_warning", source_url="not a url"),
        _request("mod_confirmed", source_url="javascript:alert(1)"),
        _request("user_report", reporter_hash="not-a-hash"),
        _request("user_report", reporter_hash="r_" + "a" * 63),  # longer than the column
    ],
    ids=["phone", "url", "no_url", "bad_url", "bad_scheme", "bad_reporter", "long_reporter"],
)
def test_bad_input_is_a_400_before_the_database(request_, hmac_key: bytes) -> None:
    with pytest.raises(ApiError) as caught:  # _Reached would mean the checks let it through
        _pre_db_service(hmac_key).ingest(request_, "req_x", BOT)

    assert caught.value.status_code == 400


def test_a_storage_failure_is_a_503_and_logs_no_identifier(
    hmac_key: bytes, caplog: pytest.LogCaptureFixture
) -> None:
    def broken_session():
        raise OperationalError("SELECT secret-marker", {}, Exception("secret-marker"))

    service = EvidenceIngestionService(broken_session, hmac_key, GRANTS)  # type: ignore[arg-type]

    with caplog.at_level(logging.DEBUG), pytest.raises(ApiError) as caught:
        service.ingest(_request(), "req_x", BOT)

    assert caught.value.status_code == 503
    assert ACCOUNT not in caplog.text
    assert "secret-marker" not in caplog.text


# --- database-backed behaviour -----------------------------------------------------------------


def test_a_new_report_is_stored_with_key_and_masked_number_only(
    clean_db: Engine, hmac_key: bytes
) -> None:
    result = _service(clean_db, hmac_key).ingest(
        _request("mod_confirmed", reporter_hash=R1), "req_1"
    )

    assert result.created is True
    assert result.response.merged is False
    assert result.response.status == "verified"
    assert result.response.distinct_reporters == 1
    (row,) = _rows(clean_db)
    assert row.indicator_type == "account"
    assert row.indicator_key == recipient_key("970436", ACCOUNT, hmac_key)
    assert row.indicator_display.endswith("0042") and ACCOUNT not in row.indicator_display
    assert row.expires_at == NOW + VERIFIED_TTL
    assert row.is_synthetic is False
    with Session(clean_db) as session:
        stored = session.scalars(select(EvidenceReporter.reporter_hash)).all()
    assert stored == [R1]


def test_a_user_report_is_unverified_and_a_simulation_is_flagged(
    clean_db: Engine, hmac_key: bytes
) -> None:
    service = _service(clean_db, hmac_key)

    report = service.ingest(_request("user_report"), "req_1").response
    simulated = service.ingest(_request("simulation", account=SYN_OTHER), "req_2").response

    assert (report.status, simulated.status) == ("unverified", "simulation")
    by_status = {r.status: r for r in _rows(clean_db)}
    assert by_status["unverified"].expires_at == NOW + UNVERIFIED_TTL
    assert by_status["simulation"].expires_at == SIMULATION_EXPIRES_AT
    assert by_status["simulation"].is_synthetic is True


def test_the_same_indicator_and_scam_type_merges_into_one_row(
    clean_db: Engine, hmac_key: bytes
) -> None:
    clock = [NOW]
    service = _service(clean_db, hmac_key, clock=lambda: clock[0])
    first = service.ingest(_request("user_report", reporter_hash=R1), "req_1")
    clock[0] = NOW + timedelta(days=1)

    second = service.ingest(_request("user_report", reporter_hash=R2), "req_2")

    assert second.created is False and second.response.merged is True
    assert second.response.evidence_id == first.response.evidence_id
    assert second.response.distinct_reporters == 2
    (row,) = _rows(clean_db)
    assert row.first_seen == NOW and row.last_seen == NOW + timedelta(days=1)
    # contract s7: a new distinct reporter extends an unverified report
    assert row.expires_at == NOW + timedelta(days=1) + UNVERIFIED_TTL


def test_the_same_reporter_twice_is_not_counted_again_and_does_not_extend(
    clean_db: Engine, hmac_key: bytes
) -> None:
    clock = [NOW]
    service = _service(clean_db, hmac_key, clock=lambda: clock[0])
    service.ingest(_request("user_report", reporter_hash=R1), "req_1")
    clock[0] = NOW + timedelta(days=5)

    again = service.ingest(_request("user_report", reporter_hash=R1), "req_2")

    assert again.response.distinct_reporters == 1
    (row,) = _rows(clean_db)
    assert row.last_seen == NOW + timedelta(days=5)
    assert row.expires_at == NOW + UNVERIFIED_TTL


def test_a_different_scam_type_or_account_is_a_separate_row(
    clean_db: Engine, hmac_key: bytes
) -> None:
    service = _service(clean_db, hmac_key)

    service.ingest(_request("user_report"), "req_1")
    service.ingest(_request("user_report", scam_type="investment"), "req_2")
    service.ingest(_request("user_report", account=OTHER_ACCOUNT), "req_3")

    assert len(_rows(clean_db)) == 3


def test_a_merge_can_raise_the_status_but_never_lower_it(clean_db: Engine, hmac_key: bytes) -> None:
    service = _service(clean_db, hmac_key)
    service.ingest(_request("user_report"), "req_1")

    raised = service.ingest(_request("mod_confirmed"), "req_2").response
    after_report = service.ingest(_request("user_report"), "req_3").response

    assert raised.status == "verified" and raised.merged is True
    assert after_report.status == "verified"  # an unverified report cannot demote it
    (row,) = _rows(clean_db)
    assert row.source == "mod_confirmed"
    assert row.expires_at == NOW + VERIFIED_TTL


def test_a_retracted_row_is_not_revived_or_changed_by_a_new_report(
    clean_db: Engine, hmac_key: bytes
) -> None:
    service = _service(clean_db, hmac_key)
    first = service.ingest(_request("mod_confirmed", reporter_hash=R1), "req_1").response
    with Session(clean_db) as session, session.begin():
        session.get(Evidence, first.evidence_id).status = "retracted"  # type: ignore[union-attr]

    again = service.ingest(_request("mod_confirmed", reporter_hash=R2), "req_2").response

    assert again.status == "retracted" and again.merged is True
    assert again.distinct_reporters == 1
    (row,) = _rows(clean_db)
    assert row.status == "retracted"


def test_simulation_rows_only_take_simulation_reports_and_need_a_synthetic_account(
    clean_db: Engine, hmac_key: bytes
) -> None:
    # D-088: a synthetic account is always synthetic, so real and simulation evidence can no
    # longer share an account; each 400 below comes from its own guard.
    service = _service(clean_db, hmac_key)
    service.ingest(_request("simulation"), "req_1")

    with pytest.raises(ApiError) as real_on_simulation:
        service.ingest(_request("user_report", account=SYN_ACCOUNT), "req_2")
    service.ingest(_request("user_report", account=OTHER_ACCOUNT), "req_3")
    with pytest.raises(ApiError) as simulation_on_real:
        service.ingest(_request("simulation", account=OTHER_ACCOUNT), "req_4")

    assert real_on_simulation.value.status_code == 400
    assert real_on_simulation.value.message == "Simulation evidence cannot merge with other rows"
    assert simulation_on_real.value.status_code == 400
    assert (
        simulation_on_real.value.message == "Simulation evidence needs a synthetic account number"
    )
    assert {r.status for r in _rows(clean_db)} == {"simulation", "unverified"}


def test_a_report_via_vietqr_payload_hits_the_same_row_as_manual_entry(
    clean_db: Engine, hmac_key: bytes
) -> None:
    service = _service(clean_db, hmac_key)
    service.ingest(_request("user_report"), "req_1")
    payload = encode_vietqr("970436", ACCOUNT, amount=None, memo=None)
    by_qr = EvidenceCreateRequest(
        indicator_input=IndicatorInput(recipient=RecipientInput(vietqr_payload=payload)),
        scam_type="impersonation_role",
        source="user_report",
    )

    result = service.ingest(by_qr, "req_2")

    assert result.response.merged is True
    assert len(_rows(clean_db)) == 1


def test_concurrent_first_reports_end_in_one_row(clean_db: Engine, hmac_key: bytes) -> None:
    service = _service(clean_db, hmac_key)

    def send(n: int) -> bool:
        request = _request("user_report", reporter_hash=f"r_race{n:04d}")
        return service.ingest(request, f"r{n}").created

    with ThreadPoolExecutor(max_workers=6) as pool:
        created = list(pool.map(send, range(6)))

    assert sum(created) == 1  # exactly one insert wins, the rest merge
    (row,) = _rows(clean_db)
    assert row.distinct_reporters == 6
    with Session(clean_db) as session:
        assert session.scalar(select(func.count()).select_from(EvidenceReporter)) == 6


def _visible(engine: Engine, hmac_key: bytes, now: datetime):
    with Session(engine) as session:
        key = recipient_key("970436", ACCOUNT, hmac_key)
        return lookup_account_evidence(session, key, mode="live", now=now)


def test_a_new_confirmation_revives_an_expired_verified_row(
    clean_db: Engine, hmac_key: bytes
) -> None:
    clock = [NOW]
    service = _service(clean_db, hmac_key, clock=lambda: clock[0])
    service.ingest(_request("mod_confirmed", reporter_hash=R1), "req_1")
    clock[0] = NOW + VERIFIED_TTL + timedelta(days=1)
    assert _visible(clean_db, hmac_key, clock[0]).verified == 0  # expired: lookups ignore it

    again = service.ingest(_request("mod_confirmed", reporter_hash=R2), "req_2")

    assert again.response.merged is True
    assert again.response.distinct_reporters == 1  # the old reporters do not carry over
    assert _visible(clean_db, hmac_key, clock[0]).verified == 1  # a red verdict can return


def test_an_unverified_report_without_a_reporter_revives_an_expired_row(
    clean_db: Engine, hmac_key: bytes
) -> None:
    clock = [NOW]
    service = _service(clean_db, hmac_key, clock=lambda: clock[0])
    service.ingest(_request("user_report", reporter_hash=R1), "req_1")
    clock[0] = NOW + UNVERIFIED_TTL + timedelta(days=1)

    service.ingest(_request("user_report"), "req_2")

    assert _visible(clean_db, hmac_key, clock[0]).unverified == 1


def test_a_confirmation_from_a_new_moderator_renews_the_verified_lifetime(
    clean_db: Engine, hmac_key: bytes
) -> None:
    clock = [NOW]
    service = _service(clean_db, hmac_key, clock=lambda: clock[0])
    service.ingest(_request("mod_confirmed", reporter_hash=R1), "req_1")
    clock[0] = NOW + timedelta(days=100)

    service.ingest(_request("mod_confirmed", reporter_hash=R2), "req_2")

    (row,) = _rows(clean_db)
    assert row.expires_at == NOW + timedelta(days=100) + VERIFIED_TTL


@pytest.mark.parametrize("retry_hash", [R1, None], ids=["same_reporter", "anonymous"])
def test_a_retry_does_not_renew_the_verified_lifetime(
    clean_db: Engine, hmac_key: bytes, retry_hash
) -> None:
    clock = [NOW]
    service = _service(clean_db, hmac_key, clock=lambda: clock[0])
    service.ingest(_request("mod_confirmed", reporter_hash=R1), "req_1")
    clock[0] = NOW + timedelta(days=100)

    service.ingest(_request("mod_confirmed", reporter_hash=retry_hash), "req_2")

    (row,) = _rows(clean_db)
    assert row.last_seen == NOW + timedelta(days=100)  # seen again, but not trusted for longer
    assert row.expires_at == NOW + VERIFIED_TTL


def test_curated_feed_makes_verified_evidence_that_lookups_count(
    clean_db: Engine, hmac_key: bytes
) -> None:
    result = _service(clean_db, hmac_key).ingest(_request("curated_feed"), "req_1")

    assert result.response.status == "verified"
    assert _visible(clean_db, hmac_key, NOW).verified == 1


def test_simulation_counts_only_in_demo_mode_and_sets_demo_data_used(
    clean_db: Engine, hmac_key: bytes
) -> None:
    _service(clean_db, hmac_key).ingest(_request("simulation"), "req_1")
    key = recipient_key("970436", SYN_ACCOUNT, hmac_key)

    with Session(clean_db) as session:
        live = lookup_account_evidence(session, key, mode="live", now=NOW)
        demo = lookup_account_evidence(session, key, mode="demo", now=NOW)

    assert (live.verified, live.demo_data_used) == (0, False)  # isolation from live verdicts
    assert (demo.verified, demo.demo_data_used) == (1, True)


def test_an_anonymous_report_counts_no_reporter_and_a_named_one_counts_once(
    clean_db: Engine, hmac_key: bytes
) -> None:
    service = _service(clean_db, hmac_key)

    anonymous = service.ingest(_request("user_report"), "req_1").response
    anonymous_again = service.ingest(_request("user_report"), "req_2").response
    named = service.ingest(_request("user_report", reporter_hash=R1), "req_3").response

    assert (anonymous.distinct_reporters, anonymous_again.distinct_reporters) == (0, 0)
    assert named.distinct_reporters == 1


def test_a_public_warning_raises_the_status_and_keeps_its_source_url(
    clean_db: Engine, hmac_key: bytes
) -> None:
    service = _service(clean_db, hmac_key)
    service.ingest(_request("user_report"), "req_1")

    raised = service.ingest(
        _request("public_warning", source_url="https://example.invalid/warning"), "req_2"
    ).response

    assert raised.status == "verified"
    (row,) = _rows(clean_db)
    assert (row.source, row.source_url) == ("public_warning", "https://example.invalid/warning")


def test_a_later_source_url_is_kept_when_the_row_has_none(
    clean_db: Engine, hmac_key: bytes
) -> None:
    service = _service(clean_db, hmac_key)
    service.ingest(_request("mod_confirmed"), "req_1")

    service.ingest(_request("public_warning", source_url="https://example.invalid/w"), "req_2")

    (row,) = _rows(clean_db)
    assert row.source_url == "https://example.invalid/w"


def test_simulation_merges_with_simulation_and_stays_flagged(
    clean_db: Engine, hmac_key: bytes
) -> None:
    service = _service(clean_db, hmac_key)
    service.ingest(_request("simulation", reporter_hash=R1), "req_1")

    again = service.ingest(_request("simulation", reporter_hash=R2), "req_2").response

    assert again.status == "simulation" and again.distinct_reporters == 2
    (row,) = _rows(clean_db)
    assert row.expires_at == SIMULATION_EXPIRES_AT and row.is_synthetic is True


def test_a_retracted_row_keeps_its_last_seen_and_expiry(clean_db: Engine, hmac_key: bytes) -> None:
    clock = [NOW]
    service = _service(clean_db, hmac_key, clock=lambda: clock[0])
    first = service.ingest(_request("mod_confirmed"), "req_1").response
    with Session(clean_db) as session, session.begin():
        session.get(Evidence, first.evidence_id).status = "retracted"  # type: ignore[union-attr]
    clock[0] = NOW + timedelta(days=200)  # past expiry too

    service.ingest(_request("mod_confirmed"), "req_2")

    (row,) = _rows(clean_db)
    assert row.status == "retracted"
    assert row.last_seen == NOW and row.expires_at == NOW + VERIFIED_TTL


# --- source authorization (evidence poisoning) --------------------------------------------------

_WITH_URL = {"source_url": "https://example.invalid/warning"}
_DENIED = [
    ("mod_confirmed", {}),
    ("curated_feed", {}),
    ("public_warning", _WITH_URL),
    ("simulation", {}),
]


@pytest.mark.parametrize(("source", "extra"), _DENIED, ids=[d[0] for d in _DENIED])
@pytest.mark.parametrize(
    "grants",
    [{}, {"other": ALL_SOURCES}, {BOT: frozenset({"user_report"})}],
    ids=["no_grants", "other_client_only", "bot_without_this_source"],
)
def test_a_client_without_a_grant_cannot_send_a_verified_or_simulation_source(
    source, extra, grants, hmac_key: bytes, caplog: pytest.LogCaptureFixture
) -> None:
    service = _pre_db_service(hmac_key, grants)

    with caplog.at_level(logging.DEBUG), pytest.raises(ApiError) as caught:
        service.ingest(_request(source, **extra), "req_x", BOT)

    assert caught.value.status_code == 403
    assert ACCOUNT not in caplog.text and "example.invalid" not in caplog.text


@pytest.mark.parametrize(("source", "extra"), _DENIED, ids=[d[0] for d in _DENIED])
def test_a_granted_client_gets_past_authorization(source, extra, hmac_key: bytes) -> None:
    with pytest.raises(_Reached):
        _pre_db_service(hmac_key).ingest(_request(source, **extra), "req_x", BOT)


def test_a_grant_covers_only_the_listed_sources(hmac_key: bytes) -> None:
    service = _pre_db_service(hmac_key, {"loader": frozenset({"curated_feed"})})

    with pytest.raises(_Reached):
        service.ingest(_request("curated_feed"), "req_1", "loader")
    with pytest.raises(ApiError) as caught:
        service.ingest(_request("mod_confirmed"), "req_2", "loader")
    assert caught.value.status_code == 403


def test_user_report_needs_no_grant_and_cannot_create_verified_evidence(hmac_key: bytes) -> None:
    assert status_for("user_report") == "unverified"
    with pytest.raises(_Reached):
        _pre_db_service(hmac_key, {}).ingest(_request("user_report"), "req_x", "anyone")


@pytest.mark.parametrize(
    "recipient",
    [
        RecipientInput(bank="VCB", account_no="1234567890"),  # looks real
        RecipientInput(bank="VCB", account_no="9990010000001"),  # next to the range, not in it
        RecipientInput(vietqr_payload=encode_vietqr("970436", SYN_ACCOUNT, amount=None, memo=None)),
    ],
    ids=["real_looking", "outside_range", "qr_payload"],
)
def test_simulation_evidence_is_limited_to_synthetic_accounts(recipient, hmac_key: bytes) -> None:
    request = EvidenceCreateRequest(
        indicator_input=IndicatorInput(recipient=recipient),
        scam_type="other",
        source="simulation",
    )

    with pytest.raises(ApiError) as caught:
        _pre_db_service(hmac_key).ingest(request, "req_x", BOT)

    assert caught.value.status_code == 400
    assert "1234567890" not in caught.value.message


# --- source_url privacy -----------------------------------------------------------------------

_BAD_URLS = [
    "https://user:secret-pass@example.invalid/page",
    "https://secret-token@example.invalid/page",
    "https://example.invalid/page?token=secret-token",
    "https://example.invalid/page?",
    "https://example.invalid/page#secret-fragment",
    "https://example.invalid/page#",
    "https://example.invalid:notaport/page",
    "https://example.invalid/pa ge",
    "https://example.invalid/pa\nge",
    "ftp://example.invalid/page",
    "https:///page",
    "example.invalid/page",
    "https://example.invalid/" + "a" * 2100,
    "https://example.invalid/page\u202egpj.exe",  # right-to-left override
    "https://example.invalid/page\u200b",  # zero-width space
    "https://example.invalid/page\x7f",  # DEL
    "https://b\u00e0nk.example.invalid/page",  # non-ASCII (look-alike) host
    "https://%65vil.example.invalid/page",  # percent-encoded host
    "https://good.example.invalid\\evil.example/page",  # backslash in the host
]


@pytest.mark.parametrize("url", _BAD_URLS)
@pytest.mark.parametrize("source", ["public_warning", "mod_confirmed"])
def test_a_source_url_with_credentials_query_fragment_or_junk_is_rejected_without_echo(
    url, source, hmac_key: bytes, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.DEBUG), pytest.raises(ApiError) as caught:
        _pre_db_service(hmac_key).ingest(_request(source, source_url=url), "req_x", BOT)

    assert caught.value.status_code == 400
    for secret in ("secret", "example.invalid", "notaport"):
        assert secret not in caught.value.message
        assert secret not in caplog.text


@pytest.mark.parametrize(
    "url",
    [
        "https://example.invalid/warning/42",
        "http://example.invalid:8080/a/b",
        "https://example.invalid",
    ],
)
def test_a_plain_public_link_is_accepted(url, hmac_key: bytes) -> None:
    with pytest.raises(_Reached):
        _pre_db_service(hmac_key).ingest(_request("public_warning", source_url=url), "req_x", BOT)


def test_an_ungranted_user_report_cannot_attach_a_link_to_verified_evidence(
    clean_db: Engine, hmac_key: bytes
) -> None:
    service = _service(clean_db, hmac_key)
    service.ingest(_request("mod_confirmed"), "req_1")  # verified, no source_url

    service.ingest(_request("user_report", source_url="https://phishing.example.invalid/x"), "r2")

    (row,) = _rows(clean_db)
    assert row.status == "verified" and row.source_url is None


def test_an_equally_trusted_report_may_fill_a_missing_source_url(
    clean_db: Engine, hmac_key: bytes
) -> None:
    service = _service(clean_db, hmac_key)
    service.ingest(_request("user_report"), "req_1")

    service.ingest(_request("user_report", source_url="https://example.invalid/page"), "req_2")

    (row,) = _rows(clean_db)
    assert row.source_url == "https://example.invalid/page"  # same trust level: allowed


def test_reviving_an_expired_row_restarts_first_seen(clean_db: Engine, hmac_key: bytes) -> None:
    clock = [NOW]
    service = _service(clean_db, hmac_key, clock=lambda: clock[0])
    service.ingest(_request("user_report"), "req_1")
    clock[0] = NOW + UNVERIFIED_TTL + timedelta(days=1)

    service.ingest(_request("user_report"), "req_2")

    (row,) = _rows(clean_db)
    assert row.first_seen == clock[0]


# --- lower-trust reports cannot change trusted evidence (D-057) ----------------------------------


def test_a_lower_trust_report_cannot_extend_or_rewrite_verified_evidence(
    clean_db: Engine, hmac_key: bytes
) -> None:
    clock = [NOW]
    service = _service(clean_db, hmac_key, clock=lambda: clock[0])
    service.ingest(_request("mod_confirmed", reporter_hash=R1), "req_1")
    clock[0] = NOW + timedelta(days=100)

    service.ingest(
        _request("user_report", reporter_hash=R2, source_url="https://example.invalid/x"), "req_2"
    )

    (row,) = _rows(clean_db)
    assert row.status == "verified"
    assert row.expires_at == NOW + VERIFIED_TTL  # not pushed out to day 100 + 180
    assert (row.source, row.source_url) == ("mod_confirmed", None)  # provenance untouched


# --- the lost-race branch, on a real PostgreSQL ------------------------------------------------


def _hide_the_row_on_first_lookup(monkeypatch: pytest.MonkeyPatch) -> list[int]:
    """Make each thread's first `_locked_row` call miss, as if another writer inserted the row
    between this check and this writer's INSERT. Returns a list that counts the lost races."""
    original = EvidenceIngestionService._locked_row
    seen = threading.local()
    lost_races: list[int] = []

    def locked_row(session, key, scam_type):
        if not getattr(seen, "missed", False):
            seen.missed = True
            original(session, key, scam_type)  # the real query, result discarded
            return None
        lost_races.append(1)
        return original(session, key, scam_type)

    monkeypatch.setattr(EvidenceIngestionService, "_locked_row", staticmethod(locked_row))
    return lost_races


def test_losing_the_insert_race_merges_into_the_existing_row(
    clean_db: Engine, hmac_key: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = _service(clean_db, hmac_key)
    first = service.ingest(_request("user_report", reporter_hash=R1), "req_1")
    lost_races = _hide_the_row_on_first_lookup(monkeypatch)

    # The row exists, but the first lookup "misses": INSERT ... ON CONFLICT DO NOTHING must return
    # nothing and the writer must re-read the row and merge instead of failing or duplicating.
    second = service.ingest(_request("user_report", reporter_hash=R2), "req_2")

    assert lost_races == [1]  # the ON CONFLICT branch really ran
    assert second.created is False and second.response.merged is True
    assert second.response.evidence_id == first.response.evidence_id
    assert second.response.distinct_reporters == 2
    assert len(_rows(clean_db)) == 1


def test_two_writers_racing_on_a_new_key_leave_one_row_and_both_reporters(
    clean_db: Engine, hmac_key: bytes, monkeypatch: pytest.MonkeyPatch
) -> None:
    service = _service(clean_db, hmac_key)
    original = EvidenceIngestionService._locked_row
    both_saw_nothing = threading.Barrier(2, timeout=15)
    seen = threading.local()
    lost_races: list[int] = []

    def locked_row(session, key, scam_type):
        row = original(session, key, scam_type)
        if not getattr(seen, "checked", False):
            seen.checked = True
            assert row is None
            both_saw_nothing.wait()  # neither writer inserts before both have looked
            return None
        lost_races.append(1)
        return row

    monkeypatch.setattr(EvidenceIngestionService, "_locked_row", staticmethod(locked_row))

    def send(n: int) -> bool:
        return service.ingest(
            _request("user_report", reporter_hash=f"r_race{n:04d}"), f"r{n}"
        ).created

    with ThreadPoolExecutor(max_workers=2) as pool:
        created = list(pool.map(send, range(2)))

    assert sorted(created) == [False, True]  # one insert wins, the other merges
    assert lost_races == [1]  # and the loser did go through the ON CONFLICT re-read
    (row,) = _rows(clean_db)
    assert row.distinct_reporters == 2


# --- synthetic and real evidence never merge (T-22a, D-062) ------------------------------------

REAL_SOURCES = [
    ("user_report", {}),
    ("mod_confirmed", {}),
    ("curated_feed", {}),
    ("public_warning", {"source_url": "https://example.invalid/warning"}),
]
_COLUMNS = (
    "status", "source", "source_url", "expires_at", "first_seen", "last_seen",
    "distinct_reporters", "is_synthetic",
)  # fmt: skip
OTHER_KIND = [(True, "mod_confirmed"), (False, "simulation")]  # (row is synthetic, report source)
# a seed row (synthetic, verified) receiving a simulation report must be refused, not crash
SEED_ROW_SIMULATION = [{"status": "verified"}, {"status": "unverified"}]


def _add_row(
    engine: Engine,
    hmac_key: bytes,
    *,
    synthetic: bool,
    status: str = "verified",
    expires: datetime | None = None,
    account: str | None = None,
) -> None:
    account = account or (SYN_ACCOUNT if status == "simulation" else ACCOUNT)
    source = "simulation" if status == "simulation" else "mod_confirmed"
    with Session(engine) as session, session.begin():
        session.add(
            Evidence(
                evidence_id=uuid4(),
                indicator_type="account",
                indicator_key=recipient_key("970436", account, hmac_key),
                indicator_display="*********0042",
                scam_type="impersonation_role",
                source=source,
                status=status,
                distinct_reporters=1,
                first_seen=NOW - timedelta(days=300),
                last_seen=NOW - timedelta(days=300),
                expires_at=expires or NOW + timedelta(days=30),
                is_synthetic=synthetic,
            )
        )


def _account_for(source: str) -> str:
    return SYN_ACCOUNT if source == "simulation" else ACCOUNT


def _snapshot(engine: Engine) -> list:
    with Session(engine) as session:
        reporters = session.scalar(select(func.count()).select_from(EvidenceReporter))
    return [tuple(getattr(r, c) for c in _COLUMNS) for r in _rows(engine)] + [reporters]


# (row is synthetic, row status, report source, origin the server decided for the report):
# the report must be refused
REFUSED = [
    (True, "verified", "mod_confirmed", False),
    (True, "unverified", "user_report", False),
    (True, "simulation", "user_report", False),
    (True, "retracted", "mod_confirmed", False),
    (False, "verified", "simulation", True),
    (False, "unverified", "simulation", True),
    (False, "retracted", "simulation", True),
    (True, "verified", "simulation", True),  # a seed row is synthetic but not a simulation row
    (True, "unverified", "simulation", True),
    (False, "unverified", "user_report", True),  # D-088: user_report on a synthetic account
]
# (row is synthetic, row status, report source, origin): same kind and retracted, a silent no-op
NO_OP = [
    (False, "retracted", "user_report", False),
    (True, "retracted", "simulation", True),
]


@pytest.mark.parametrize(("synthetic_row", "row_status", "source", "origin"), REFUSED)
def test_the_kind_check_refuses_every_mix_and_needs_no_database(
    synthetic_row: bool, row_status: str, source: str, origin: bool
) -> None:
    row = SimpleNamespace(is_synthetic=synthetic_row, status=row_status)

    # no session is needed: the refusal comes before any database use
    with pytest.raises(ApiError) as error:
        EvidenceIngestionService._merge(
            None,  # type: ignore[arg-type]
            row,
            _request(source),
            status_for(source),
            NOW,
            origin_synthetic=origin,
        )

    assert error.value.status_code == 400


def test_a_user_report_on_a_synthetic_unverified_row_is_not_refused_and_needs_no_database() -> None:
    row = SimpleNamespace(
        is_synthetic=True,
        status="unverified",
        source="user_report",
        source_url=None,
        distinct_reporters=0,
        expires_at=NOW + UNVERIFIED_TTL,
        first_seen=NOW,
        last_seen=NOW,
    )
    session = SimpleNamespace(flush=lambda: None)

    EvidenceIngestionService._merge(
        session,  # type: ignore[arg-type]
        row,  # type: ignore[arg-type]
        _request("user_report", account=SYN_ACCOUNT),
        status_for("user_report"),
        NOW,
        origin_synthetic=True,
    )

    assert row.is_synthetic is True and row.status == "unverified"


@pytest.mark.parametrize(("synthetic_row", "row_status", "source", "origin"), NO_OP)
def test_a_retracted_row_of_the_same_kind_stays_a_no_op_and_needs_no_database(
    synthetic_row: bool, row_status: str, source: str, origin: bool
) -> None:
    row = SimpleNamespace(is_synthetic=synthetic_row, status=row_status)

    result = EvidenceIngestionService._merge(
        None,  # type: ignore[arg-type]
        row,
        _request(source),
        status_for(source),
        NOW,
        origin_synthetic=origin,
    )

    assert result is None


@pytest.mark.parametrize(("source", "extra"), REAL_SOURCES, ids=[s for s, _ in REAL_SOURCES])
def test_a_real_report_is_rejected_on_a_synthetic_row_and_changes_nothing(
    clean_db: Engine, hmac_key: bytes, source: str, extra: dict
) -> None:
    _add_row(clean_db, hmac_key, synthetic=True)
    before = _snapshot(clean_db)

    with pytest.raises(ApiError) as error:
        _service(clean_db, hmac_key).ingest(_request(source, reporter_hash=R1, **extra), "req_1")

    assert error.value.status_code == 400
    assert _snapshot(clean_db) == before  # still synthetic, same status, no new reporter


@pytest.mark.parametrize("row_status", ["verified", "unverified"])
def test_a_simulation_report_is_rejected_on_a_real_row_and_changes_nothing(
    clean_db: Engine, hmac_key: bytes, row_status: str
) -> None:
    _add_row(clean_db, hmac_key, synthetic=False, status=row_status, account=SYN_ACCOUNT)
    before = _snapshot(clean_db)

    with pytest.raises(ApiError) as error:
        _service(clean_db, hmac_key).ingest(_request("simulation", reporter_hash=R1), "req_1")

    assert error.value.status_code == 400
    assert _snapshot(clean_db) == before


@pytest.mark.parametrize(("synthetic_row", "source"), OTHER_KIND)
def test_an_expired_row_cannot_change_kind_through_a_fresh_start(
    clean_db: Engine, hmac_key: bytes, synthetic_row: bool, source: str
) -> None:
    _add_row(
        clean_db, hmac_key, synthetic=synthetic_row, expires=NOW, account=_account_for(source)
    )  # expired at NOW
    before = _snapshot(clean_db)

    with pytest.raises(ApiError) as error:
        _service(clean_db, hmac_key).ingest(_request(source, reporter_hash=R1), "req_1")

    assert error.value.status_code == 400
    assert _snapshot(clean_db) == before  # is_synthetic, status and expiry untouched


@pytest.mark.parametrize(("synthetic_row", "source"), OTHER_KIND)
def test_a_retracted_row_also_rejects_the_other_kind(
    clean_db: Engine, hmac_key: bytes, synthetic_row: bool, source: str
) -> None:
    _add_row(
        clean_db,
        hmac_key,
        synthetic=synthetic_row,
        status="retracted",
        account=_account_for(source),
    )
    before = _snapshot(clean_db)

    with pytest.raises(ApiError) as error:
        _service(clean_db, hmac_key).ingest(_request(source), "req_1")

    assert error.value.status_code == 400
    assert _snapshot(clean_db) == before


@pytest.mark.parametrize(("synthetic_row", "source"), OTHER_KIND)
def test_losing_the_insert_race_to_the_other_kind_is_rejected_too(
    clean_db: Engine,
    hmac_key: bytes,
    monkeypatch: pytest.MonkeyPatch,
    synthetic_row: bool,
    source: str,
) -> None:
    _add_row(clean_db, hmac_key, synthetic=synthetic_row, account=_account_for(source))
    before = _snapshot(clean_db)
    lost_races = _hide_the_row_on_first_lookup(monkeypatch)

    # the first lookup misses, the INSERT conflicts, and the re-read row is of the other kind
    with pytest.raises(ApiError) as error:
        _service(clean_db, hmac_key).ingest(_request(source, reporter_hash=R1), "req_1")

    assert lost_races == [1]  # the ON CONFLICT branch really ran
    assert error.value.status_code == 400
    assert _snapshot(clean_db) == before


def test_a_synthetic_row_still_merges_with_a_synthetic_report(
    clean_db: Engine, hmac_key: bytes
) -> None:
    service = _service(clean_db, hmac_key)
    service.ingest(_request("simulation", reporter_hash=R1), "req_1")

    again = service.ingest(_request("simulation", reporter_hash=R2), "req_2")

    assert again.response.merged is True and again.response.distinct_reporters == 2
    assert {r.is_synthetic for r in _rows(clean_db)} == {True}


@pytest.mark.parametrize("row", SEED_ROW_SIMULATION, ids=["verified", "unverified"])
@pytest.mark.parametrize("expired", [False, True], ids=["fresh", "expired"])
def test_a_simulation_report_on_a_synthetic_seed_row_is_a_400_not_a_crash(
    clean_db: Engine, hmac_key: bytes, row: dict, expired: bool
) -> None:
    _add_row(
        clean_db,
        hmac_key,
        synthetic=True,
        expires=NOW if expired else None,
        account=SYN_ACCOUNT,
        **row,
    )
    before = _snapshot(clean_db)

    with pytest.raises(ApiError) as error:
        _service(clean_db, hmac_key).ingest(_request("simulation", reporter_hash=R1), "req_1")

    assert error.value.status_code == 400  # not a KeyError, which would be a 500
    assert _snapshot(clean_db) == before


# --- an expired verified row keeps its history (T-41, D-110) -----------------------------------


def _history(engine: Engine, hmac_key: bytes, now: datetime, mode: str = "live"):
    with Session(engine) as session:
        key = recipient_key("970436", ACCOUNT, hmac_key)
        return lookup_account_evidence(session, key, mode=mode, now=now)  # type: ignore[arg-type]


def test_a_low_trust_report_on_an_expired_verified_row_keeps_it_as_history(
    clean_db: Engine, hmac_key: bytes
) -> None:
    clock = [NOW]
    service = _service(clean_db, hmac_key, clock=lambda: clock[0])
    service.ingest(_request("mod_confirmed", reporter_hash=R1), "req_1")
    ended = NOW + VERIFIED_TTL
    clock[0] = ended + timedelta(days=20)

    service.ingest(_request("user_report", reporter_hash=R2), "req_2")

    (row,) = _rows(clean_db)
    assert row.status == "unverified"  # the weaker report restarts the row as unverified
    assert row.expires_at == clock[0] + UNVERIFIED_TTL  # never extended to a verified lifetime
    assert row.verified_history_until == ended  # the verified period ended at the old expiry
    seen = _history(clean_db, hmac_key, clock[0])
    assert (seen.verified, seen.unverified, seen.historical_verified) == (0, 1, 1)


def test_the_verified_period_does_not_move_when_the_row_is_restarted_twice(
    clean_db: Engine, hmac_key: bytes
) -> None:
    clock = [NOW]
    service = _service(clean_db, hmac_key, clock=lambda: clock[0])
    service.ingest(_request("mod_confirmed", reporter_hash=R1), "req_1")
    ended = NOW + VERIFIED_TTL
    clock[0] = ended + timedelta(days=1)
    service.ingest(_request("user_report", reporter_hash=R2), "req_2")
    clock[0] += UNVERIFIED_TTL + timedelta(days=1)  # the unverified restart expires as well

    service.ingest(_request("user_report", reporter_hash="r_aaaaaaaa03"), "req_3")

    (row,) = _rows(clean_db)
    assert row.status == "unverified"
    assert row.verified_history_until == ended  # unchanged: only verified rows set it


def test_a_low_trust_report_never_extends_an_unexpired_verified_row(
    clean_db: Engine, hmac_key: bytes
) -> None:
    clock = [NOW]
    service = _service(clean_db, hmac_key, clock=lambda: clock[0])
    service.ingest(_request("mod_confirmed", reporter_hash=R1), "req_1")
    clock[0] = NOW + timedelta(days=100)

    service.ingest(_request("user_report", reporter_hash=R2), "req_2")

    (row,) = _rows(clean_db)
    assert (row.status, row.expires_at, row.verified_history_until) == (
        "verified",
        NOW + VERIFIED_TTL,
        None,
    )


def test_a_report_never_revives_a_retracted_row_or_its_history(
    clean_db: Engine, hmac_key: bytes
) -> None:
    clock = [NOW]
    service = _service(clean_db, hmac_key, clock=lambda: clock[0])
    service.ingest(_request("mod_confirmed", reporter_hash=R1), "req_1")
    with Session(clean_db) as session, session.begin():
        session.scalars(select(Evidence)).one().status = "retracted"
    clock[0] = NOW + VERIFIED_TTL + timedelta(days=20)

    service.ingest(_request("user_report", reporter_hash=R2), "req_2")
    service.ingest(_request("mod_confirmed", reporter_hash="r_aaaaaaaa03"), "req_3")

    (row,) = _rows(clean_db)
    assert row.status == "retracted" and row.verified_history_until is None
    seen = _history(clean_db, hmac_key, clock[0])
    assert (seen.verified, seen.unverified, seen.historical_verified) == (0, 0, 0)


def test_a_new_confirmation_on_an_expired_verified_row_is_active_not_history(
    clean_db: Engine, hmac_key: bytes
) -> None:
    clock = [NOW]
    service = _service(clean_db, hmac_key, clock=lambda: clock[0])
    service.ingest(_request("mod_confirmed", reporter_hash=R1), "req_1")
    clock[0] = NOW + VERIFIED_TTL + timedelta(days=20)

    service.ingest(_request("mod_confirmed", reporter_hash=R2), "req_2")

    seen = _history(clean_db, hmac_key, clock[0])
    assert (seen.verified, seen.historical_verified) == (1, 0)  # a live warning is not history
