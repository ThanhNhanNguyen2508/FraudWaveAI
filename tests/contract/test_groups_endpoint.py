"""PUT /v1/groups/{guild_hash}/trust: auth, authorization, validation, privacy (T-22, K09 PENDING).

Most tests need no database: a stub service, or the real service with a session factory that must
never be reached. The last tests take the Postgres fixtures and are skipped without
FW_TEST_DATABASE_URL.
"""

import logging
from datetime import UTC, datetime

import pytest
from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy.orm import Session

from fraudweave.api.errors import ApiError, ErrorCode
from fraudweave.api.main import create_app
from fraudweave.api.rate_limit import RateLimiter
from fraudweave.common.contracts import GroupTrustRequest, GroupTrustResponse
from fraudweave.config import Settings
from fraudweave.registry.repository import get_group_trust
from fraudweave.registry.service import GroupTrustService
from fraudweave.storage.db import make_session_factory

KEY = "test-only-api-key-0123456789"
OTHER_KEY = "test-only-other-key-9876543210"
GUILD = "g_test_guild_01"
ACCOUNT = "9990000000042"
URL = f"/v1/groups/{GUILD}/trust"
BODY = {
    "anchors": [{"role": "teacher", "member_hash": "m_teacher01", "display_name": "Co Lan"}],
    "declared_fund_accounts": [{"bank": "VCB", "account_no": ACCOUNT}],
    "payment_policy": "declared_accounts_only",
    "set_by_hash": "m_teacher01",
}


class StubService:
    def __init__(self, outcome=None) -> None:
        self.outcome = outcome
        self.calls: list[tuple[str, object, str, str]] = []

    def put(self, guild_hash, request, request_id, client):
        self.calls.append((guild_hash, request, request_id, client))
        if isinstance(self.outcome, BaseException):
            raise self.outcome
        return self.outcome or GroupTrustResponse(
            guild_hash=guild_hash,
            payment_policy=request.payment_policy,
            anchors=[],
            declared_fund_accounts=[],
            updated_at=datetime(2026, 11, 28, tzinfo=UTC),
        )


def _client(service, **kwargs) -> TestClient:
    settings = Settings(
        database_url="postgresql://u:p@localhost:1/none",
        hmac_key=b"x" * 40,
        api_keys={"bot": KEY, "web": OTHER_KEY},
    )
    app = create_app(settings=settings, group_trust_service=service, **kwargs)
    return TestClient(app, headers={"X-API-Key": KEY})


def _real_service(writers) -> GroupTrustService:
    def unreachable():
        raise AssertionError("the request must be stopped before the database")

    return GroupTrustService(unreachable, b"x" * 40, frozenset(writers))  # type: ignore[arg-type]


# --- authentication, authorization, identity ----------------------------------------------------


@pytest.mark.parametrize("headers", [{}, {"X-API-Key": "wrong"}])
def test_a_missing_or_wrong_api_key_is_401_and_the_service_is_not_called(headers) -> None:
    service = StubService()
    client = _client(service)
    client.headers.pop("X-API-Key")

    response = client.put(URL, json=BODY, headers=headers)

    assert response.status_code == 401
    assert service.calls == []


def test_the_client_comes_from_the_api_key_not_the_body() -> None:
    service = StubService()
    client = _client(service)

    client.put(URL, json=BODY)
    client.put(URL, json=BODY, headers={"X-API-Key": OTHER_KEY})
    forged = client.put(URL, json={**BODY, "client": "bot"})

    assert [call[3] for call in service.calls] == ["bot", "web"]
    assert forged.status_code == 400 and len(service.calls) == 2


def test_a_client_that_is_not_a_group_trust_writer_gets_403_before_any_work() -> None:
    client = _client(_real_service({"web"}))  # "bot" holds the key used here

    response = client.put(URL, json=BODY)

    assert response.status_code == 403
    assert response.json()["error"]["code"] == "bad_request"
    assert ACCOUNT not in response.text


def test_nobody_may_write_by_default() -> None:
    client = _client(_real_service(set()))

    assert client.put(URL, json=BODY).status_code == 403


def test_the_denial_is_logged_without_the_account_or_the_group(
    caplog: pytest.LogCaptureFixture,
) -> None:
    client = _client(_real_service(set()))

    with caplog.at_level(logging.DEBUG):
        client.put(URL, json=BODY)

    ours = " ".join(r.getMessage() for r in caplog.records if r.name.startswith("fraudweave"))
    assert "denied" in ours  # the denial is logged, by client name only
    assert ACCOUNT not in ours and GUILD not in ours and "m_teacher01" not in ours


def test_a_403_still_counts_against_the_rate_limit() -> None:
    client = _client(_real_service(set()), rate_limiter=RateLimiter(limit=1))

    assert [client.put(URL, json=BODY).status_code for _ in range(2)] == [403, 429]


# --- request validation -----------------------------------------------------------------------


@pytest.mark.parametrize("guild", ["123456789012345678", "plain", "g_", "g_" + "a" * 63, "g_a b"])
def test_a_guild_that_is_not_a_hash_is_rejected_so_a_raw_discord_id_is_never_stored(guild) -> None:
    service = StubService()

    response = _client(service).put(f"/v1/groups/{guild}/trust", json=BODY)

    assert response.status_code in (400, 404)  # 404 for characters that cannot be in a path
    assert service.calls == []
    assert len(guild) < 4 or guild not in response.text  # short ones occur in the pattern text


@pytest.mark.parametrize(
    "patch",
    [
        {"set_by_hash": "123456789012345678"},
        {"set_by_hash": "teacher01"},
        {"anchors": [{"role": "teacher", "member_hash": "987654321098765432"}]},
        {"anchors": [{"role": "king", "member_hash": "m_x"}]},
        {"anchors": [{"role": "teacher", "member_hash": "m_x", "display_name": "a\nb"}]},
        {"anchors": [{"role": "teacher", "member_hash": "m_x", "display_name": "n" * 101}]},
        {
            "anchors": [
                {"role": "teacher", "member_hash": "m_x"},
                {"role": "teacher", "member_hash": "m_x"},
            ]
        },
        {"anchors": [{"role": "teacher", "member_hash": f"m_{n}"} for n in range(21)]},
        {"declared_fund_accounts": [{"bank": "VCB", "account_no": ACCOUNT}] * 11},
        {"payment_policy": "anything"},
        {"declared_fund_accounts": [{"bank": "", "account_no": ACCOUNT}]},
        {"declared_fund_accounts": [{"bank": "VCB", "account_no": ""}]},
        {"is_synthetic": True},  # a caller cannot mark a group as demo data
        {"guild_id": "123456789012345678"},
    ],
    ids=[
        "snowflake_set_by",
        "set_by_no_prefix",
        "snowflake_member",
        "bad_role",
        "control_char_name",
        "long_name",
        "duplicate_anchor",
        "too_many_anchors",
        "too_many_accounts",
        "bad_policy",
        "empty_bank",
        "empty_account",
        "synthetic_flag",
        "raw_guild_id_field",
    ],
)
def test_a_malformed_body_is_400_and_never_echoes_input(patch) -> None:
    service = StubService()

    response = _client(service).put(URL, json={**BODY, **patch})

    assert response.status_code == 400
    assert response.json()["error"]["code"] == "bad_request"
    for secret in ("123456789012345678", "987654321098765432", ACCOUNT):
        assert secret not in response.text
    assert service.calls == []


def test_the_set_by_hash_is_required() -> None:
    body = {k: v for k, v in BODY.items() if k != "set_by_hash"}

    assert _client(StubService()).put(URL, json=body).status_code == 400


def test_an_empty_group_is_valid_so_a_setup_can_clear_everything() -> None:
    body = {"payment_policy": "none", "set_by_hash": "m_teacher01"}
    service = StubService()

    assert _client(service).put(URL, json=body).status_code == 200
    assert service.calls[0][1].anchors == [] and service.calls[0][1].declared_fund_accounts == []


@pytest.mark.parametrize(
    ("policy", "accounts", "valid"),
    [
        ("declared_accounts_only", [], False),
        ("declared_accounts_only", None, False),  # field omitted: defaults to empty
        ("none", [], True),
        ("declared_accounts_only", [{"bank": "VCB", "account_no": ACCOUNT}], True),
    ],
    ids=["only_empty", "only_omitted", "none_empty", "only_one_account"],
)
def test_declared_accounts_only_needs_at_least_one_fund_account(
    policy: str, accounts: list[dict[str, str]] | None, valid: bool
) -> None:
    payload: dict[str, object] = {"payment_policy": policy, "set_by_hash": "m_teacher01"}
    if accounts is not None:
        payload["declared_fund_accounts"] = accounts

    if valid:
        GroupTrustRequest.model_validate(payload)
    else:
        with pytest.raises(ValidationError, match="at least one declared fund account"):
            GroupTrustRequest.model_validate(payload)


@pytest.mark.parametrize("accounts", [[], None], ids=["empty", "omitted"])
def test_the_endpoint_rejects_declared_accounts_only_without_accounts(
    accounts: list[dict[str, str]] | None,
) -> None:
    service = StubService()
    body = {k: v for k, v in BODY.items() if k != "declared_fund_accounts"}
    if accounts is not None:
        body["declared_fund_accounts"] = accounts

    response = _client(service).put(URL, json=body)

    assert response.status_code == 400
    assert response.json()["error"]["code"] == "bad_request"
    assert "at least one declared fund account" in response.json()["error"]["message"]
    assert "input" not in response.json()["error"]
    assert service.calls == []
    for value in (GUILD, "m_teacher01"):
        assert value not in response.text


@pytest.mark.parametrize(
    ("n_anchors", "n_accounts", "status"),
    [(20, 1, 200), (21, 1, 400), (1, 10, 200), (1, 11, 400)],
    ids=["20_anchors", "21_anchors", "10_accounts", "11_accounts"],
)
def test_the_size_limits_accept_the_maximum_and_reject_one_more(
    n_anchors: int, n_accounts: int, status: int
) -> None:
    body = {
        **BODY,
        "anchors": [{"role": "teacher", "member_hash": f"m_{n}"} for n in range(n_anchors)],
        "declared_fund_accounts": [{"bank": "VCB", "account_no": ACCOUNT}] * n_accounts,
    }

    assert _client(StubService()).put(URL, json=body).status_code == status


# --- account validation (real service, no database) --------------------------------------------


@pytest.mark.parametrize(
    ("account", "status", "code"),
    [
        ({"bank": "VCB", "account_no": "12"}, 422, "invalid_recipient"),
        ({"bank": "NoSuchBank", "account_no": ACCOUNT}, 422, "unknown_bank"),
    ],
)
def test_an_unusable_fund_account_is_422_like_transfer_risk(account, status, code) -> None:
    client = _client(_real_service({"bot"}))

    response = client.put(URL, json={**BODY, "declared_fund_accounts": [account]})

    assert response.status_code == status
    assert response.json()["error"]["code"] == code
    assert ACCOUNT not in response.text and "NoSuchBank" not in response.text


@pytest.mark.parametrize(
    ("error", "status"),
    [(ApiError(503, ErrorCode.INTERNAL_ERROR, "down"), 503), (RuntimeError(ACCOUNT), 500)],
)
def test_service_failures_use_the_envelope_and_never_leak(
    error, status, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.DEBUG):
        response = _client(StubService(error)).put(URL, json=BODY)

    assert response.status_code == status
    assert ACCOUNT not in response.text and ACCOUNT not in caplog.text


def test_the_openapi_documents_the_group_trust_endpoint() -> None:
    schema = create_app().openapi()

    operation = schema["paths"]["/v1/groups/{guild_hash}/trust"]["put"]
    assert {"200", "400", "401", "403", "422", "429", "503"} <= set(operation["responses"])
    assert {"GroupTrustRequest", "GroupTrustResponse"} <= set(schema["components"]["schemas"])


def test_the_lazily_built_service_receives_the_configured_writers() -> None:
    settings = Settings(
        database_url="postgresql://u:p@localhost:1/none",
        hmac_key=b"x" * 40,
        api_keys={"bot": KEY, "web": OTHER_KEY},
        group_trust_writers=frozenset({"web"}),
    )
    app = create_app(settings=settings)  # no injected service: deps builds it on first use
    client = TestClient(app, headers={"X-API-Key": KEY})

    assert client.put(URL, json=BODY).status_code == 403  # "bot" is not a writer
    assert app.state.group_trust_service._writers == frozenset({"web"})


# --- against the real database ---------------------------------------------------------------


def test_the_endpoint_saves_and_returns_masked_data_only(
    test_database_url: str, hmac_key: bytes, seeded_db
) -> None:
    settings = Settings(
        database_url=test_database_url,
        hmac_key=hmac_key,
        api_keys={"bot": KEY},
        group_trust_writers=frozenset({"bot"}),
    )
    service = GroupTrustService(make_session_factory(seeded_db), hmac_key, frozenset({"bot"}))
    client = TestClient(
        create_app(settings=settings, group_trust_service=service), headers={"X-API-Key": KEY}
    )

    response = client.put(URL, json=BODY)

    assert response.status_code == 200
    body = response.json()
    assert body["guild_hash"] == GUILD and body["payment_policy"] == "declared_accounts_only"
    assert body["declared_fund_accounts"][0]["account_masked"].endswith("0042")
    assert body["declared_fund_accounts"][0]["recipient_key"].startswith("rk_")
    assert ACCOUNT not in response.text


def test_a_rejected_empty_declared_accounts_only_leaves_the_stored_trust_unchanged(
    test_database_url: str, hmac_key: bytes, clean_db
) -> None:
    settings = Settings(
        database_url=test_database_url,
        hmac_key=hmac_key,
        api_keys={"bot": KEY},
        group_trust_writers=frozenset({"bot"}),
    )
    service = GroupTrustService(make_session_factory(clean_db), hmac_key, frozenset({"bot"}))
    client = TestClient(
        create_app(settings=settings, group_trust_service=service), headers={"X-API-Key": KEY}
    )
    assert client.put(URL, json=BODY).status_code == 200
    with Session(clean_db) as session:
        before = get_group_trust(session, GUILD, include_synthetic=True)

    empty = {k: v for k, v in BODY.items() if k != "declared_fund_accounts"}
    response = client.put(URL, json={**empty, "anchors": []})

    assert response.status_code == 400
    assert response.json()["error"]["code"] == "bad_request"
    with Session(clean_db) as session:
        after = get_group_trust(session, GUILD, include_synthetic=True)
    assert before is not None and after == before
    assert after.payment_policy == "declared_accounts_only" and len(after.anchors) == 1
    assert len(after.fund_account_keys) == 1
