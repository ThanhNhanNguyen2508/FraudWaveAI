"""Discord identity hashes (T-37, D-078, D-084): determinism, scopes, canonical IDs, privacy."""

import ast
import importlib.util
import inspect
import json
import logging
import re
import shutil
import sys
from datetime import UTC, datetime
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from fraudweave.api.main import create_app
from fraudweave.common import hashing, identity
from fraudweave.common.contracts import (
    GUILD_HASH_PATTERN,
    MEMBER_HASH_PATTERN,
    EvidenceCreateRequest,
    GroupTrustRequest,
    GroupTrustResponse,
)
from fraudweave.config import Settings
from fraudweave.evidence.ingestion import REPORTER_HASH_RE

ROOT = Path(__file__).resolve().parents[2]
IH01 = json.loads(
    (ROOT / "contracts/fixtures/identity/ih01_identity_vectors.json").read_text(encoding="utf-8")
)
N01 = json.loads(
    (ROOT / "contracts/fixtures/normalize/n01_same_recipient_six_ways.json").read_text(
        encoding="utf-8"
    )
)
KEY = IH01["hmac_key"].encode("utf-8")
OTHER_KEY = IH01["other_hmac_key"].encode("utf-8")
A, B = "111111111111111111", "222222222222222222"
CH = "444444444444444444"
MAX_ID = "18446744073709551615"
FORMAT_RE = re.compile(r"[gmrc]_[0-9a-f]{32}")
ENV = {identity.IDENTITY_KEY_ENV: IH01["hmac_key"]}


# 1. determinism


def test_the_same_input_gives_the_same_hash() -> None:
    assert identity.member_hash(A, B, KEY) == identity.member_hash(A, B, KEY)
    assert identity.guild_hash(A, KEY) == identity.guild_hash(A, KEY)
    assert identity.reporter_hash(B, KEY) == identity.reporter_hash(B, KEY)
    assert identity.channel_hash(A, CH, KEY) == identity.channel_hash(A, CH, KEY)


# 2. stable across restarts


def test_the_key_read_twice_from_the_same_environ_gives_the_same_output() -> None:
    first = identity.identity_key_from_env(ENV)
    second = identity.identity_key_from_env(dict(ENV))

    assert first == second == KEY
    assert identity.member_hash(A, B, first) == identity.member_hash(A, B, second)


def test_the_key_is_read_from_the_process_environment_by_default(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    monkeypatch.setenv(identity.IDENTITY_KEY_ENV, IH01["hmac_key"])

    assert identity.identity_key_from_env() == KEY


# 3. guild isolation of member_hash


def test_member_hash_is_isolated_per_guild() -> None:
    assert identity.member_hash(A, B, KEY) != identity.member_hash(B, B, KEY)


def test_channel_hash_is_isolated_per_guild_and_order_matters() -> None:
    assert identity.channel_hash(A, CH, KEY) != identity.channel_hash(B, CH, KEY)
    assert identity.channel_hash(A, B, KEY) != identity.channel_hash(B, A, KEY)


# 4. reporter_hash is shared across guilds


def test_reporter_hash_takes_no_guild_and_matches_the_vectors() -> None:
    for vector in IH01["vectors"]["reporter_hash"]:
        assert identity.reporter_hash(vector["user_id"], KEY) == vector["expected"]
    assert list(inspect.signature(identity.reporter_hash).parameters) == ["user_id", "key"]


# 5. domain separation


def test_domains_and_argument_order_are_separated() -> None:
    assert identity.guild_hash(A, KEY)[2:] != identity.reporter_hash(A, KEY)[2:]
    assert identity.member_hash(A, B, KEY) != identity.member_hash(B, A, KEY)
    assert identity.member_hash(A, B, KEY)[2:] != identity.guild_hash(A, KEY)[2:]
    assert identity.member_hash(A, B, KEY) != identity.member_hash(A, B, OTHER_KEY)


def test_channel_hash_is_domain_separated_from_the_other_hashes() -> None:
    channel = identity.channel_hash(A, B, KEY)[2:]

    assert channel != identity.member_hash(A, B, KEY)[2:]
    assert channel != identity.guild_hash(A, KEY)[2:]
    assert channel != identity.reporter_hash(B, KEY)[2:]
    assert identity.channel_hash(A, A, KEY)[2:] != identity.guild_hash(A, KEY)[2:]
    assert identity.channel_hash(A, B, KEY) != identity.channel_hash(A, B, OTHER_KEY)


# 6. canonical IDs


def test_int_and_str_give_the_same_result() -> None:
    assert identity.guild_hash(123, KEY) == identity.guild_hash("123", KEY)
    assert identity.member_hash(1, int(MAX_ID), KEY) == identity.member_hash("1", MAX_ID, KEY)
    assert identity.reporter_hash(int(A), KEY) == identity.reporter_hash(A, KEY)
    assert identity.channel_hash(int(A), int(CH), KEY) == identity.channel_hash(A, CH, KEY)
    assert identity.channel_hash(1, int(MAX_ID), KEY) == identity.channel_hash("1", MAX_ID, KEY)


@pytest.mark.parametrize("bad", IH01["invalid_ids"])
def test_invalid_channel_id_strings_raise_in_both_positions(bad: str) -> None:
    with pytest.raises(identity.InvalidDiscordIdError):
        identity.channel_hash(bad, A, KEY)
    with pytest.raises(identity.InvalidDiscordIdError):
        identity.channel_hash(A, bad, KEY)


@pytest.mark.parametrize("bad", [True, False, 1.0, None, 0, -5, 2**64, b"12"])
def test_invalid_channel_id_types_raise_in_both_positions(bad: object) -> None:
    with pytest.raises(identity.InvalidDiscordIdError):
        identity.channel_hash(bad, A, KEY)  # type: ignore[arg-type]
    with pytest.raises(identity.InvalidDiscordIdError):
        identity.channel_hash(A, bad, KEY)  # type: ignore[arg-type]


@pytest.mark.parametrize("bad", IH01["invalid_ids"])
def test_invalid_id_strings_raise(bad: str) -> None:
    with pytest.raises(identity.InvalidDiscordIdError):
        identity.reporter_hash(bad, KEY)


@pytest.mark.parametrize(
    "bad", [True, False, 1.0, None, 0, -5, 2**64, pytest.param(10**5000, id="huge-int"), b"12", [1]]
)
def test_invalid_id_types_and_values_raise(bad: object) -> None:
    with pytest.raises(identity.InvalidDiscordIdError):
        identity.guild_hash(bad, KEY)  # type: ignore[arg-type]


def test_the_largest_snowflake_is_accepted() -> None:
    assert FORMAT_RE.fullmatch(identity.guild_hash(MAX_ID, KEY))


# 7. key rules


@pytest.mark.parametrize(
    "environ",
    [
        {},
        {identity.IDENTITY_KEY_ENV: ""},
        {identity.IDENTITY_KEY_ENV: "short"},
        {identity.IDENTITY_KEY_ENV: " " * 40},
        {identity.IDENTITY_KEY_ENV: " " + "k" * 31 + " "},
    ],
)
def test_a_missing_short_or_blank_key_raises(environ: dict[str, str]) -> None:
    with pytest.raises(identity.InvalidIdentityKeyError):
        identity.identity_key_from_env(environ)


def test_surrounding_whitespace_is_stripped() -> None:
    padded = {identity.IDENTITY_KEY_ENV: f"\n{IH01['hmac_key']}  \n"}

    assert identity.identity_key_from_env(padded) == KEY


def test_the_key_is_used_as_is_and_not_hex_decoded() -> None:
    hex_like = "ab" * 32

    assert (
        identity.identity_key_from_env({identity.IDENTITY_KEY_ENV: hex_like}) == hex_like.encode()
    )


def test_fw_hmac_key_is_not_read_and_not_needed() -> None:
    assert identity.IDENTITY_KEY_ENV != hashing.HMAC_KEY_ENV
    assert identity.identity_key_from_env(ENV) == KEY
    with pytest.raises(identity.InvalidIdentityKeyError):
        identity.identity_key_from_env({hashing.HMAC_KEY_ENV: "z" * 64})


def test_the_error_text_never_contains_the_key_value() -> None:
    secret = "secret-but-too-short"

    with pytest.raises(identity.InvalidIdentityKeyError) as caught:
        identity.identity_key_from_env({identity.IDENTITY_KEY_ENV: secret})

    assert secret not in str(caught.value)
    assert secret not in repr(caught.value)


def test_an_empty_key_passed_to_a_function_raises() -> None:
    with pytest.raises(identity.InvalidIdentityKeyError):
        identity.guild_hash("1", b"")
    with pytest.raises(identity.InvalidIdentityKeyError):
        identity.member_hash("1", "2", b"")
    with pytest.raises(identity.InvalidIdentityKeyError):
        identity.reporter_hash("1", b"")
    with pytest.raises(identity.InvalidIdentityKeyError):
        identity.channel_hash("1", "2", b"")


def test_the_minimum_key_length_matches_the_recipient_key_rule() -> None:
    assert identity.MIN_IDENTITY_KEY_LENGTH == hashing.MIN_HMAC_KEY_LENGTH == 32


# 8. privacy


def test_nothing_is_logged_on_success_or_failure(caplog: pytest.LogCaptureFixture) -> None:
    caplog.set_level(logging.DEBUG)

    identity.guild_hash(A, KEY)
    identity.member_hash(A, B, KEY)
    identity.reporter_hash(B, KEY)
    identity.channel_hash(A, CH, KEY)
    identity.identity_key_from_env(ENV)
    for failing in (
        lambda: identity.guild_hash("0", KEY),
        lambda: identity.reporter_hash(A, b""),
        lambda: identity.channel_hash(A, "0", KEY),
        lambda: identity.identity_key_from_env({}),
    ):
        with pytest.raises(ValueError):
            failing()

    assert caplog.records == []


@pytest.mark.parametrize("bad", ["0", "012", "123456789012345678901", " 12", "-777777"])
def test_exceptions_never_contain_the_raw_id(bad: str) -> None:
    with pytest.raises(identity.InvalidDiscordIdError) as caught:
        identity.member_hash(bad, B, KEY)

    for text in (str(caught.value), repr(caught.value), str(caught.value.args)):
        assert bad.strip() not in text


@pytest.mark.parametrize("bad", ["0", "012", "123456789012345678901", " 12", "-777777"])
def test_channel_hash_exceptions_never_contain_the_raw_id(bad: str) -> None:
    for call in (
        lambda: identity.channel_hash(bad, A, KEY),
        lambda: identity.channel_hash(A, bad, KEY),
    ):
        with pytest.raises(identity.InvalidDiscordIdError) as caught:
            call()
        for text in (str(caught.value), repr(caught.value), str(caught.value.args)):
            assert bad.strip() not in text


def test_an_exception_for_an_int_id_does_not_contain_it_either() -> None:
    with pytest.raises(identity.InvalidDiscordIdError) as caught:
        identity.guild_hash(-987654321, KEY)

    assert "987654321" not in str(caught.value) + repr(caught.value)


# 9. format


def test_every_output_is_34_characters_with_its_prefix() -> None:
    for value, prefix in (
        (identity.guild_hash(A, KEY), "g_"),
        (identity.member_hash(A, B, KEY), "m_"),
        (identity.reporter_hash(B, KEY), "r_"),
        (identity.channel_hash(A, CH, KEY), "c_"),
    ):
        assert FORMAT_RE.fullmatch(value)
        assert len(value) == 34
        assert value.startswith(prefix)


# 10. validator compatibility


def test_outputs_fit_the_existing_validators() -> None:
    g = identity.guild_hash(A, KEY)
    m = identity.member_hash(A, B, KEY)
    r = identity.reporter_hash(B, KEY)

    assert re.fullmatch(GUILD_HASH_PATTERN, g)
    assert re.fullmatch(MEMBER_HASH_PATTERN, m)
    assert REPORTER_HASH_RE.fullmatch(r)
    GroupTrustRequest.model_validate(
        {
            "anchors": [{"role": "teacher", "member_hash": m}],
            "declared_fund_accounts": [],
            "payment_policy": "none",
            "set_by_hash": m,
        }
    )
    EvidenceCreateRequest.model_validate(
        {
            "indicator_input": {"recipient": {"bank": "VCB", "account_no": "9990000000042"}},
            "scam_type": "impersonation_org",
            "source": "user_report",
            "reporter_hash": r,
        }
    )


# 11. endpoint compatibility (no database)


class StubGroupService:
    def __init__(self) -> None:
        self.guild_hashes: list[str] = []

    def put(
        self, guild_hash: str, request: GroupTrustRequest, request_id: str, client: str
    ) -> GroupTrustResponse:
        self.guild_hashes.append(guild_hash)
        return GroupTrustResponse(
            guild_hash=guild_hash,
            payment_policy=request.payment_policy,
            anchors=[],
            declared_fund_accounts=[],
            updated_at=datetime(2026, 12, 1, tzinfo=UTC),
        )


def test_the_trust_endpoint_accepts_a_generated_guild_hash_and_member_hash() -> None:
    service = StubGroupService()
    settings = Settings(
        database_url="postgresql://u:p@localhost:1/none",
        hmac_key=b"x" * 40,
        api_keys={"bot": "test-only-api-key-0123456789"},
    )
    client = TestClient(
        create_app(settings=settings, group_trust_service=service),
        headers={"X-API-Key": "test-only-api-key-0123456789"},
    )
    guild = identity.guild_hash(A, KEY)
    member = identity.member_hash(A, B, KEY)

    response = client.put(
        f"/v1/groups/{guild}/trust",
        json={
            "anchors": [{"role": "teacher", "member_hash": member}],
            "declared_fund_accounts": [],
            "payment_policy": "none",
            "set_by_hash": member,
        },
    )

    assert response.status_code == 200, response.text
    assert service.guild_hashes == [guild]


# 12. no regression of recipient_key


def test_recipient_key_of_fixture_n01_is_unchanged() -> None:
    key = N01["hmac_key"].encode("utf-8")
    expected = N01["expected"]

    assert (
        hashing.recipient_key(expected["bank_bin"], N01["normalized_account_no"], key)
        == (expected["recipient_key"])
    )
    assert hashing.hmac_key_from_env({hashing.HMAC_KEY_ENV: "k" * 40}) == b"k" * 40


# 13. standalone file (D-084)

IDENTITY_FILE = Path(identity.__file__)


def test_identity_py_imports_only_the_standard_library() -> None:
    tree = ast.parse(IDENTITY_FILE.read_text(encoding="utf-8"))
    modules: list[str] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Import):
            modules += [alias.name for alias in node.names]
        elif isinstance(node, ast.ImportFrom):
            assert node.level == 0, "relative imports are not standalone"
            modules.append(node.module or "")

    assert modules
    for name in modules:
        top = name.split(".")[0]
        assert top in sys.stdlib_module_names, name
        assert top != "fraudweave"


def test_a_lone_copy_of_identity_py_reproduces_the_ih01_vectors(tmp_path: Path) -> None:
    copy = tmp_path / "identity_copy.py"
    shutil.copyfile(IDENTITY_FILE, copy)
    spec = importlib.util.spec_from_file_location("identity_copy", copy)
    assert spec is not None
    assert spec.loader is not None
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)

    for v in IH01["vectors"]["guild_hash"]:
        assert module.guild_hash(v["guild_id"], KEY) == v["expected"]
    for v in IH01["vectors"]["member_hash"]:
        assert module.member_hash(v["guild_id"], v["user_id"], KEY) == v["expected"]
    for v in IH01["vectors"]["reporter_hash"]:
        assert module.reporter_hash(v["user_id"], KEY) == v["expected"]
    for v in IH01["vectors"]["channel_hash"]:
        assert module.channel_hash(v["guild_id"], v["channel_id"], KEY) == v["expected"]


# 14. channel_hash and sender_hash (T-37b, D-095)


def test_channel_hash_signature_and_vectors() -> None:
    assert list(inspect.signature(identity.channel_hash).parameters) == [
        "guild_id",
        "channel_id",
        "key",
    ]
    for v in IH01["vectors"]["channel_hash"]:
        assert identity.channel_hash(v["guild_id"], v["channel_id"], KEY) == v["expected"]


def test_sender_hash_is_not_a_function_it_is_the_member_hash_value() -> None:
    assert not hasattr(identity, "sender_hash")
    assert identity.member_hash(A, B, KEY).startswith("m_")


def test_existing_outputs_are_unchanged_by_channel_hash() -> None:
    assert identity.guild_hash("1", KEY) == "g_7f1f3c1c524d6196e692d3692bc039c8"
    assert identity.member_hash("1", "1", KEY) == "m_0bc98830760bcd949037d3da835e3bf1"
    assert identity.reporter_hash("1", KEY) == "r_065a22a9062f06ab86c0cba245e97408"
