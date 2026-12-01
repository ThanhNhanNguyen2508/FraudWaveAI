"""Identity fixture IH01 (contracts/fixtures/identity/): Discord identity hash vectors (T-37, K01).

TV1/TV2 run the same file in their CI. The expected values are recomputed here with the standard
library from the documented formula, without calling `fraudweave.common.identity`, so a bug in the
shared code cannot agree with itself.
"""

import hashlib
import hmac
import json
import re
from pathlib import Path

import pytest

from fraudweave.common import identity

FIXTURE = (
    Path(__file__).resolve().parents[2]
    / "contracts"
    / "fixtures"
    / "identity"
    / "ih01_identity_vectors.json"
)
CASE = json.loads(FIXTURE.read_text(encoding="utf-8"))
KEYS = {
    "hmac_key": CASE["hmac_key"].encode("utf-8"),
    "other_hmac_key": CASE["other_hmac_key"].encode("utf-8"),
}
KEY = KEYS["hmac_key"]
CANONICAL_RE = re.compile(r"[1-9][0-9]{0,19}")
UINT64_MAX = 2**64 - 1


def reference(domain: str, ids: list[str], key: bytes = KEY) -> str:
    """Documented formula: hex(HMAC_SHA256(key, 'fw-id:v1:<domain>:<id>:<id>'))[:32]."""
    msg = "fw-id:v1:" + domain + ":" + ":".join(ids)
    return hmac.new(key, msg.encode("ascii"), hashlib.sha256).hexdigest()[:32]


REFERENCE_FORMS = {
    "guild_hash": lambda v: "g_" + reference("guild", [v["guild_id"]]),
    "member_hash": lambda v: "m_" + reference("member", [v["guild_id"], v["user_id"]]),
    "reporter_hash": lambda v: "r_" + reference("reporter", [v["user_id"]]),
    "channel_hash": lambda v: "c_" + reference("channel", [v["guild_id"], v["channel_id"]]),
}

# Original IH01 vectors, pinned so an accidental edit of an old vector fails (T-37b, D-095).
PINNED_ORIGINAL = {
    ("guild_hash", ("1",)): "g_7f1f3c1c524d6196e692d3692bc039c8",
    ("guild_hash", ("111111111111111111",)): "g_4deaad26bf9a8039fa40fc48d7a4fd7c",
    ("guild_hash", ("18446744073709551615",)): "g_0f1d77cd00caa1b35d3c3fc3d95e4595",
    ("member_hash", ("1", "1")): "m_0bc98830760bcd949037d3da835e3bf1",
    ("member_hash", ("111111111111111111", "222222222222222222")): (
        "m_6928c815ed1d4f1168c692fe438ab66e"
    ),
    ("member_hash", ("18446744073709551615", "18446744073709551615")): (
        "m_efd3148ec61af18890ad6abdeb5859be"
    ),
    ("member_hash", ("333333333333333333", "111111111111111111")): (
        "m_c05544392cfc1c0857821f0636e89586"
    ),
    ("reporter_hash", ("1",)): "r_065a22a9062f06ab86c0cba245e97408",
    ("reporter_hash", ("222222222222222222",)): "r_5a2d20c5b76a87268698a006e056506e",
    ("reporter_hash", ("18446744073709551615",)): "r_b2000047e634b6625d992eed68d60321",
}


def run(call: dict) -> str:
    key = KEYS[call.get("key", "hmac_key")]
    fn = call["fn"]
    if fn == "guild_hash":
        return identity.guild_hash(call["guild_id"], key)
    if fn == "member_hash":
        return identity.member_hash(call["guild_id"], call["user_id"], key)
    if fn == "reporter_hash":
        return identity.reporter_hash(call["user_id"], key)
    if fn == "channel_hash":
        return identity.channel_hash(call["guild_id"], call["channel_id"], key)
    raise AssertionError(f"unknown fixture function: {fn}")


ALL_VECTORS = [(fn, v) for fn, vs in CASE["vectors"].items() for v in vs]


def test_fixture_is_synthetic_and_named_ih01() -> None:
    assert CASE["id"] == "IH01"
    assert CASE["synthetic"] is True
    assert FIXTURE.name.startswith("ih01_")
    assert len(CASE["hmac_key"]) >= identity.MIN_IDENTITY_KEY_LENGTH
    assert len(CASE["other_hmac_key"]) >= identity.MIN_IDENTITY_KEY_LENGTH
    assert CASE["hmac_key"] != CASE["other_hmac_key"]


def test_every_function_has_at_least_three_vectors_with_the_boundary_ids() -> None:
    for fn in ("guild_hash", "member_hash", "reporter_hash", "channel_hash"):
        vectors = CASE["vectors"][fn]
        assert len(vectors) >= 3
        ids = {i for v in vectors for k, i in v.items() if k.endswith("_id")}
        assert "1" in ids
        assert str(UINT64_MAX) in ids


@pytest.mark.parametrize(("fn", "vector"), ALL_VECTORS)
def test_expected_matches_the_independent_recomputation(fn: str, vector: dict) -> None:
    assert vector["expected"] == REFERENCE_FORMS[fn](vector)


@pytest.mark.parametrize(("fn", "vector"), ALL_VECTORS)
def test_identity_module_matches_the_fixture(fn: str, vector: dict) -> None:
    assert run({"fn": fn, **vector}) == vector["expected"]


def test_fixture_ids_are_canonical() -> None:
    items = [v for _fn, v in ALL_VECTORS]
    for group in ("must_equal", "must_differ"):
        items += [call for item in CASE[group] for call in item["calls"]]
    for item in items:
        for key, value in item.items():
            if key.endswith("_id"):
                assert CANONICAL_RE.fullmatch(value)
                assert int(value) <= UINT64_MAX


@pytest.mark.parametrize("item", CASE["must_equal"], ids=lambda i: i["id"])
def test_must_equal(item: dict) -> None:
    results = {run(call) for call in item["calls"]}

    assert len(item["calls"]) >= 2
    assert len(results) == 1


@pytest.mark.parametrize("item", CASE["must_differ"], ids=lambda i: i["id"])
def test_must_differ(item: dict) -> None:
    results = [run(call) for call in item["calls"]]
    if item.get("compare") == "digest":
        results = [r.split("_", 1)[1] for r in results]

    assert len(set(results)) == len(results)


@pytest.mark.parametrize("bad", CASE["invalid_ids"])
def test_invalid_ids_are_rejected_by_every_function(bad: str) -> None:
    with pytest.raises(identity.InvalidDiscordIdError):
        identity.guild_hash(bad, KEY)
    with pytest.raises(identity.InvalidDiscordIdError):
        identity.member_hash("1", bad, KEY)
    with pytest.raises(identity.InvalidDiscordIdError):
        identity.member_hash(bad, "1", KEY)
    with pytest.raises(identity.InvalidDiscordIdError):
        identity.reporter_hash(bad, KEY)
    with pytest.raises(identity.InvalidDiscordIdError):
        identity.channel_hash(bad, "1", KEY)
    with pytest.raises(identity.InvalidDiscordIdError):
        identity.channel_hash("1", bad, KEY)


def test_original_vectors_are_pinned_to_their_exact_values() -> None:
    found = {}
    for fn in ("guild_hash", "member_hash", "reporter_hash"):
        for v in CASE["vectors"][fn]:
            ids = tuple(v[k] for k in ("guild_id", "user_id") if k in v)
            found[(fn, ids)] = v["expected"]

    assert found == PINNED_ORIGINAL
    for (fn, ids), expected in PINNED_ORIGINAL.items():
        assert getattr(identity, fn)(*ids, KEY) == expected


def test_function_set_is_exact_and_sender_hash_does_not_exist() -> None:
    expected = {"guild_hash", "member_hash", "reporter_hash", "channel_hash"}
    used = {
        call["fn"]
        for group in ("must_equal", "must_differ")
        for item in CASE[group]
        for call in item["calls"]
    }

    assert set(CASE["vectors"]) == expected
    assert used <= expected
    assert not hasattr(identity, "sender_hash")
