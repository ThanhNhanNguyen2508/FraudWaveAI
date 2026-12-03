from __future__ import annotations

import json
from pathlib import Path

import pytest

from fraudweave_tv2 import identity_hashes
from fraudweave_tv2.identity import HmacIdentityProvider

FIXTURE_PATH = (
    Path(__file__).parents[1] / "contracts" / "fixtures" / "identity" / "ih01_identity_vectors.json"
)


def _arguments(function: str, vector: dict[str, str]) -> list[str]:
    if function == "guild_hash":
        return [vector["guild_id"]]
    if function == "member_hash":
        return [vector["guild_id"], vector["user_id"]]
    if function == "reporter_hash":
        return [vector["user_id"]]
    if function == "channel_hash":
        return [vector["guild_id"], vector["channel_id"]]
    raise AssertionError(f"Unknown identity function: {function}")


def _call(vector: dict[str, str], fixture: dict[str, object]) -> str:
    function = vector["fn"]
    key_name = vector.get("key", "hmac_key")
    key = str(fixture[key_name]).encode("utf-8")
    return getattr(identity_hashes, function)(*_arguments(function, vector), key)


def test_ih01_expected_vectors_and_relations() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    key = fixture["hmac_key"].encode("utf-8")

    for function, vectors in fixture["vectors"].items():
        for vector in vectors:
            assert (
                getattr(identity_hashes, function)(*_arguments(function, vector), key)
                == vector["expected"]
            )

    for relation in fixture["must_equal"]:
        results = [_call(call, fixture) for call in relation["calls"]]
        assert results[0] == results[1]

    for relation in fixture["must_differ"]:
        results = [_call(call, fixture) for call in relation["calls"]]
        if relation.get("compare") == "digest":
            results = [result.split("_", maxsplit=1)[1] for result in results]
        assert results[0] != results[1]


def test_ih01_invalid_ids_are_rejected() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    key = fixture["hmac_key"].encode("utf-8")

    for invalid_id in fixture["invalid_ids"]:
        with pytest.raises(identity_hashes.InvalidDiscordIdError):
            identity_hashes.guild_hash(invalid_id, key)


def test_identity_provider_uses_per_guild_member_hash_as_sender_hash() -> None:
    fixture = json.loads(FIXTURE_PATH.read_text(encoding="utf-8"))
    provider = HmacIdentityProvider(fixture["hmac_key"].encode("utf-8"))
    message_identity = provider.for_message(1, 1, 1)

    assert message_identity.guild_hash == identity_hashes.guild_hash(
        1, fixture["hmac_key"].encode()
    )
    assert message_identity.channel_hash == identity_hashes.channel_hash(
        1, 1, fixture["hmac_key"].encode()
    )
    assert message_identity.sender_hash == identity_hashes.member_hash(
        1, 1, fixture["hmac_key"].encode()
    )
    assert not message_identity.is_anchor
