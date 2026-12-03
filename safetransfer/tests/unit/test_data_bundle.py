"""T-35a: the encrypted deployment bundle. Synthetic content only, no database."""

import json
import zipfile
from pathlib import Path

import pytest

from fraudweave.dataset import bundle

PASSPHRASE = "synthetic-test-passphrase-0001"
FILES = {
    "t34/handoff/recipient_accounts.json": b'[{"account_number": "9991000000001"}]',
    "t43/staging/qr/one.png": b"\x89PNG synthetic",
}


@pytest.fixture(scope="module")
def payload() -> bytes:
    return bundle.seal(FILES, PASSPHRASE)


def _write(path: Path, payload: bytes) -> Path:
    bundle.write_bundle(path, "readme", {"format_version": 1}, payload)
    return path


def test_round_trip_returns_every_file_byte_for_byte(payload: bytes) -> None:
    assert bundle.open_payload(payload, PASSPHRASE) == FILES
    assert b"9991000000001" not in payload and b"recipient_accounts" not in payload


def test_each_seal_uses_a_new_salt_and_nonce(payload: bytes) -> None:
    other = bundle.seal(FILES, PASSPHRASE)
    first, second = (json.loads(p.split(b"\n")[1]) for p in (payload, other))

    assert first["salt"] != second["salt"] and first["nonce"] != second["nonce"]


def test_a_wrong_passphrase_is_rejected(payload: bytes) -> None:
    with pytest.raises(bundle.BundleError, match="wrong passphrase"):
        bundle.open_payload(payload, "synthetic-test-passphrase-0002")


@pytest.mark.parametrize("position", [-1, -40, len(bundle.MAGIC) + 200])
def test_a_modified_byte_is_rejected(payload: bytes, position: int) -> None:
    damaged = bytearray(payload)
    damaged[position] ^= 1

    with pytest.raises(bundle.BundleError):
        bundle.open_payload(bytes(damaged), PASSPHRASE)


@pytest.mark.parametrize(
    ("field", "value"),
    [("version", 2), ("n", 2**4), ("kdf", "pbkdf2"), ("nonce", "00" * 12), ("salt", "11" * 16)],
)
def test_modified_header_metadata_is_rejected(payload: bytes, field: str, value: object) -> None:
    magic, header, rest = payload.split(b"\n", 2)
    changed = {**json.loads(header), field: value}
    damaged = b"\n".join([magic, json.dumps(changed, sort_keys=True).encode(), rest])

    with pytest.raises(bundle.BundleError):
        bundle.open_payload(damaged, PASSPHRASE)


@pytest.mark.parametrize("blob", [b"", b"PK\x03\x04", bundle.MAGIC + b"not json\nxx"])
def test_something_that_is_not_a_payload_is_rejected(blob: bytes) -> None:
    with pytest.raises(bundle.BundleError):
        bundle.open_payload(blob, PASSPHRASE)


@pytest.mark.parametrize(
    "name",
    ["../evil", "t34/../../evil", "/etc/passwd", "t34/a\\b", "C:/x", "t34//x", "other/x", "t34/."],
)
def test_unsafe_paths_cannot_be_sealed_or_extracted(name: str, tmp_path: Path) -> None:
    assert not bundle.safe_member_name(name)
    with pytest.raises(bundle.BundleError):
        bundle.seal({name: b"x"}, PASSPHRASE)
    with pytest.raises(bundle.BundleError):
        bundle.extract({name: b"x"}, tmp_path / "out")


def test_an_authentic_payload_with_an_unsafe_entry_is_still_refused(monkeypatch) -> None:
    monkeypatch.setattr(bundle, "safe_member_name", lambda name: True)
    crafted = bundle.seal({"../evil": b"x"}, PASSPHRASE)
    monkeypatch.undo()

    with pytest.raises(bundle.BundleError, match="unsafe"):
        bundle.open_payload(crafted, PASSPHRASE)


def test_a_short_passphrase_is_refused_and_never_echoed() -> None:
    with pytest.raises(bundle.BundleError) as error:
        bundle.seal(FILES, "short-secret")

    assert "short-secret" not in str(error.value)


def test_the_archive_holds_exactly_three_entries_and_checks_the_payload(
    tmp_path: Path, payload: bytes
) -> None:
    path = _write(tmp_path / "b.zip", payload)
    with zipfile.ZipFile(path) as archive:
        assert sorted(archive.namelist()) == sorted(bundle.OUTER_NAMES)
    manifest, read_back = bundle.read_bundle(path)
    assert read_back == payload and manifest["payload_sha256"] == bundle.sha256_hex(payload)


@pytest.mark.parametrize("change", ["extra", "missing", "payload"])
def test_a_changed_archive_is_refused(tmp_path: Path, payload: bytes, change: str) -> None:
    path = _write(tmp_path / "b.zip", payload)
    with zipfile.ZipFile(path) as archive:
        entries = {name: archive.read(name) for name in archive.namelist()}
    if change == "extra":
        entries["plain.txt"] = b"x"
    elif change == "missing":
        del entries[bundle.README_NAME]
    else:
        entries[bundle.PAYLOAD_NAME] = payload + b"x"
    with zipfile.ZipFile(path, "w") as archive:
        for name, data in entries.items():
            archive.writestr(name, data)

    with pytest.raises(bundle.BundleError):
        bundle.read_bundle(path)
