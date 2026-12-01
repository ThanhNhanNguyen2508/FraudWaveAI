"""T-34-A1: loading a dataset handoff from staging (synthetic handoff only; D-073(2))."""

import json
from pathlib import Path

import pytest

from fraudweave.dataset.approval import load_approval, parse_approval
from fraudweave.dataset.handoff import DatasetError, load_handoff, staging_dir_from_env

ACCOUNT = "9990003000001"


def test_loads_a_consistent_handoff(synthetic_handoff: Path) -> None:
    handoff = load_handoff(synthetic_handoff)
    assert len(handoff.records) == 6
    assert len(handoff.orgs) == 4
    assert handoff.records[2].account_number == "0999000300003"  # leading zero kept as text


def test_staging_dir_comes_from_env_only() -> None:
    with pytest.raises(DatasetError, match="FW_DATASET_STAGING"):
        staging_dir_from_env({})
    assert staging_dir_from_env({"FW_DATASET_STAGING": "x"}) == Path("x")


def test_missing_directory_is_an_error_without_the_path(tmp_path: Path) -> None:
    with pytest.raises(DatasetError) as err:
        load_handoff(tmp_path / "secret-place")
    assert "secret-place" not in str(err.value)


def test_tampered_file_fails_the_checksum(synthetic_handoff: Path) -> None:
    (synthetic_handoff / "qr_fixtures" / "S-01.png").write_bytes(b"\x89PNG tampered")
    with pytest.raises(DatasetError, match="SHA-256 mismatch: qr_fixtures/S-01.png"):
        load_handoff(synthetic_handoff)


def test_unlisted_file_is_rejected(synthetic_handoff: Path) -> None:
    (synthetic_handoff / "extra.json").write_text("{}", encoding="utf-8")
    with pytest.raises(DatasetError, match="1 file\\(s\\) not listed in manifest"):
        load_handoff(synthetic_handoff)


def test_manifest_path_cannot_escape_the_handoff(synthetic_handoff: Path) -> None:
    manifest = json.loads((synthetic_handoff / "manifest.json").read_text(encoding="utf-8"))
    manifest["files_sha256"]["../outside.json"] = "0" * 64
    (synthetic_handoff / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(DatasetError, match="escapes"):
        load_handoff(synthetic_handoff)


def test_account_number_as_json_number_is_rejected(
    tmp_path: Path, handoff_content, handoff_writer
) -> None:
    handoff_content["recipient_accounts.json"][0]["account_number"] = int(ACCOUNT)
    root = handoff_writer(tmp_path / "h", handoff_content)
    with pytest.raises(DatasetError) as err:
        load_handoff(root)
    assert "account_number" in str(err.value)
    assert ACCOUNT not in str(err.value)  # schema errors never echo the value


def test_unknown_field_is_rejected(tmp_path: Path, handoff_content, handoff_writer) -> None:
    handoff_content["organizations.json"][0]["trusted"] = True
    with pytest.raises(DatasetError, match="trusted"):
        load_handoff(handoff_writer(tmp_path / "h", handoff_content))


def test_non_utf8_json_is_rejected(tmp_path: Path, handoff_content, handoff_writer) -> None:
    root = handoff_writer(tmp_path / "h", handoff_content)
    (root / "organizations.json").write_bytes('[{"x": "\xe9"}]'.encode("latin-1"))
    manifest = json.loads((root / "manifest.json").read_text(encoding="utf-8"))
    import hashlib

    manifest["files_sha256"]["organizations.json"] = hashlib.sha256(
        (root / "organizations.json").read_bytes()
    ).hexdigest()
    (root / "manifest.json").write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(DatasetError, match="not UTF-8 JSON"):
        load_handoff(root)


def test_repr_never_shows_accounts_or_payloads(synthetic_handoff: Path) -> None:
    handoff = load_handoff(synthetic_handoff)
    text = repr(handoff) + repr(handoff.records)
    assert ACCOUNT not in text
    assert "A000000727" not in text
    assert "example.invalid" not in text  # source URLs stay out of repr too
    assert str(synthetic_handoff) not in text


def test_read_bytes_only_reads_listed_files(synthetic_handoff: Path) -> None:
    handoff = load_handoff(synthetic_handoff)
    assert handoff.read_bytes("qr_fixtures/S-01.png").startswith(b"\x89PNG")
    with pytest.raises(DatasetError):
        handoff.read_bytes("manifest.json")


class TestApproval:
    def test_empty_legacy_template_means_nothing_approved(self, synthetic_handoff: Path) -> None:
        approval = load_approval(load_handoff(synthetic_handoff))
        assert approval.records == ()

    def test_non_empty_legacy_list_is_rejected(self) -> None:
        with pytest.raises(DatasetError, match="legacy"):
            parse_approval({"dataset_version": "v", "approved_record_ids": ["S-01"]})

    def test_records_need_approver_and_date(self) -> None:
        with pytest.raises(DatasetError, match="approval"):
            parse_approval({"dataset_version": "v", "records": [{"record_id": "S-01"}]})

    def test_record_cannot_be_approved_twice(self) -> None:
        with pytest.raises(DatasetError):
            parse_approval(
                {
                    "dataset_version": "v",
                    "approved_by": "TV3",
                    "approved_at": "2026-11-30",
                    "records": [{"record_id": "S-01"}, {"record_id": "S-01"}],
                }
            )

    def test_new_format_parses(self) -> None:
        approval = parse_approval(
            {
                "dataset_version": "v",
                "approved_by": "TV3",
                "approved_at": "2026-11-30",
                "records": [{"record_id": "S-03", "source_exception_accepted": True}],
            }
        )
        assert approval.record_ids == {"S-03"}
        assert approval.approved_at.isoformat() == "2026-11-30"

    def test_version_must_match_the_handoff(self, synthetic_handoff: Path) -> None:
        with pytest.raises(DatasetError, match="different dataset version"):
            load_approval(load_handoff(synthetic_handoff), {"dataset_version": "other"})


def test_unlisted_file_name_is_not_printed(synthetic_handoff: Path) -> None:
    (synthetic_handoff / "9990003000001.png").write_bytes(b"x")
    with pytest.raises(DatasetError) as err:
        load_handoff(synthetic_handoff)
    assert "9990003000001" not in str(err.value)


@pytest.mark.parametrize(
    ("field", "value"),
    [("record_count", "6"), ("status", "approved_registry"), ("approved_count", 1.0)],
)
def test_manifest_fields_are_strict(synthetic_handoff: Path, field: str, value: object) -> None:
    path = synthetic_handoff / "manifest.json"
    manifest = json.loads(path.read_text(encoding="utf-8"))
    manifest[field] = value
    path.write_text(json.dumps(manifest), encoding="utf-8")
    with pytest.raises(DatasetError, match=field):
        load_handoff(synthetic_handoff)


def test_approval_cannot_mix_formats() -> None:
    with pytest.raises(DatasetError, match="mixes"):
        parse_approval({"dataset_version": "v", "approved_record_ids": [], "records": []})


def test_approval_date_cannot_be_in_the_future() -> None:
    with pytest.raises(DatasetError, match="approval"):
        parse_approval(
            {
                "dataset_version": "v",
                "approved_by": "TV3",
                "approved_at": "2999-01-01",
                "records": [{"record_id": "S-01"}],
            }
        )
