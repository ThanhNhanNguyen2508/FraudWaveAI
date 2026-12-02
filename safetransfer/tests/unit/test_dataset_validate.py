"""T-34-A1: validating a handoff with the product modules (synthetic data only; D-073)."""

import json
from pathlib import Path

import pytest

from fraudweave.dataset.approval import parse_approval
from fraudweave.dataset.handoff import load_handoff
from fraudweave.dataset.validate import approval_issues, approval_warnings, validate_handoff

SEED = [("evn_demo", "EVN-demo", ["EVN demo", "Dien luc demo"])]


@pytest.fixture
def report(synthetic_handoff: Path, hmac_key: bytes):
    return validate_handoff(load_handoff(synthetic_handoff), hmac_key, SEED)


def _check(report, record_id: str):
    return next(c for c in report.checks if c.record_id == record_id)


def test_counts_keep_curation_and_technical_outcomes_apart(report) -> None:
    assert report.ok, report.issues
    counts = report.counts()
    assert counts["records"] == 6
    assert (counts["standard"], counts["restricted"], counts["excluded"]) == (3, 2, 1)
    assert counts["unsupported_bin"] == 1  # S-04 (standard): not additive with curation
    assert counts["invalid_account"] == 1  # S-05 (restricted)
    assert counts["eligible"] == 3  # S-01, S-02 (restricted), S-03
    assert counts["eligible_needing_source_exception"] == 1  # S-03 mirror
    assert counts["qr_image_mismatch"] == 0
    assert counts["qr_key_parity"] == 4  # every record the product can parse


def test_eligible_record_passes_every_check(report) -> None:
    check = _check(report, "S-01")
    assert check.eligible and check.technical_ok and check.qr_parse == "ok" and check.key_parity


def test_valid_restricted_record_is_eligible_for_review(report) -> None:
    # D-073(5) corrected: identity is checked, not campaign scope; the class stays as metadata.
    check = _check(report, "S-02")
    assert check.curation_class == "restricted_campaign"
    assert check.technical_ok and check.eligible


def test_excluded_record_is_never_eligible_even_if_valid(report) -> None:
    check = _check(report, "S-06")
    assert check.technical_ok
    assert not check.reviewable and not check.eligible


def test_unsupported_bin_is_reported_not_mapped(report) -> None:
    check = _check(report, "S-04")
    assert not check.bin_supported
    assert check.qr_parse == "unknown_bank"
    assert check.qr_image_matches_payload  # the image is still decoded and compared
    assert not check.eligible


def test_four_digit_account_is_invalid_on_both_paths(report) -> None:
    check = _check(report, "S-05")
    assert not check.account_format_ok
    assert check.qr_parse == "invalid_recipient"
    assert not check.key_parity


def test_leading_zero_account_keeps_parity(report) -> None:
    assert _check(report, "S-03").key_parity


def test_no_closed_world_warning_when_every_known_account_is_eligible(report) -> None:
    assert report.warnings == ()


def test_mixed_org_warns_about_closed_world_false_red(
    tmp_path, handoff_content, handoff_writer, hmac_key
) -> None:
    handoff_content["recipient_accounts.json"][1]["curation_class"] = "excluded_known_campaign_end"
    handoff_content["recipient_accounts.json"][1]["approval_status"] = "excluded"
    report = _validate(tmp_path, handoff_content, handoff_writer, hmac_key)
    assert any("org_a" in w and "S-02" in w for w in report.warnings)
    assert not any("org_b" in w for w in report.warnings)


def test_report_text_has_no_account_payload_or_key(report, synthetic_handoff: Path) -> None:
    records = json.loads((synthetic_handoff / "recipient_accounts.json").read_text("utf-8"))
    text = repr(report) + json.dumps(report.counts()) + " ".join(report.issues + report.warnings)
    for r in records:
        assert r["account_number"] not in text
        assert r["qr_payload"] not in text
    assert "rk_" not in text


def _validate(tmp_path, content, writer, hmac_key):
    return validate_handoff(load_handoff(writer(tmp_path / "h", content)), hmac_key, SEED)


def test_image_that_differs_from_payload_is_caught(
    tmp_path, handoff_content, handoff_writer, hmac_key, qr_image
) -> None:
    handoff_content["_pngs"]["qr_fixtures/S-01.png"] = qr_image("not the payload")
    report = _validate(tmp_path, handoff_content, handoff_writer, hmac_key)
    check = _check(report, "S-01")
    assert not check.qr_image_matches_payload and not check.eligible


def test_qr_for_another_account_breaks_parity(
    tmp_path, handoff_content, handoff_writer, hmac_key
) -> None:
    records = handoff_content["recipient_accounts.json"]
    records[0]["account_number"] = "9990003000099"  # payload and image still say ...0001
    report = _validate(tmp_path, handoff_content, handoff_writer, hmac_key)
    assert not _check(report, "S-01").key_parity
    assert not _check(report, "S-01").eligible


def test_bank_label_must_name_the_same_bin(
    tmp_path, handoff_content, handoff_writer, hmac_key
) -> None:
    handoff_content["recipient_accounts.json"][0]["bank"] = "BIDV"  # BIN says Vietcombank
    report = _validate(tmp_path, handoff_content, handoff_writer, hmac_key)
    assert not _check(report, "S-01").bank_label_matches_bin


def test_staging_record_cannot_carry_approval_flags(
    tmp_path, handoff_content, handoff_writer, hmac_key
) -> None:
    handoff_content["recipient_accounts.json"][0]["allow_green"] = True
    handoff_content["recipient_accounts.json"][1]["verified_at"] = "2026-11-30"
    report = _validate(tmp_path, handoff_content, handoff_writer, hmac_key)
    assert not _check(report, "S-01").eligible
    assert not _check(report, "S-02").staging_flags_ok


def test_duplicate_account_is_an_issue(tmp_path, handoff_content, handoff_writer, hmac_key) -> None:
    records = handoff_content["recipient_accounts.json"]
    records[5]["account_number"] = records[0]["account_number"]
    report = _validate(tmp_path, handoff_content, handoff_writer, hmac_key)
    assert any("duplicate BIN+account: S-06 and S-01" in i for i in report.issues)
    assert any("duplicate recipient_key" in i for i in report.issues)
    assert not report.ok


@pytest.mark.parametrize(
    ("edit", "expected"),
    [
        (lambda c: c["recipient_accounts.json"][0].update(org_id="nope"), "S-01: unknown org_id"),
        (
            lambda c: c["recipient_accounts.json"][0].update(source_id="nope"),
            "S-01: unknown source_id",
        ),
        (
            lambda c: c["recipient_accounts.json"][0].update(
                source_url="https://x.example.invalid"
            ),
            "source manifest disagrees",
        ),
        (
            lambda c: c["organizations.json"][0]["recipient_record_ids"].append("S-99"),
            "lists record S-99 that is unknown",
        ),
        (
            lambda c: c["organizations.json"][2].update(parent_org_id="nope"),
            "unknown parent_org_id",
        ),
        (lambda c: c["organizations.json"][0].update(domain_trust_enabled=True), "domain trust"),
        (lambda c: c["organizations.json"][1].update(aliases=["Org A"]), "alias collision 'org a'"),
        (lambda c: c["organizations.json"][1].update(aliases=["EVN demo"]), "evn_demo, org_b"),
        (lambda c: c["organizations.json"][1].update(org_id="evn_demo"), "org_id"),
    ],
)
def test_integrity_issues(
    tmp_path, handoff_content, handoff_writer, hmac_key, edit, expected
) -> None:
    edit(handoff_content)
    report = _validate(tmp_path, handoff_content, handoff_writer, hmac_key)
    assert not report.ok
    assert any(expected in issue for issue in report.issues), report.issues


def test_bank_identities_are_not_counted_as_orgs(report) -> None:
    assert report.counts()["orgs"] == 4
    assert report.counts()["bank_identities"] == 1


class TestApprovalIssues:
    def _approval(self, *records: dict) -> object:
        return parse_approval(
            {
                "dataset_version": "synthetic-test",
                "approved_by": "TV3",
                "approved_at": "2026-11-30",
                "records": list(records),
            }
        )

    def test_eligible_official_source_is_accepted(self, report) -> None:
        assert approval_issues(report, self._approval({"record_id": "S-01"})) == []

    def test_mirror_needs_an_explicit_exception(self, report) -> None:
        assert approval_issues(report, self._approval({"record_id": "S-03"})) == [
            "approved record needs source_exception_accepted: S-03"
        ]
        ok = self._approval({"record_id": "S-03", "source_exception_accepted": True})
        assert approval_issues(report, ok) == []

    def test_valid_restricted_record_can_be_approved(self, report) -> None:
        assert approval_issues(report, self._approval({"record_id": "S-02"})) == []

    @pytest.mark.parametrize("record_id", ["S-04", "S-05", "S-06"])
    def test_unsupported_invalid_excluded_cannot_be_approved(self, report, record_id) -> None:
        issues = approval_issues(
            report, self._approval({"record_id": record_id, "source_exception_accepted": True})
        )
        assert issues == [
            f"approved record is not eligible (reviewable class + all checks): {record_id}"
        ]

    def test_unknown_record_is_rejected(self, report) -> None:
        assert approval_issues(report, self._approval({"record_id": "S-99"})) == [
            "approved record not in handoff: S-99"
        ]


def _rewrite_qr(content, index: int, payload: str, qr_image) -> None:
    record = content["recipient_accounts.json"][index]
    record["qr_payload"] = payload
    content["_pngs"][record["qr_file"]] = qr_image(payload)


def test_bad_crc_is_invalid_qr(
    tmp_path, handoff_content, handoff_writer, hmac_key, qr_image
) -> None:
    good = handoff_content["recipient_accounts.json"][0]["qr_payload"]
    bad = good[:-4] + ("0000" if good[-4:] != "0000" else "FFFF")
    _rewrite_qr(handoff_content, 0, bad, qr_image)
    check = _check(_validate(tmp_path, handoff_content, handoff_writer, hmac_key), "S-01")
    assert check.qr_parse == "invalid_qr"
    assert check.qr_image_matches_payload and not check.eligible


def test_dynamic_qr_is_not_eligible(
    tmp_path, handoff_content, handoff_writer, hmac_key, qr_image
) -> None:
    from fraudweave.common.vietqr.encode import encode_vietqr

    _rewrite_qr(
        handoff_content, 0, encode_vietqr("970436", "9990003000001", amount=50000), qr_image
    )
    check = _check(_validate(tmp_path, handoff_content, handoff_writer, hmac_key), "S-01")
    assert check.qr_parse == "ok" and check.key_parity
    assert not check.qr_static and not check.eligible


@pytest.mark.parametrize("account", ["99900", "99900030000000000001"])  # 5 and 20 digits
def test_out_of_range_account_lengths(
    tmp_path, handoff_content, handoff_writer, hmac_key, account
) -> None:
    handoff_content["recipient_accounts.json"][0]["account_number"] = account
    check = _check(_validate(tmp_path, handoff_content, handoff_writer, hmac_key), "S-01")
    assert not check.account_format_ok and not check.eligible


def test_qr_file_outside_manifest_fails_the_image_check(
    tmp_path, handoff_content, handoff_writer, hmac_key
) -> None:
    handoff_content["recipient_accounts.json"][0]["qr_file"] = "qr_fixtures/missing.png"
    check = _check(_validate(tmp_path, handoff_content, handoff_writer, hmac_key), "S-01")
    assert not check.qr_image_matches_payload and not check.eligible


@pytest.mark.parametrize(
    ("field", "value"),
    [
        ("allow_green", True),
        ("verified_at", "2026-11-30"),
        ("bank_name_inquiry_verified", True),
        ("approval_status", "approved"),
        ("import_target", "live_registry"),
        ("currency", "USD"),
    ],
)
def test_staging_flags_fail_the_whole_handoff(
    tmp_path, handoff_content, handoff_writer, hmac_key, field, value
) -> None:
    handoff_content["recipient_accounts.json"][1][field] = value  # S-02, a restricted record
    report = _validate(tmp_path, handoff_content, handoff_writer, hmac_key)
    assert "S-02: staging record carries approval or verification flags" in report.issues


def test_record_source_type_must_match_the_manifest(
    tmp_path, handoff_content, handoff_writer, hmac_key
) -> None:
    handoff_content["recipient_accounts.json"][2]["source_type"] = "official_web"  # mirror source
    report = _validate(tmp_path, handoff_content, handoff_writer, hmac_key)
    assert "S-03: source manifest disagrees with the record" in report.issues


def test_cross_listed_records_are_caught(
    tmp_path, handoff_content, handoff_writer, hmac_key
) -> None:
    handoff_content["organizations.json"][0]["recipient_record_ids"].append("S-03")  # org_b's
    handoff_content["source_manifest.json"][0]["record_ids"].append("S-03")  # cites SRC-B
    report = _validate(tmp_path, handoff_content, handoff_writer, hmac_key)
    assert "org_a: lists record S-03 that is unknown or belongs to another org" in report.issues
    assert "SRC-A: lists record S-03 that is unknown or cites another source" in report.issues


def test_approval_warning_covers_eligible_accounts_left_out(
    tmp_path, handoff_content, handoff_writer, hmac_key
) -> None:
    # org_a has two eligible accounts (S-01 standard, S-02 restricted); approve only one.
    report = _validate(tmp_path, handoff_content, handoff_writer, hmac_key)
    assert not report.warnings  # every known org_a account is eligible
    approval = parse_approval(
        {
            "dataset_version": "synthetic-test",
            "approved_by": "TV3",
            "approved_at": "2026-11-30",
            "records": [{"record_id": "S-01"}],
        }
    )
    assert approval_warnings(report, approval) == [
        "org_a: approved, but known accounts S-02 are not; they would be red C2 "
        "(closed-world, D-073(6))"
    ]


@pytest.mark.parametrize(
    ("index", "changes"),
    [
        # restricted record marked excluded elsewhere: must not stay eligible
        (1, {"approval_status": "excluded", "import_target": "historical_fixture_only"}),
        # excluded record marked as a normal candidate elsewhere
        (5, {"approval_status": "pending", "import_target": "staging_only"}),
        (5, {"import_target": "staging_only"}),
    ],
)
def test_curation_class_and_exclusion_flags_must_agree(
    tmp_path, handoff_content, handoff_writer, hmac_key, index, changes
) -> None:
    record = handoff_content["recipient_accounts.json"][index]
    record.update(changes)
    report = _validate(tmp_path, handoff_content, handoff_writer, hmac_key)
    rid = record["record_id"]
    assert f"{rid}: staging record carries approval or verification flags" in report.issues
    assert not _check(report, rid).eligible


def test_unsupported_or_invalid_accounts_are_not_closed_world_warnings(
    tmp_path, handoff_content, handoff_writer, hmac_key
) -> None:
    # Move S-04 (KEB Hana HCM, unsupported) and S-05 (4 digits) into org_a next to eligible S-01:
    # the API answers 422 for them before any verdict, so they can never be red C2.
    records = handoff_content["recipient_accounts.json"]
    for index in (3, 4):
        records[index]["org_id"] = "org_a"
        records[index]["source_id"] = "SRC-A"
        records[index]["source_url"] = "https://org-a.example.invalid/donate"
        records[index]["source_type"] = "official_web"
    orgs = handoff_content["organizations.json"]
    orgs[0]["recipient_record_ids"] += ["S-04", "S-05"]
    orgs[2]["recipient_record_ids"] = []
    orgs[2]["source_ids"] = []
    sources = handoff_content["source_manifest.json"]
    sources[0]["record_ids"] += ["S-04", "S-05"]
    sources[2]["record_ids"] = ["S-06"]
    report = _validate(tmp_path, handoff_content, handoff_writer, hmac_key)
    assert report.ok, report.issues
    assert not _check(report, "S-04").reaches_policy
    assert not _check(report, "S-05").reaches_policy
    assert report.warnings == ()
    approval = parse_approval(
        {
            "dataset_version": "synthetic-test",
            "approved_by": "TV3",
            "approved_at": "2026-11-30",
            "records": [{"record_id": "S-01"}],
        }
    )
    warning = approval_warnings(report, approval)
    assert warning == [
        "org_a: approved, but known accounts S-02 are not; they would be red C2 "
        "(closed-world, D-073(6))"
    ]
