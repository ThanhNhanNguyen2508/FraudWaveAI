"""Seed and name-inquiry data against the SPEC s5 table, case by case (T-20 acceptance).

`test_transfer_golden.py` proves the verdicts but needs Postgres, and it skips silently without
it. This file needs no database: it reads the seed files, the name-inquiry mock and the golden
fixtures and checks that every precondition SPEC s5 lists for each of the 12 cases is really in
the data, so the verdict tests cannot pass or fail because the data drifted from the table.

An account is always the pair (bank BIN, account number), because `recipient_key` hashes both:
the same number at another bank is another recipient. The expectations below come from the text of
the SPEC table, not from the `expected` block of the fixtures; only each case's request is read
from the fixture. `tests/unit/test_seed.py::test_seed_covers_the_golden_setups` checks the account
sets from the seed side; this file goes case by case.
"""

import json
from pathlib import Path

import pytest

from fraudweave.common.banks import resolve_bank
from fraudweave.common.golden import load_golden_cases
from fraudweave.common.text import normalize_text
from fraudweave.storage.seed import SeedBundle, SeedGroup, SeedOrg, load_seed

ROOT = Path(__file__).resolve().parents[2]
CASES = {case.id: case for case in load_golden_cases(ROOT / "contracts" / "fixtures" / "transfer")}
SPEC_IDS = {"G1", "G2", "R1", "R2", "R3", "R4", "A1", "A2", "A3", "A4", "Y1", "E1"}
Account = tuple[str, str]  # (bank BIN, account number)


def pair(bank: str, account_no: str) -> Account:
    return resolve_bank(bank).bank_bin, account_no


@pytest.fixture(scope="module")
def seed() -> SeedBundle:
    return load_seed(ROOT / "data" / "seed")


@pytest.fixture(scope="module")
def holders() -> dict[Account, str]:
    """Name inquiry mock: account -> holder type; an account that is absent is `unknown`."""
    data = json.loads((ROOT / "data" / "mock" / "name_inquiry.json").read_text("utf-8"))
    return {pair(h["bank"], h["account_no"]): h["holder_type"] for h in data["holders"]}


def account(case_id: str) -> Account:
    recipient = CASES[case_id].request.recipient
    return pair(recipient.bank or "", recipient.account_no or "")


def claim_of(case_id: str):
    claim = CASES[case_id].request.claim_context
    assert claim is not None, f"{case_id} is expected to carry a claim"
    return claim


def claimed_org(seed: SeedBundle, case_id: str) -> SeedOrg | None:
    """The org an exact, accent-insensitive match of the claim text resolves to (SPEC s4.1)."""
    wanted = normalize_text(claim_of(case_id).claimed_org_raw or "")
    for org in seed.orgs:
        if wanted in {normalize_text(n) for n in [org.name, *org.aliases]}:
            return org
    return None


def group_of(seed: SeedBundle, case_id: str) -> SeedGroup:
    guild = claim_of(case_id).guild_hash
    return next(g for g in seed.groups if g.guild_hash == guild)


def accounts_of(accounts) -> set[Account]:
    return {pair(a.bank, a.account_no) for a in accounts}


def all_official(seed: SeedBundle) -> set[Account]:
    return {a for org in seed.orgs for a in accounts_of(org.official_accounts)}


def all_funds(seed: SeedBundle) -> set[Account]:
    return {a for group in seed.groups for a in accounts_of(group.fund_accounts)}


def evidence_status(seed: SeedBundle, target: Account) -> set[str]:
    return {e.status for e in seed.evidence if pair(e.bank, e.account_no) == target}


def test_the_fixture_set_is_exactly_the_eleven_contract_cases_plus_a4() -> None:
    assert set(CASES) == SPEC_IDS  # G1 G2 R1-R4 A1-A3 Y1 E1 from contract s8, and A4 (D-040)


def test_g1_the_claimed_org_has_this_official_account_and_no_never_asks(seed: SeedBundle) -> None:
    org = claimed_org(seed, "G1")

    assert org is not None and org.name == "EVN-demo"
    assert account("G1") in accounts_of(org.official_accounts)
    assert org.never_asks == []  # a never_asks entry would fire C6 and turn G1 red


def test_g2_the_group_declares_this_fund_account_under_declared_accounts_only(
    seed: SeedBundle,
) -> None:
    group = group_of(seed, "G2")

    assert group.payment_policy == "declared_accounts_only"
    assert account("G2") in accounts_of(group.fund_accounts)
    assert claim_of("G2").claimed_role in {anchor.role for anchor in group.anchors}


def test_r1_the_account_has_verified_evidence_and_no_claim(seed: SeedBundle) -> None:
    assert evidence_status(seed, account("R1")) == {"verified"}
    assert CASES["R1"].request.claim_context is None


def test_r2_a_registered_org_without_never_asks_and_a_personal_account(
    seed: SeedBundle, holders: dict[Account, str]
) -> None:
    org = claimed_org(seed, "R2")

    assert org is not None and org.name == "VCB-demo"
    assert org.never_asks == []  # so C6 cannot be what makes this case red
    assert account("R2") not in accounts_of(org.official_accounts)  # C2
    assert holders[account("R2")] == "personal"  # C3, with the claimed role bank_staff
    assert claim_of("R2").claimed_role == "bank_staff"


def test_r3_a_declared_group_and_an_account_that_is_not_its_fund(seed: SeedBundle) -> None:
    group = group_of(seed, "R3")

    assert group.guild_hash == group_of(seed, "G2").guild_hash  # same group as G2
    assert group.payment_policy == "declared_accounts_only"
    assert account("R3") not in accounts_of(group.fund_accounts)  # C2
    assert account("R3") != account("G2")
    assert claim_of("R3").claimed_role in {anchor.role for anchor in group.anchors}


def test_r4_the_org_never_asks_for_transfers_and_the_account_is_otherwise_unknown(
    seed: SeedBundle, holders: dict[Account, str]
) -> None:
    org = claimed_org(seed, "R4")

    assert org is not None and org.name == "Cong an-demo"
    assert org.never_asks == ["transfer"]  # C6, D-038
    assert account("R4") not in all_official(seed)  # C2 fires as well
    assert account("R4") not in holders  # holder `unknown`: a personal holder would add C3
    assert not evidence_status(seed, account("R4"))  # nothing else makes it red


def test_a1_only_an_unverified_report_exists(seed: SeedBundle) -> None:
    assert evidence_status(seed, account("A1")) == {"unverified"}
    assert CASES["A1"].request.claim_context is None


def test_a2_unknown_org_unknown_holder_no_data(
    seed: SeedBundle, holders: dict[Account, str]
) -> None:
    assert claimed_org(seed, "A2") is None  # "Quy ABC" is not in the registry
    assert account("A2") not in holders  # name inquiry answers `unknown`
    assert not evidence_status(seed, account("A2"))


def test_a3_an_official_account_that_also_has_verified_evidence(seed: SeedBundle) -> None:
    org = claimed_org(seed, "A3")

    assert org is not None and org.name == "EVN-demo"
    assert account("A3") in accounts_of(org.official_accounts)
    assert org.never_asks == []  # a never_asks entry would fire C6 and turn A3 red
    assert evidence_status(seed, account("A3")) == {"verified"}
    assert account("A3") != account("G1")  # so G1 stays green on the same seed (D-037)


def test_a4_is_a2_with_a_personal_holder(seed: SeedBundle, holders: dict[Account, str]) -> None:
    assert claimed_org(seed, "A4") is None
    assert holders[account("A4")] == "personal"  # D-036: still no C3 for an unresolved org
    assert not evidence_status(seed, account("A4"))
    # same claim as A2, so A4 carries no claimed role either
    assert CASES["A4"].request.claim_context == CASES["A2"].request.claim_context


def test_y1_nothing_is_known_about_the_account(
    seed: SeedBundle, holders: dict[Account, str]
) -> None:
    known = (
        all_official(seed)
        | all_funds(seed)
        | {pair(e.bank, e.account_no) for e in seed.evidence}
        | set(holders)
    )

    assert account("Y1") not in known
    assert CASES["Y1"].request.claim_context is None


def test_e1_the_account_cannot_be_normalised() -> None:
    assert CASES["E1"].request.recipient.account_no == "12AB"
    assert CASES["E1"].expected.http_status == 422


def test_the_golden_data_is_synthetic_and_every_data_account_is_explained_by_a_case(
    seed: SeedBundle, holders: dict[Account, str]
) -> None:
    # Scope: this is the golden-level dataset (T-15, T-18). Real registry data (T-34) will carry
    # its own `source_url` and is not synthetic, so this check must then be limited to the
    # synthetic files rather than loosened here.
    in_data = (
        all_official(seed)
        | all_funds(seed)
        | {pair(e.bank, e.account_no) for e in seed.evidence}
        | set(holders)
    )
    cases = {account(case_id) for case_id in SPEC_IDS - {"E1"}}

    assert all(number.startswith("999000") for _, number in in_data | cases)
    assert len(cases) == len(SPEC_IDS) - 1  # eleven valid requests, eleven different accounts
    assert in_data <= cases  # no stray account that no golden case explains


def test_the_name_inquiry_mock_is_flagged_synthetic_and_never_holds_a_full_name() -> None:
    data = json.loads((ROOT / "data" / "mock" / "name_inquiry.json").read_text("utf-8"))

    assert data["synthetic"] is True
    assert all("***" in h["holder_name_masked"] for h in data["holders"])
