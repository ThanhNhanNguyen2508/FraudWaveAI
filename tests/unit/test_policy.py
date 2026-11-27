"""SafeTransfer decision table MVP v2 (SPEC s4, D-035..D-041, D-048; K04 DRAFT-TV3, T-17).

Golden inputs below are written by hand from each fixture's `setup` text, not from the policy, so
the fixture labels (T-06) check the policy independently. Invariants run over the whole input space.
"""

import dataclasses
import itertools
from pathlib import Path
from typing import get_args

import pytest

from fraudweave.common.contracts import ClaimedRole
from fraudweave.common.golden import MVP_HARD_CODES, load_golden_cases
from fraudweave.safetransfer.policy import (
    GROUP_FUND_ROLES,
    POLICY_VERSION,
    PolicyDecision,
    PolicyInput,
    c2_uses_group_fund_wording,
    decide,
    never_asks_transfer,
)

TRANSFER_DIR = Path(__file__).resolve().parents[2] / "contracts" / "fixtures" / "transfer"
ACTION = {"red": "cancel", "amber": "verify_by_call", "grey": "verify_by_call", "green": "proceed"}

# Hand-written from contracts/fixtures/transfer/*.json "setup" (E1 is a 422, never reaches policy).
GOLDEN_INPUTS: dict[str, PolicyInput] = {
    "G1": PolicyInput(org_claim="resolved", holder_type="organization", match_official=True),
    "G2": PolicyInput(
        group_claim="declared_accounts_only",
        claimed_role="treasurer",
        holder_type="personal",
        match_declared=True,
    ),
    "R1": PolicyInput(verified_evidence=1),
    "R2": PolicyInput(org_claim="resolved", claimed_role="bank_staff", holder_type="personal"),
    "R3": PolicyInput(group_claim="declared_accounts_only", claimed_role="teacher"),
    "R4": PolicyInput(org_claim="resolved", org_never_asks_transfer=True, claimed_role="police"),
    "A1": PolicyInput(unverified_evidence=1),
    "A2": PolicyInput(org_claim="unresolved", holder_type="unknown"),
    "A3": PolicyInput(
        org_claim="resolved", holder_type="organization", match_official=True, verified_evidence=1
    ),
    "A4": PolicyInput(org_claim="unresolved", holder_type="personal"),
    "Y1": PolicyInput(),
}


def all_inputs() -> list[PolicyInput]:
    """Every valid combination of the policy inputs (evidence counts 0-2)."""
    roles: list[ClaimedRole | None] = [None, *get_args(ClaimedRole)]
    result = []
    for combo in itertools.product(
        ["none", "resolved", "unresolved"],
        [False, True],
        ["none", "declared_accounts_only", "open"],
        roles,
        ["personal", "organization", "unknown"],
        [False, True],
        [False, True],
        [0, 1, 2],
        [0, 1, 2],
    ):
        org, never, group, role, holder, official, declared, verified, unverified = combo
        try:
            result.append(
                PolicyInput(
                    org_claim=org,
                    org_never_asks_transfer=never,
                    group_claim=group,
                    claimed_role=role,
                    holder_type=holder,
                    match_official=official,
                    match_declared=declared,
                    verified_evidence=verified,
                    unverified_evidence=unverified,
                )
            )
        except ValueError:
            continue  # inconsistent combination, rejected by PolicyInput
    return result


ALL = all_inputs()


# --- golden fixtures -----------------------------------------------------------------------


@pytest.mark.parametrize(
    "case", [c for c in load_golden_cases(TRANSFER_DIR) if c.id != "E1"], ids=lambda c: c.id
)
def test_golden_fixture_outcomes(case) -> None:
    decision = decide(GOLDEN_INPUTS[case.id])
    expected = case.expected

    assert decision.verdict == expected.verdict
    assert decision.recommended_action == expected.recommended_action
    assert set(expected.contradiction_codes_include) <= set(decision.contradiction_codes)
    assert not set(expected.contradiction_codes_forbidden) & set(decision.contradiction_codes)
    assert set(expected.reason_codes_include) <= set(decision.reason_codes)
    assert not set(expected.reason_codes_forbidden) & set(decision.reason_codes)


def test_every_golden_case_except_e1_has_a_hand_written_input() -> None:
    ids = {c.id for c in load_golden_cases(TRANSFER_DIR)}

    assert set(GOLDEN_INPUTS) == ids - {"E1"}


# --- the seven rules, one table row each (D-035) ----------------------------------------


@pytest.mark.parametrize(
    ("rule", "policy_input", "verdict", "codes", "reasons"),
    [
        ("1 C2", PolicyInput(org_claim="resolved"), "red", ("C2",), ()),
        ("1 C3", PolicyInput(claimed_role="police", holder_type="personal"), "red", ("C3",), ()),
        (
            "1 C6",
            PolicyInput(org_claim="resolved", org_never_asks_transfer=True, match_official=True),
            "red",
            ("C6",),
            (),
        ),
        (
            "1 +C5",
            PolicyInput(org_claim="resolved", verified_evidence=1),
            "red",
            ("C2", "C5"),
            (),
        ),
        (
            "2",
            PolicyInput(group_claim="open", match_declared=True, verified_evidence=2),
            "amber",
            (),
            ("registry_conflict",),
        ),
        ("3", PolicyInput(verified_evidence=1, unverified_evidence=2), "red", ("C5",), ()),
        (
            "4 official+unverified",
            PolicyInput(org_claim="resolved", match_official=True, unverified_evidence=1),
            "green",
            (),
            ("matches_official_account", "unverified_reports_on_official"),
        ),
        (
            "4 both",
            PolicyInput(
                org_claim="resolved", group_claim="open", match_official=True, match_declared=True
            ),
            "green",
            (),
            ("matches_official_account", "matches_declared_account"),
        ),
        (
            "5 both",
            PolicyInput(org_claim="unresolved", unverified_evidence=1),
            "amber",
            (),
            ("unverified_reports", "org_not_in_registry"),
        ),
        ("6", PolicyInput(group_claim="open", claimed_role="other"), "grey", (), ("no_data",)),
    ],
    ids=lambda v: v if isinstance(v, str) else "",
)
def test_rule_rows(rule, policy_input, verdict, codes, reasons) -> None:
    decision = decide(policy_input)

    assert decision.verdict == verdict
    assert decision.contradiction_codes == codes
    assert decision.reason_codes == reasons


# --- contradiction definitions -------------------------------------------------------------


def test_c2_group_branch_needs_declared_only_policy_and_a_fund_role() -> None:
    for role in ("teacher", "treasurer", "admin"):
        assert (
            "C2"
            in decide(
                PolicyInput(group_claim="declared_accounts_only", claimed_role=role)
            ).contradiction_codes
        )
    for role in (None, "other", "org_staff"):
        assert (
            "C2"
            not in decide(
                PolicyInput(group_claim="declared_accounts_only", claimed_role=role)
            ).contradiction_codes
        )
    assert (
        "C2"
        not in decide(PolicyInput(group_claim="open", claimed_role="teacher")).contradiction_codes
    )


def test_c2_checks_each_claim_against_its_own_account_list() -> None:
    # D-048: a declared group match does not confirm an org claim, and vice versa
    org_claim_on_group_fund = PolicyInput(
        org_claim="resolved",
        group_claim="declared_accounts_only",
        claimed_role="teacher",
        match_declared=True,
    )
    group_claim_on_official = PolicyInput(
        org_claim="resolved",
        group_claim="declared_accounts_only",
        claimed_role="teacher",
        match_official=True,
    )
    both_confirmed = dataclasses.replace(group_claim_on_official, match_declared=True)

    assert decide(org_claim_on_group_fund).contradiction_codes == ("C2",)
    assert decide(group_claim_on_official).contradiction_codes == ("C2",)
    assert decide(both_confirmed).verdict == "green"


@pytest.mark.parametrize("holder", ["organization", "unknown"])
def test_c3_never_fires_without_a_personal_holder(holder: str) -> None:
    # D-036: unknown never fires C3
    for p in ALL:
        if p.holder_type == holder:
            assert "C3" not in decide(p).contradiction_codes


def test_unresolved_org_alone_never_fires_c3() -> None:
    # D-036 (A2/A4): only a resolved org or a C3 role can fire C3
    p = PolicyInput(org_claim="unresolved", holder_type="personal")

    assert decide(p).verdict == "amber"
    assert "C3" not in decide(p).contradiction_codes


@pytest.mark.parametrize("role", ["org_staff", "bank_staff", "police"])
def test_unresolved_org_with_a_c3_role_and_personal_holder_is_red(role: str) -> None:
    # D-041 (1): the role branch of C3 applies even when the org is not in the registry
    p = PolicyInput(org_claim="unresolved", claimed_role=role, holder_type="personal")

    assert decide(p).verdict == "red"
    assert decide(p).contradiction_codes == ("C3",)


def test_c6_beats_an_official_match() -> None:
    # SPEC s4: an official match must not override a valid C6
    for p in ALL:
        if p.org_never_asks_transfer:
            assert decide(p).verdict == "red"
            assert "C6" in decide(p).contradiction_codes


def test_never_asks_supports_only_the_transfer_token() -> None:
    # D-038
    assert never_asks_transfer(["transfer"])
    assert never_asks_transfer(["otp", "transfer"])
    assert not never_asks_transfer(["personal_transfer"])
    assert not never_asks_transfer(["otp", "Transfer"])
    assert not never_asks_transfer([])


# --- invariants over the whole input space ------------------------------------------------


def test_input_space_is_large_and_valid() -> None:
    # org 6 x group 5 x role 9 x holder 3 x evidence 9 valid combinations
    assert len(ALL) == 7290


def test_green_needs_a_match_and_no_conflict() -> None:
    for p in ALL:
        if decide(p).verdict == "green":
            assert p.match_official or p.match_declared, p
            assert p.verified_evidence == 0, p


def test_without_a_valid_claim_the_verdict_is_never_green() -> None:
    # "Xanh cần claim hợp lệ": no resolved org and no group -> never green, still red/amber possible
    seen = set()
    for p in ALL:
        if p.org_claim != "resolved" and p.group_claim == "none":
            seen.add(decide(p).verdict)
    assert "green" not in seen
    assert {"red", "amber", "grey"} <= seen


def test_red_lists_every_hard_code_and_other_verdicts_list_none() -> None:
    # D-037: contradictions[] holds effective contradictions only
    for p in ALL:
        d = decide(p)
        if d.verdict == "red":
            assert d.contradiction_codes, p
            assert set(d.contradiction_codes) <= MVP_HARD_CODES
            if p.verified_evidence:
                assert "C5" in d.contradiction_codes, p
        else:
            assert d.contradiction_codes == (), p


def test_unverified_reports_never_reach_red_or_remove_green() -> None:
    for p in ALL:
        base = decide(dataclasses.replace(p, unverified_evidence=0)).verdict
        with_reports = decide(p).verdict
        if base == "green":
            assert with_reports == "green", p
        elif base == "grey":
            assert with_reports in {"grey", "amber"}, p
        else:
            assert with_reports == base, p


def test_registry_conflict_never_hides_an_independent_hard_contradiction() -> None:
    for p in ALL:
        without_evidence = decide(dataclasses.replace(p, verified_evidence=0))
        if without_evidence.verdict == "red":
            assert decide(p).verdict == "red", p


def test_more_verified_evidence_never_moves_toward_green() -> None:
    for p in ALL:
        if p.verified_evidence:
            assert decide(p).verdict in {"red", "amber"}, p


def test_action_always_matches_the_verdict_and_version_is_set() -> None:
    for p in ALL:
        d = decide(p)
        assert d.recommended_action == ACTION[d.verdict]
        assert d.policy_version == POLICY_VERSION == "st-policy-0.2"


def test_soft_signals_and_amount_are_not_policy_inputs() -> None:
    # D-039 (C7-C9 and memo pressure words out of the verdict) and SPEC s4 (amount_band never
    # changes the verdict): neither can reach the policy, so neither can change a verdict.
    names = {f.name for f in dataclasses.fields(PolicyInput)}

    assert not {n for n in names if "soft" in n or "amount" in n or "memo" in n or "signal" in n}


# --- input validation ----------------------------------------------------------------------


@pytest.mark.parametrize(
    "kwargs",
    [
        {"match_official": True},  # official match without a resolved org
        {"org_claim": "unresolved", "match_official": True},
        {"match_declared": True},  # declared match without a group
        {"org_never_asks_transfer": True},  # never_asks of an org that is not resolved
        {"verified_evidence": -1},
        {"unverified_evidence": -1},
        # T-17 review: typos must not silently drop a contradiction
        {"holder_type": "Personal"},
        {"claimed_role": "Police"},
        {"org_claim": "Resolved"},
        {"group_claim": "declared"},
        {"match_official": 1},
        {"verified_evidence": True},
        {"verified_evidence": 1.0},
    ],
)
def test_inconsistent_inputs_are_rejected(kwargs: dict) -> None:
    # Fail closed: a service bug must not be able to produce green
    with pytest.raises(ValueError):
        PolicyInput(**kwargs)


def test_typo_in_holder_type_cannot_turn_red_into_green() -> None:
    # T-17 review: PolicyInput(org_claim="resolved", match_official=True, holder_type="Personal")
    # used to return green; it must be rejected instead.
    with pytest.raises(ValueError):
        PolicyInput(org_claim="resolved", match_official=True, holder_type="Personal")


# --- D-048: claim/account pairing and the C3 exemption on an official match -----------------


def test_official_match_of_the_claimed_org_exempts_c3() -> None:
    # D-048 (1): a personal holder alone does not fire C3 on the claimed org's official account
    p = PolicyInput(org_claim="resolved", holder_type="personal", match_official=True)

    assert decide(p).verdict == "green"
    assert decide(p).contradiction_codes == ()
    assert decide(p).reason_codes == ("matches_official_account",)


def test_c3_exemption_covers_the_role_branch_on_the_same_official_account() -> None:
    p = PolicyInput(
        org_claim="resolved", claimed_role="bank_staff", holder_type="personal", match_official=True
    )

    assert decide(p).verdict == "green"


def test_c3_exemption_keeps_other_hard_codes_and_registry_conflict() -> None:
    # D-048 (1): C6, C5 and registry_conflict are unchanged by the exemption
    base = PolicyInput(org_claim="resolved", holder_type="personal", match_official=True)

    never_asks = decide(dataclasses.replace(base, org_never_asks_transfer=True))
    conflict = decide(dataclasses.replace(base, verified_evidence=1))

    assert (never_asks.verdict, never_asks.contradiction_codes) == ("red", ("C6",))
    assert (conflict.verdict, conflict.reason_codes) == ("amber", ("registry_conflict",))


def test_c3_still_fires_without_an_official_match() -> None:
    p = PolicyInput(org_claim="resolved", holder_type="personal")

    assert decide(p).contradiction_codes == ("C2", "C3")


def test_resolved_org_claim_on_a_declared_group_fund_is_red() -> None:
    # D-048 (2): previously green matches_declared_account (contract s6 "neither match")
    p = PolicyInput(org_claim="resolved", group_claim="open", match_declared=True)

    assert decide(p).verdict == "red"
    assert decide(p).contradiction_codes == ("C2",)


def test_unresolved_org_claim_on_a_declared_group_fund_is_not_green() -> None:
    # D-048 (2): a declared match never confirms an org claim, resolved or not
    p = PolicyInput(org_claim="unresolved", group_claim="open", match_declared=True)

    assert decide(p).verdict == "amber"
    assert decide(p).reason_codes == ("org_not_in_registry",)


def test_green_requires_the_claim_to_be_confirmed_by_its_own_account() -> None:
    for p in ALL:
        if decide(p).verdict != "green":
            continue
        if p.org_claim != "none":
            assert p.org_claim == "resolved" and p.match_official, p
        else:
            assert p.match_declared, p
        if p.group_claim == "declared_accounts_only" and p.claimed_role in GROUP_FUND_ROLES:
            assert p.match_declared, p


def test_c2_wording_names_the_group_fund_only_when_the_org_branch_did_not_fire() -> None:
    r3 = PolicyInput(group_claim="declared_accounts_only", claimed_role="teacher")
    official_but_not_declared = PolicyInput(
        org_claim="resolved",
        group_claim="declared_accounts_only",
        claimed_role="teacher",
        match_official=True,
    )
    both_branches = PolicyInput(
        org_claim="resolved", group_claim="declared_accounts_only", claimed_role="teacher"
    )

    assert c2_uses_group_fund_wording(r3)
    assert c2_uses_group_fund_wording(official_but_not_declared)
    assert not c2_uses_group_fund_wording(both_branches)
    assert not c2_uses_group_fund_wording(PolicyInput(org_claim="resolved"))


def test_c2_group_fund_wording_implies_c2_fired() -> None:
    for p in ALL:
        if c2_uses_group_fund_wording(p):
            assert "C2" in decide(p).contradiction_codes, p


def test_policy_is_pure_and_returns_an_immutable_decision() -> None:
    p = GOLDEN_INPUTS["R2"]

    first, second = decide(p), decide(p)

    assert first == second
    assert isinstance(first, PolicyDecision)
    with pytest.raises(dataclasses.FrozenInstanceError):
        first.verdict = "green"  # type: ignore[misc]
