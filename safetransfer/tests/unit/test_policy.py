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
from fraudweave.safetransfer.account_lookup import LookupStatus
from fraudweave.safetransfer.policy import (
    GROUP_FUND_ROLES,
    POLICY_VERSION,
    PolicyDecision,
    PolicyInput,
    PolicyLookupStatus,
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
        assert d.policy_version == POLICY_VERSION == "st-policy-0.4"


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


# --- st-policy-0.3 (SPEC s4b, D-110, D-111) -------------------------------------------------

LOOKUP_STATUSES = ["not_attempted", "ok", "account_invalid", "timeout", "unsupported_bank"]
SCREENING_STATES = ["absent", "valid", "invalid"]


def _extended_inputs() -> list[PolicyInput]:
    """The 0.2 space (evidence counts 0-1) x history x screening state x lookup status."""
    result = []
    for base in ALL:
        if base.verified_evidence > 1 or base.unverified_evidence > 1:
            continue
        for history, state, status in itertools.product([0, 1], SCREENING_STATES, LOOKUP_STATUSES):
            result.append(
                dataclasses.replace(
                    base, historical_verified=history, screening_state=state, lookup_status=status
                )
            )
    return result


ALL3 = _extended_inputs()


def test_extended_input_space_is_built() -> None:
    assert len(ALL3) == 3240 * 2 * 3 * 5


def test_claim_absent_truth_table() -> None:
    assert PolicyInput().claim_absent is True
    assert PolicyInput(org_claim="resolved").claim_absent is False
    assert PolicyInput(org_claim="unresolved").claim_absent is False
    assert PolicyInput(group_claim="open").claim_absent is False
    assert PolicyInput(group_claim="declared_accounts_only").claim_absent is False
    for role in get_args(ClaimedRole):  # P8: even `other` is a claim
        assert PolicyInput(claimed_role=role).claim_absent is False
    assert PolicyInput(screening_state="valid").claim_absent is False
    assert PolicyInput(screening_state="invalid").claim_absent is False


def test_rule_5b_is_green_no_known_risk_only_without_claim_and_with_lookup_ok() -> None:
    d = decide(PolicyInput(lookup_status="ok"))

    assert (d.verdict, d.recommended_action, d.reason_codes) == (
        "green",
        "proceed",
        ("no_known_risk",),
    )
    assert d.contradiction_codes == ()


@pytest.mark.parametrize("status", [s for s in LOOKUP_STATUSES if s != "ok"])
def test_without_lookup_ok_the_unclaimed_payee_is_grey(status: str) -> None:
    assert decide(PolicyInput(lookup_status=status)).verdict == "grey"


@pytest.mark.parametrize(
    ("status", "extra"),
    [
        ("account_invalid", ("account_lookup_invalid",)),
        ("timeout", ("account_lookup_failed",)),
        ("quota_exhausted", ("account_lookup_failed",)),
        ("unavailable", ("account_lookup_failed",)),
        ("auth_error", ("account_lookup_failed",)),
        ("unsupported_bank", ()),
        ("not_applicable", ()),
        ("disabled", ()),
        ("not_attempted", ()),
    ],
)
def test_grey_lookup_reasons(status: str, extra: tuple[str, ...]) -> None:
    d = decide(PolicyInput(lookup_status=status))

    assert (d.verdict, d.reason_codes) == ("grey", ("no_data", *extra))


@pytest.mark.parametrize("state", ["valid", "invalid"])
def test_a_screening_id_blocks_5b(state: str) -> None:
    d = decide(PolicyInput(screening_state=state, lookup_status="ok"))

    assert d.verdict == "grey"
    assert ("screening_expired" in d.reason_codes) == (state == "invalid")


def test_a_role_only_claim_blocks_5b_p8_p9() -> None:
    assert decide(PolicyInput(claimed_role="other", lookup_status="ok")).verdict == "grey"
    assert decide(PolicyInput(claimed_role="police", lookup_status="ok")).verdict == "grey"


def test_a_group_claim_without_fund_role_or_open_policy_is_grey_not_c2_p7() -> None:
    open_group = decide(
        PolicyInput(group_claim="open", claimed_role="treasurer", lookup_status="ok")
    )
    no_role = decide(PolicyInput(group_claim="declared_accounts_only", lookup_status="ok"))

    assert (open_group.verdict, open_group.contradiction_codes) == ("grey", ())
    assert (no_role.verdict, no_role.contradiction_codes) == ("grey", ())


def test_rule_3b_historical_report_makes_amber_with_only_its_own_reason() -> None:
    d = decide(PolicyInput(historical_verified=1, lookup_status="ok"))

    assert (d.verdict, d.recommended_action) == ("amber", "verify_by_call")
    assert d.reason_codes == ("historical_fraud_report",)


def test_rule_3b_beats_a_confirmed_official_claim_and_names_the_match_p2() -> None:
    d = decide(
        PolicyInput(
            org_claim="resolved",
            match_official=True,
            holder_type="organization",
            historical_verified=1,
            unverified_evidence=1,
        )
    )

    # no `unverified_reports_on_official`: lower-rule reasons never join rule 3b
    assert (d.verdict, d.reason_codes) == (
        "amber",
        ("historical_fraud_report", "matches_official_account"),
    )


def test_rule_3b_names_a_declared_match_only_when_the_claim_is_confirmed() -> None:
    confirmed = decide(
        PolicyInput(
            group_claim="declared_accounts_only", match_declared=True, historical_verified=1
        )
    )
    unconfirmed = decide(  # an org claim is not confirmed by a declared match (D-048)
        PolicyInput(
            org_claim="unresolved",
            group_claim="declared_accounts_only",
            match_declared=True,
            historical_verified=1,
        )
    )

    assert confirmed.reason_codes == ("historical_fraud_report", "matches_declared_account")
    assert unconfirmed.reason_codes == ("historical_fraud_report",)


def test_rule_3b_drops_lower_amber_reasons_p2() -> None:
    d = decide(PolicyInput(org_claim="unresolved", unverified_evidence=1, historical_verified=1))

    assert d.reason_codes == ("historical_fraud_report",)


def test_rule_2_beats_rule_3b_and_has_no_matches_code_p4() -> None:
    d = decide(
        PolicyInput(
            org_claim="resolved",
            match_official=True,
            holder_type="organization",
            verified_evidence=1,
            historical_verified=1,
        )
    )

    assert (d.verdict, d.reason_codes) == ("amber", ("registry_conflict",))


def test_active_verified_beats_history_and_hard_codes_beat_history() -> None:
    assert decide(PolicyInput(verified_evidence=1, historical_verified=1)).verdict == "red"
    assert decide(PolicyInput(org_claim="resolved", historical_verified=1)).verdict == "red"  # C2


def test_screening_expired_is_added_by_the_policy_to_every_verdict_p1() -> None:
    cases = {
        "red": PolicyInput(verified_evidence=1),
        "amber": PolicyInput(org_claim="unresolved"),
        "grey": PolicyInput(),
        "green": PolicyInput(org_claim="resolved", match_official=True, holder_type="organization"),
    }
    for verdict, base in cases.items():
        d = decide(dataclasses.replace(base, screening_state="invalid"))
        assert d.verdict == verdict
        assert d.reason_codes[-1] == "screening_expired", verdict
        assert "screening_expired" not in decide(base).reason_codes


def test_a_red_verdict_repeats_no_contradiction_in_reason_codes_p1() -> None:
    for p in ALL3:
        d = decide(p)
        if d.verdict == "red":
            assert set(d.reason_codes) <= {"screening_expired"}, p


@pytest.mark.parametrize(
    "kwargs",
    [
        {"historical_verified": -1},
        {"historical_verified": True},
        {"historical_verified": 1.0},
        {"screening_state": "Valid"},
        {"lookup_status": "OK"},
        {"lookup_status": None},
    ],
)
def test_new_inputs_are_validated(kwargs: dict) -> None:
    with pytest.raises(ValueError):
        PolicyInput(**kwargs)


def test_lookup_statuses_are_the_t40_statuses_plus_not_attempted() -> None:
    assert set(get_args(PolicyLookupStatus)) == set(get_args(LookupStatus)) | {"not_attempted"}


@pytest.mark.parametrize("status", get_args(PolicyLookupStatus))
def test_every_lookup_status_is_accepted_by_the_policy(status: str) -> None:
    decide(PolicyInput(lookup_status=status))


# invariants of SPEC s4b.5, exhaustive over ALL3


def test_v03_green_only_by_rule_4_or_5b() -> None:
    for p in ALL3:
        d = decide(p)
        if d.verdict != "green":
            continue
        rule_4 = any(r.startswith("matches_") for r in d.reason_codes)
        rule_5b = d.reason_codes[:1] == ("no_known_risk",)
        assert rule_4 != rule_5b, p  # exactly one of them
        if rule_5b:
            assert p.claim_absent and p.lookup_status == "ok", p
        else:
            assert not p.historical_verified, p


def test_v03_never_green_with_active_or_historical_evidence_or_hard_codes() -> None:
    for p in ALL3:
        if p.verified_evidence or p.historical_verified or decide(p).contradiction_codes:
            assert decide(p).verdict != "green", p


def test_v03_lookup_never_changes_rules_1_to_5() -> None:
    for p in ALL3:
        base = decide(dataclasses.replace(p, lookup_status="not_attempted"))
        if base.verdict != "grey":  # rules 1-5 matched without any lookup: it cannot change them
            assert decide(p) == base, p


def test_rule_5_beats_rule_5b_even_when_the_lookup_is_ok() -> None:
    unverified = decide(PolicyInput(unverified_evidence=1, lookup_status="ok"))
    unresolved = decide(PolicyInput(org_claim="unresolved", lookup_status="ok"))

    assert (unverified.verdict, unverified.reason_codes) == ("amber", ("unverified_reports",))
    assert (unresolved.verdict, unresolved.reason_codes) == ("amber", ("org_not_in_registry",))


def test_v03_without_lookup_ok_it_is_the_02_table_except_rule_3b() -> None:
    for p in ALL3:
        if p.lookup_status == "ok" or p.historical_verified:
            continue
        d = decide(p)
        old = decide(
            dataclasses.replace(p, lookup_status="not_attempted", screening_state="absent")
        )
        assert d.verdict == old.verdict, p
        assert d.contradiction_codes == old.contradiction_codes, p
        extra = set(d.reason_codes) - set(old.reason_codes)
        assert extra <= {"account_lookup_invalid", "account_lookup_failed", "screening_expired"}, p
        assert set(old.reason_codes) <= set(d.reason_codes), p


def test_v03_history_changes_the_outcome_only_through_rule_3b() -> None:
    for p in ALL3:
        if p.historical_verified != 1:
            continue
        without = decide(dataclasses.replace(p, historical_verified=0))
        d = decide(p)
        if without.verdict == "red" or (p.verified_evidence and without.verdict == "amber"):
            assert d == without, p  # rules 1-3 come first
        else:
            assert d.verdict == "amber" and "historical_fraud_report" in d.reason_codes, p


def test_v03_a_claim_or_screening_id_blocks_5b() -> None:
    for p in ALL3:
        if not p.claim_absent:
            assert decide(p).reason_codes[:1] != ("no_known_risk",), p


def test_v03_lookup_reasons_appear_only_in_grey() -> None:
    lookup_codes = {"account_lookup_invalid", "account_lookup_failed"}
    for p in ALL3:
        d = decide(p)
        if lookup_codes & set(d.reason_codes):
            assert d.verdict == "grey", p


# --- st-policy-0.4: registry-first rule 4b (SPEC s4d, D-118, D-119) ---------------------------

REGISTRY_MATCHES = ["none", "unique", "ambiguous"]
ALL4 = [dataclasses.replace(p, registry_match=match) for p in ALL3 for match in REGISTRY_MATCHES]


def test_the_0_4_input_space_adds_the_registry_dimension() -> None:
    assert len(ALL4) == len(ALL3) * 3


def test_rule_4b_is_green_registry_official_account_without_a_claim() -> None:
    d = decide(PolicyInput(registry_match="unique"))

    assert (d.verdict, d.recommended_action, d.reason_codes) == (
        "green",
        "proceed",
        ("registry_official_account",),
    )
    assert d.contradiction_codes == () and d.policy_version == "st-policy-0.4"


def test_an_invalid_registry_match_is_rejected() -> None:
    with pytest.raises(ValueError, match="registry_match"):
        PolicyInput(registry_match="Unique")  # type: ignore[arg-type]


@pytest.mark.parametrize(
    ("kwargs", "verdict", "reason"),
    [
        ({"unverified_evidence": 1}, "amber", "unverified_reports"),  # rule 5 beats 4b
        ({"historical_verified": 1}, "amber", "historical_fraud_report"),  # 3b beats 4b
    ],
)
def test_rule_4b_does_not_bypass_evidence(kwargs: dict, verdict: str, reason: str) -> None:
    d = decide(PolicyInput(registry_match="unique", **kwargs))

    assert (d.verdict, d.reason_codes) == (verdict, (reason,))


def test_active_verified_evidence_beats_rule_4b() -> None:
    d = decide(PolicyInput(registry_match="unique", verified_evidence=1))

    assert (d.verdict, d.contradiction_codes) == ("red", ("C5",))


def test_v04_green_iff_rule_4_or_4b_or_5b() -> None:
    for p in ALL4:
        d = decide(p)
        rule_4b = d.reason_codes[:1] == ("registry_official_account",)
        rule_5b = d.reason_codes[:1] == ("no_known_risk",)
        rule_4 = d.verdict == "green" and not rule_4b and not rule_5b
        if d.verdict == "green":
            assert [rule_4, rule_4b, rule_5b].count(True) == 1, p
            if rule_4:
                assert p.match_official or p.match_declared, p  # rule 4 needs a confirmed claim
        else:
            assert not rule_4b and not rule_5b, p


def test_v04_rule_4b_implies_its_preconditions() -> None:
    fired = 0
    for p in ALL4:
        d = decide(p)
        if d.reason_codes[:1] != ("registry_official_account",):
            continue
        fired += 1
        assert p.claim_absent and p.registry_match == "unique", p
        assert p.verified_evidence == p.historical_verified == p.unverified_evidence == 0, p
        assert d.contradiction_codes == () and p.screening_state == "absent", p
    assert fired > 0


def test_v04_with_a_claim_the_registry_match_changes_nothing() -> None:
    for p in ALL4:
        if not p.claim_absent:
            assert decide(p) == decide(dataclasses.replace(p, registry_match="none")), p


def test_v04_none_and_ambiguous_equal_the_0_3_table() -> None:
    """The 0.3 reference is `decide` itself with registry_match="none" (no 4b input)."""
    for p in ALL4:
        if p.registry_match == "unique":
            continue
        assert decide(p) == decide(dataclasses.replace(p, registry_match="none")), p
        d = decide(p)
        assert d.reason_codes[:1] != ("registry_official_account",), p


def test_v04_when_rule_4b_matches_the_lookup_status_changes_nothing() -> None:
    for p in ALL4:
        if decide(p).reason_codes[:1] == ("registry_official_account",):
            for status in LOOKUP_STATUSES:
                assert decide(dataclasses.replace(p, lookup_status=status)) == decide(p), p


def test_v04_the_other_0_3_invariants_still_hold() -> None:
    for p in ALL4:
        d = decide(p)
        if p.verified_evidence or p.historical_verified or d.contradiction_codes:
            assert d.verdict != "green", p
        if not p.claim_absent:
            assert d.reason_codes[:1] not in {("no_known_risk",), ("registry_official_account",)}, p
        if {"account_lookup_invalid", "account_lookup_failed"} & set(d.reason_codes):
            assert d.verdict == "grey", p


def test_lookup_may_change_is_defined_by_the_table() -> None:
    from fraudweave.safetransfer.policy import lookup_may_change

    for p in ALL4:
        expected = decide(dataclasses.replace(p, lookup_status="ok")) != decide(
            dataclasses.replace(p, lookup_status="not_attempted")
        )
        assert lookup_may_change(p) is expected, p


def test_lookup_may_change_implies_a_free_payee_that_no_rule_1_to_5_or_4b_decides() -> None:
    from fraudweave.safetransfer.policy import lookup_may_change

    changed = [p for p in ALL4 if lookup_may_change(p)]
    assert changed
    for p in changed:
        assert p.claim_absent, p
        d = decide(dataclasses.replace(p, lookup_status="not_attempted"))
        assert d.verdict == "grey", p  # rules 1-5 and 4b did not match


@pytest.mark.parametrize(
    ("kwargs", "expected"),
    [
        ({}, True),  # nothing known: the lookup could make it 5b green
        ({"registry_match": "unique"}, False),  # 4b decides
        ({"registry_match": "ambiguous"}, True),
        ({"verified_evidence": 1}, False),
        ({"historical_verified": 1}, False),
        ({"unverified_evidence": 1}, False),
        ({"org_claim": "unresolved"}, False),
        ({"screening_state": "invalid"}, False),
    ],
)
def test_lookup_may_change_spot_checks(kwargs: dict, expected: bool) -> None:
    from fraudweave.safetransfer.policy import lookup_may_change

    assert lookup_may_change(PolicyInput(**kwargs)) is expected
