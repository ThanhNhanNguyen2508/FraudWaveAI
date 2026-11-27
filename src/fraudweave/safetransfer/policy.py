"""SafeTransfer verdict policy: decision table MVP v2 (SPEC s4; D-035..D-041, D-048; K04).

Claim/account pairing (D-048): an org claim is confirmed only by the claimed org's official
account, a group claim only by the group's declared fund account; an official match of the
claimed org also exempts it from C3.

A pure function: no I/O, no clock, no randomness. The service (T-19) gathers the facts (claim
resolution, matches, holder type, evidence counts) and the policy maps them to a verdict.
First match wins:

    1  hard C2 / C3 / C6                              -> red    (lists every hard code, incl. C5)
    2  claim confirmed by its own account and verified evidence -> amber registry_conflict (no C5)
    3  verified evidence (C5)                         -> red
    4  claim confirmed by its own account             -> green
    5  unverified evidence or claimed org not in registry -> amber
    6  otherwise                                      -> grey   no_data

(Rule 0, a recipient that cannot be normalised, is an HTTP 422 raised before the policy runs.)
Soft signals C7-C9, memo pressure words and amount_band are deliberately not inputs
(D-039, SPEC s4).
"""

from collections.abc import Iterable
from dataclasses import dataclass
from typing import Literal, get_args

from fraudweave.common.contracts import ClaimedRole, RecommendedAction, Verdict

POLICY_VERSION = "st-policy-0.2"  # D-041; D-048 lands before this version is first released
NEVER_ASKS_TRANSFER = "transfer"  # D-038: the only never_asks token the MVP supports

C3_ROLES: frozenset[str] = frozenset({"org_staff", "bank_staff", "police"})  # D-036
GROUP_FUND_ROLES: frozenset[str] = frozenset({"teacher", "treasurer", "admin"})  # contract s6, C2

OrgClaim = Literal["none", "resolved", "unresolved"]  # unresolved = claimed but not in the registry
GroupClaim = Literal["none", "declared_accounts_only", "open"]  # open = payment_policy "none"
HolderType = Literal["personal", "organization", "unknown"]
HardCode = Literal["C2", "C3", "C5", "C6"]

_ACTION: dict[Verdict, RecommendedAction] = {
    "red": "cancel",
    "amber": "verify_by_call",
    "grey": "verify_by_call",
    "green": "proceed",
}


@dataclass(frozen=True, slots=True)
class PolicyInput:
    """Facts about one transfer. Inconsistent combinations raise, so a bug cannot reach green."""

    org_claim: OrgClaim = "none"
    org_never_asks_transfer: bool = False  # resolved org's never_asks contains "transfer"
    group_claim: GroupClaim = "none"
    claimed_role: ClaimedRole | None = None
    holder_type: HolderType = "unknown"  # from name inquiry
    match_official: bool = False  # recipient_key is in the resolved org's official accounts
    match_declared: bool = False  # recipient_key is in the group's declared fund accounts
    verified_evidence: int = 0  # non-expired; simulation counted only in demo mode (service)
    unverified_evidence: int = 0

    def __post_init__(self) -> None:
        # Literal types are not enforced at runtime: a typo such as "Personal" would silently drop
        # C3 and could turn a red verdict green, so every enumerated value is checked here.
        _check_choice("org_claim", self.org_claim, get_args(OrgClaim))
        _check_choice("group_claim", self.group_claim, get_args(GroupClaim))
        _check_choice("holder_type", self.holder_type, get_args(HolderType))
        _check_choice("claimed_role", self.claimed_role, (None, *get_args(ClaimedRole)))
        for name in ("org_never_asks_transfer", "match_official", "match_declared"):
            if type(getattr(self, name)) is not bool:
                raise ValueError(f"{name} must be a bool")
        for name in ("verified_evidence", "unverified_evidence"):
            if type(getattr(self, name)) is not int:
                raise ValueError(f"{name} must be an int")
        if self.match_official and self.org_claim != "resolved":
            raise ValueError("an official match needs a resolved org claim")
        if self.org_never_asks_transfer and self.org_claim != "resolved":
            raise ValueError("never_asks applies only to a resolved org")
        if self.match_declared and self.group_claim == "none":
            raise ValueError("a declared match needs a group claim")
        if self.verified_evidence < 0 or self.unverified_evidence < 0:
            raise ValueError("evidence counts cannot be negative")


@dataclass(frozen=True, slots=True)
class PolicyDecision:
    verdict: Verdict
    recommended_action: RecommendedAction
    contradiction_codes: tuple[HardCode, ...]  # effective contradictions only (D-037)
    reason_codes: tuple[str, ...]  # codes with no Contradiction (D-032)
    policy_version: str = POLICY_VERSION


def _check_choice(name: str, value: object, allowed: tuple[object, ...]) -> None:
    if value not in allowed:
        raise ValueError(f"invalid {name}")


def never_asks_transfer(tokens: Iterable[str]) -> bool:
    """True if an org's never_asks list contains the exact `transfer` token (D-038)."""
    return NEVER_ASKS_TRANSFER in tokens


def _org_confirmed(p: PolicyInput) -> bool:
    # D-048: only an official account of the claimed org confirms an org claim
    return p.org_claim == "resolved" and p.match_official


def _claim_confirmed(p: PolicyInput) -> bool:
    """True if the account confirms the claim made (D-048 pairing).

    An org claim (resolved or not) is confirmed only by an official match; a declared group fund
    match never confirms it. Without an org claim, only a declared match confirms the group claim
    (an official match needs a resolved org claim, so it cannot confirm a group claim alone).
    """
    if p.org_claim != "none":
        return _org_confirmed(p)
    return p.match_declared


def _org_mismatch(p: PolicyInput) -> bool:
    return p.org_claim == "resolved" and not p.match_official


def _group_mismatch(p: PolicyInput) -> bool:
    strict_group = p.group_claim == "declared_accounts_only" and p.claimed_role in GROUP_FUND_ROLES
    return strict_group and not p.match_declared


def c2_uses_group_fund_wording(p: PolicyInput) -> bool:
    """True if C2 fired only on the group-fund branch, so its copy must name the group fund.

    The service passes this as `group_fund` to `build_contradiction` (T-19). When the org branch
    fired too, the org wording is kept: the account is not the claimed org's official one.
    """
    return _group_mismatch(p) and not _org_mismatch(p)


def _hard_codes(p: PolicyInput) -> tuple[HardCode, ...]:
    fired: list[HardCode] = []
    # D-048: each claim is checked against its own account list
    if _org_mismatch(p) or _group_mismatch(p):
        fired.append("C2")
    # D-048: a personal holder alone does not fire C3 on an official account of the claimed org
    c3_basis = p.org_claim == "resolved" or p.claimed_role in C3_ROLES
    if p.holder_type == "personal" and c3_basis and not _org_confirmed(p):
        fired.append("C3")
    if p.verified_evidence >= 1:
        fired.append("C5")
    if p.org_never_asks_transfer:
        fired.append("C6")
    return tuple(fired)


def _decision(
    verdict: Verdict, codes: tuple[HardCode, ...] = (), reasons: tuple[str, ...] = ()
) -> PolicyDecision:
    return PolicyDecision(verdict, _ACTION[verdict], codes, reasons)


def decide(p: PolicyInput) -> PolicyDecision:
    """Apply the decision table; the first matching rule wins.

    A red verdict from rule 1 or 3 returns no reason_codes: its contradictions explain it, and the
    first-match table stops before rule 5 (so e.g. org_not_in_registry is not added to a red).
    """
    hard = _hard_codes(p)
    matched = _claim_confirmed(p)

    if {"C2", "C3", "C6"} & set(hard):  # rule 1: registry_conflict never hides these
        return _decision("red", hard)
    if matched and p.verified_evidence:  # rule 2
        return _decision("amber", reasons=("registry_conflict",))
    if p.verified_evidence:  # rule 3
        return _decision("red", ("C5",))
    if matched:  # rule 4: unverified reports alone never remove green
        reasons = []
        if _org_confirmed(p):
            reasons.append("matches_official_account")
        if p.match_declared:
            reasons.append("matches_declared_account")
        if p.unverified_evidence:
            reasons.append("unverified_reports_on_official")
        return _decision("green", reasons=tuple(reasons))
    amber_reasons = []  # rule 5
    if p.unverified_evidence:
        amber_reasons.append("unverified_reports")
    if p.org_claim == "unresolved":
        amber_reasons.append("org_not_in_registry")
    if amber_reasons:
        return _decision("amber", reasons=tuple(amber_reasons))
    return _decision("grey", reasons=("no_data",))  # rule 6
