"""SafeTransfer verdict policy: decision table `st-policy-0.4` (SPEC s4b, s4d; D-118).

Claim/account pairing (D-048): an org claim is confirmed only by the claimed org's official
account, a group claim only by the group's declared fund account; an official match of the
claimed org also exempts it from C3.

A pure function: no I/O, no clock, no randomness. The service gathers the facts (claim
resolution, matches, holder type, evidence counts, lookup status) and the policy maps them to a
verdict. First match wins:

    Order of effect: 1, 2, 3, 3b, 4, 5, 4b, 5b, 6 (4b sits after 5 so unverified reports are not
    bypassed, D-118).

    1   hard C2 / C3 / C6                              -> red    (lists every hard code, incl. C5)
    2   claim confirmed by its own account and active verified evidence
                                                       -> amber  registry_conflict (no C5)
    3   active verified evidence (C5)                  -> red
    3b  historical verified evidence (expired less than 730 days ago)
                                                       -> amber  historical_fraud_report
    4   claim confirmed by its own account             -> green
    5   unverified evidence, claimed org not in registry, or a graph lead on an account that is
        not any org's official account                  -> amber
    4b  no claim at all and the account is an official account of exactly one registry org
                                                       -> green  registry_official_account
    5b  no claim at all and the account lookup succeeded  -> green  no_known_risk
    6   otherwise                                      -> grey   no_data (+ a lookup reason)

`screening_expired` is appended to every verdict whose `screening_state` is invalid (P1: a red
verdict has no other reason codes). The lookup result is never an input of rules 1-5.
(Rule 0, a recipient that cannot be normalised, is an HTTP 422 raised before the policy runs.)
The graph lead (`network_lead`, FraudWave Atlas) is association, not evidence: it can turn grey
or `no_known_risk` into amber and nothing else. It never fires a contradiction or red, and never
touches a confirmed claim or a registry official account.
Soft signals C7-C9, memo pressure words and amount_band are deliberately not inputs
(D-039, SPEC s4).
"""

from collections.abc import Iterable
from dataclasses import dataclass, replace
from typing import Literal, get_args

from fraudweave.common.contracts import ClaimedRole, RecommendedAction, Verdict
from fraudweave.safetransfer.account_lookup import LookupStatus

POLICY_VERSION = "st-policy-0.4"  # D-118 (0.3: D-110, D-111; 0.2: D-041, D-048)
SCREENING_EXPIRED = "screening_expired"  # reason code for a screening_id that is not usable
NETWORK_ASSOCIATION = "network_association"  # reason code for a graph lead
NEVER_ASKS_TRANSFER = "transfer"  # D-038: the only never_asks token the MVP supports

C3_ROLES: frozenset[str] = frozenset({"org_staff", "bank_staff", "police"})  # D-036
GROUP_FUND_ROLES: frozenset[str] = frozenset({"teacher", "treasurer", "admin"})  # contract s6, C2

OrgClaim = Literal["none", "resolved", "unresolved"]  # unresolved = claimed but not in the registry
GroupClaim = Literal["none", "declared_accounts_only", "open"]  # open = payment_policy "none"
HolderType = Literal["personal", "organization", "unknown"]
HardCode = Literal["C2", "C3", "C5", "C6"]
ScreeningState = Literal["absent", "valid", "invalid"]
RegistryMatch = Literal["none", "unique", "ambiguous"]  # orgs in scope owning the account
PolicyLookupStatus = Literal[LookupStatus, "not_attempted"]  # the T-40 list, not repeated

# Lookup statuses that explain a grey verdict (rule 6); every other status adds no reason.
_LOOKUP_FAILED_STATUSES: frozenset[str] = frozenset(
    {"timeout", "quota_exhausted", "unavailable", "auth_error"}
)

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
    historical_verified: int = 0  # verified evidence expired less than 730 days ago (rule 3b)
    screening_state: ScreeningState = "absent"
    registry_match: RegistryMatch = "none"  # independent of the claim (SPEC s4d.1)
    lookup_status: PolicyLookupStatus = "not_attempted"  # only rules 5b and 6 read it
    network_lead: bool = False  # graph association with verified evidence; rule 5 only

    @property
    def claim_absent(self) -> bool:
        """True only when nothing was claimed and no screening_id was sent (SPEC s4b.3.2)."""
        return (
            self.org_claim == "none"
            and self.group_claim == "none"
            and self.claimed_role is None
            and self.screening_state == "absent"
        )

    def __post_init__(self) -> None:
        # Literal types are not enforced at runtime: a typo such as "Personal" would silently drop
        # C3 and could turn a red verdict green, so every enumerated value is checked here.
        _check_choice("org_claim", self.org_claim, get_args(OrgClaim))
        _check_choice("group_claim", self.group_claim, get_args(GroupClaim))
        _check_choice("holder_type", self.holder_type, get_args(HolderType))
        _check_choice("claimed_role", self.claimed_role, (None, *get_args(ClaimedRole)))
        _check_choice("screening_state", self.screening_state, get_args(ScreeningState))
        _check_choice("registry_match", self.registry_match, get_args(RegistryMatch))
        _check_choice("lookup_status", self.lookup_status, get_args(PolicyLookupStatus))
        for name in ("org_never_asks_transfer", "match_official", "match_declared", "network_lead"):
            if type(getattr(self, name)) is not bool:
                raise ValueError(f"{name} must be a bool")
        for name in ("verified_evidence", "unverified_evidence", "historical_verified"):
            if type(getattr(self, name)) is not int:
                raise ValueError(f"{name} must be an int")
        if self.match_official and self.org_claim != "resolved":
            raise ValueError("an official match needs a resolved org claim")
        if self.org_never_asks_transfer and self.org_claim != "resolved":
            raise ValueError("never_asks applies only to a resolved org")
        if self.match_declared and self.group_claim == "none":
            raise ValueError("a declared match needs a group claim")
        if min(self.verified_evidence, self.unverified_evidence, self.historical_verified) < 0:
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


def _lookup_reasons(status: str) -> tuple[str, ...]:
    if status == "account_invalid":
        return ("account_lookup_invalid",)
    if status in _LOOKUP_FAILED_STATUSES:
        return ("account_lookup_failed",)
    return ()  # unsupported_bank, not_applicable, disabled, not_attempted: nothing to say


def _decision(
    p: PolicyInput,
    verdict: Verdict,
    codes: tuple[HardCode, ...] = (),
    reasons: tuple[str, ...] = (),
) -> PolicyDecision:
    if p.screening_state == "invalid":
        reasons = (*reasons, SCREENING_EXPIRED)  # P1: set for every verdict, red included
    return PolicyDecision(verdict, _ACTION[verdict], codes, reasons)


def decide(p: PolicyInput) -> PolicyDecision:
    """Apply the decision table; the first matching rule wins.

    A red verdict from rule 1 or 3 returns no table reason_codes: its contradictions explain it
    (D-037, P1). Rule 3b adds only `historical_fraud_report` and, for a confirmed claim, the
    informational `matches_*` code, never the reasons of a lower rule (P2).
    """
    hard = _hard_codes(p)
    matched = _claim_confirmed(p)

    if {"C2", "C3", "C6"} & set(hard):  # rule 1: registry_conflict never hides these
        return _decision(p, "red", hard)
    if matched and p.verified_evidence:  # rule 2 (P4: no matches_* here)
        return _decision(p, "amber", reasons=("registry_conflict",))
    if p.verified_evidence:  # rule 3
        return _decision(p, "red", ("C5",))
    if p.historical_verified:  # rule 3b: an old confirmed warning beats a matching account
        history = ["historical_fraud_report"]
        if _org_confirmed(p):
            history.append("matches_official_account")
        if p.match_declared and matched:
            history.append("matches_declared_account")
        return _decision(p, "amber", reasons=tuple(history))
    if matched:  # rule 4: unverified reports alone never remove green
        reasons = []
        if _org_confirmed(p):
            reasons.append("matches_official_account")
        if p.match_declared:
            reasons.append("matches_declared_account")
        if p.unverified_evidence:
            reasons.append("unverified_reports_on_official")
        return _decision(p, "green", reasons=tuple(reasons))
    amber_reasons = []  # rule 5
    if p.unverified_evidence:
        amber_reasons.append("unverified_reports")
    if p.org_claim == "unresolved":
        amber_reasons.append("org_not_in_registry")
    if p.network_lead and p.registry_match == "none":
        amber_reasons.append(NETWORK_ASSOCIATION)
    if amber_reasons:
        return _decision(p, "amber", reasons=tuple(amber_reasons))
    if p.claim_absent and p.registry_match == "unique":  # rule 4b (D-118, SPEC s4d)
        return _decision(p, "green", reasons=("registry_official_account",))
    if p.claim_absent and p.lookup_status == "ok":  # rule 5b
        return _decision(p, "green", reasons=("no_known_risk",))
    return _decision(p, "grey", reasons=("no_data", *_lookup_reasons(p.lookup_status)))  # rule 6


def lookup_may_change(p: PolicyInput) -> bool:
    """True if a successful account lookup could change this decision (SPEC s4d.4).

    Derived from the table itself (compare `ok` with `not_attempted`), not from a hand-written
    list of rules, so it cannot drift when a rule is added.
    """
    return decide(replace(p, lookup_status="ok")) != decide(
        replace(p, lookup_status="not_attempted")
    )
