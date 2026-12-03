"""B4 + B5: contradictions, soft signals, risk score and the Guardian tier.

The tier is decided by rules, the model only supplies *reading* (who speaks, what is asked, which
lure). The ScamShield principle: warn only when a message (1) speaks for an organisation or a role,
(2) asks the reader to act, and (3) the channel it gives is not that organisation's official
channel. Registry facts decide (3); when the registry cannot decide, the model's lure probability
and the soft signals decide, with lower tiers.

Tiers (contract glossary): 0 silent · 1 notify moderators · 2 public reply · 3 delete + reply.
A public tier (2-3) needs a registry contradiction or a confident model plus a soft signal,
because the Guardian target is zero public false alarms. Thresholds are [GIẢ ĐỊNH] starting
values, tuned with `scripts/eval_guardian.py`.
"""

from dataclasses import dataclass, field

from fraudweave.common.contracts import ClaimedRole, Contradiction, ScamType
from fraudweave.common.reasons import build_contradiction

from fraudweave_guardian import reasons
from fraudweave_guardian.claim_frame import FramePrediction
from fraudweave_guardian.indicators import Extracted, defang
from fraudweave_guardian.registry import Directory, OrgFacts
from fraudweave_guardian.roles import map_role
from fraudweave_guardian.textfold import fold_plain

POLICY_VERSION = "guardian-policy-0.1"

CLAIM_VOICES = frozenset({"speaks_as", "forwards_or_asks_verify"})
PRESSURE_SIGNALS = frozenset({"urgency", "threat", "secrecy", "authority"})
SENSITIVE_ACTIONS = frozenset({"give_otp_or_credentials", "install_app", "send_personal_docs"})
MONEY_ACTIONS = frozenset({"transfer_money", "give_otp_or_credentials"})
FUND_ROLES = frozenset({"teacher", "treasurer", "admin"})
NEW_ACCOUNT_DAYS = 7  # [GIẢ ĐỊNH] C9 thresholds
NEW_MEMBER_DAYS = 2

P_PUBLIC = 0.80  # model-only path to a public reply needs this and a soft signal or a channel
P_MOD = 0.50  # model-only path to a moderator notice
P_DELETE_WITH_HARD = 0.50  # a hard contradiction deletes only if the model agrees or a soft fires

_LURE_TO_SCAM_TYPE: dict[str, ScamType] = {
    "fake_fund_or_payee_change": "fake_fundraising",
    "fake_job": "job_task",
    "investment": "investment",
    "loan": "loan",
    "authority_impersonation": "impersonation_role",
    "account_locked_verify": "impersonation_org",
    "delivery_or_order": "impersonation_org",
    "tech_support_app": "impersonation_org",
    "fake_reward": "impersonation_org",
}


@dataclass(frozen=True, slots=True)
class SenderInfo:
    account_age_days: int | None = None
    joined_age_days: int | None = None


@dataclass(slots=True)
class Decision:
    tier: int
    risk_score: float
    contradictions: list[Contradiction] = field(default_factory=list)
    soft_signals: list[str] = field(default_factory=list)
    org: OrgFacts | None = None
    claimed_org_raw: str | None = None
    claimed_role: ClaimedRole | None = None
    scam_type: ScamType | None = None
    off_channel_accounts: list[str] = field(default_factory=list)
    asks_money: bool = False

    @property
    def has_claim(self) -> bool:
        return bool(self.org or self.claimed_org_raw or self.claimed_role)

    @property
    def hard(self) -> bool:
        return any(c.severity == "hard" for c in self.contradictions)


def implied_actions(frame: FramePrediction, extracted: Extracted) -> frozenset[str]:
    """Model actions plus the ones a channel implies (a link asks to click, an account to pay)."""
    actions = set(frame.actions()) | extracted.keyword_actions
    if extracted.has_link:
        actions.add("click_link")
    if extracted.phones:
        actions.add("call_number")
    if extracted.accounts or extracted.unbanked_account:
        actions.add("transfer_money")
    return frozenset(actions)


def _lookalike(host: str, brands: tuple[str, ...]) -> bool:
    flat = host.replace(".", "").replace("-", "")
    return any(b in flat for b in brands)


def _scam_type(
    lure: str, org: OrgFacts | None, role: ClaimedRole | None, *, fund: bool = False
) -> ScamType | None:
    if fund and org is None:
        return "fake_fundraising"
    if lure == "none":
        if org is not None:
            return "impersonation_org"
        return "impersonation_role" if role is not None else None
    mapped = _LURE_TO_SCAM_TYPE.get(lure)
    if mapped in (None, "impersonation_org") and org is None and role is not None:
        return "impersonation_role"
    return mapped or "other"


def decide(
    frame: FramePrediction,
    extracted: Extracted,
    directory: Directory,
    *,
    guild_hash: str | None,
    sender: SenderInfo,
) -> Decision:
    voice = frame.voice
    claims = voice in CLAIM_VOICES
    actions = implied_actions(frame, extracted)
    pressures = frame.pressures()
    p = frame.scam_probability

    # B1/B3: the claim and the facts about it
    org: OrgFacts | None = None
    claimed_org_raw: str | None = None
    claimed_role: ClaimedRole | None = None
    spans_org = frame.spans_of("ORG")
    if claims and spans_org:
        for span in spans_org:
            org = directory.find_org(span.text)
            if org is not None:
                break
        claimed_org_raw = org.name if org is not None else spans_org[0].text.strip()[:200]
    if claims and frame.spans_of("ROLE"):
        claimed_role = map_role(frame.spans_of("ROLE")[0].text)

    # B4: hard contradictions from the registry and group trust
    contradictions: list[Contradiction] = []
    off_channels: list[str] = []
    off_accounts: list[str] = []
    official_seen = False
    if org is not None:
        for host in extracted.domains:
            if org.owns_domain(host):
                official_seen = True
            elif org.domains:
                off_channels.append("domain")
        for phone in extracted.phones:
            if phone in org.hotlines:
                official_seen = True
            elif org.hotlines:
                off_channels.append("phone")
        for account in extracted.accounts:
            if account.recipient_key in org.official_account_keys:
                official_seen = True
            elif org.official_account_keys or "transfer" in org.never_asks:
                off_channels.append("account")
                off_accounts.append(account.recipient_key)
        if off_channels:
            contradictions.append(
                reasons.c1_off_channel(org.name, list(dict.fromkeys(off_channels)))
            )
        if "transfer" in org.never_asks and "transfer_money" in actions:
            contradictions.append(build_contradiction("C6", subject=org.name))

    brands: tuple[str, ...] = ()
    if org is not None:
        brands = org.brand_tokens()
    elif claimed_org_raw:
        token = fold_plain(claimed_org_raw).replace(" ", "")
        brands = (token,) if len(token) >= 4 and token.isascii() else ()
    for host in extracted.domains:
        if org is not None and org.owns_domain(host):
            continue
        punycode = "xn--" in host
        if punycode or (claims and brands and _lookalike(host, brands)):
            contradictions.append(
                reasons.c4_lookalike(
                    org.name if org else claimed_org_raw, defang(host), punycode=punycode
                )
            )
            break

    fund_claim = claimed_role in FUND_ROLES or frame.lure == "fake_fund_or_payee_change"
    if claims and guild_hash and extracted.accounts and fund_claim and org is None:
        declared = directory.group_fund_keys(guild_hash)
        if declared is not None:
            mismatched = [
                a.recipient_key for a in extracted.accounts if a.recipient_key not in declared
            ]
            if mismatched:
                contradictions.append(reasons.c1_off_channel("nhóm", ["account"], group_fund=True))
                off_accounts.extend(mismatched)
            else:
                official_seen = True

    # soft signals (C7-C9)
    soft: list[str] = []
    if pressures & PRESSURE_SIGNALS:
        contradictions.append(reasons.c7_pressure(sorted(pressures & PRESSURE_SIGNALS)))
        soft.append("C7")
    if actions & SENSITIVE_ACTIONS:
        contradictions.append(reasons.c8_sensitive(sorted(actions & SENSITIVE_ACTIONS)))
        soft.append("C8")
    if (sender.account_age_days is not None and sender.account_age_days < NEW_ACCOUNT_DAYS) or (
        sender.joined_age_days is not None and sender.joined_age_days < NEW_MEMBER_DAYS
    ):
        contradictions.append(reasons.c9_new_sender())
        soft.append("C9")

    decision = Decision(
        tier=0,
        risk_score=0.0,
        contradictions=contradictions,
        soft_signals=soft,
        org=org,
        claimed_org_raw=claimed_org_raw,
        claimed_role=claimed_role,
        scam_type=None,
        off_channel_accounts=list(dict.fromkeys(off_accounts)),
        asks_money=bool(actions & MONEY_ACTIONS),
    )

    # B5: tier
    hard = decision.hard
    channel = bool(extracted.accounts or extracted.domains or extracted.phones)
    tier = 0
    if voice in CLAIM_VOICES and actions:
        if hard:
            tier = 3 if (p >= P_DELETE_WITH_HARD or soft) else 2
        elif official_seen and not extracted.unbanked_account and p < P_PUBLIC:
            tier = 0  # it speaks for X and every channel it gives is X's own
        elif p >= P_PUBLIC and (soft or channel):
            tier = 2
        elif p >= P_MOD or (decision.has_claim and decision.asks_money and soft):
            tier = 2
        if voice == "forwards_or_asks_verify":
            tier = min(tier, 2)  # never delete a member's own "is this real?" question
    elif voice == "mentions":
        if any(c.code == "C4" for c in contradictions) or (p >= P_PUBLIC and channel):
            tier = 1
    elif (actions and p >= P_MOD) or ((actions & (MONEY_ACTIONS | SENSITIVE_ACTIONS)) and soft):
        tier = 2

    if (
        tier == 0
        and (not official_seen or extracted.unbanked_account)
        and (actions & (MONEY_ACTIONS | SENSITIVE_ACTIONS))
        and soft
    ):
        tier = 2
    decision.tier = tier

    hard_weight = 0.85 if hard else 0.0
    decision.risk_score = round(1 - (1 - p) * (1 - hard_weight) * (0.9 ** len(soft)), 4)
    if tier > 0 or decision.has_claim:
        decision.scam_type = (
            _scam_type(
                frame.lure, org, claimed_role, fund=fund_claim and decision.asks_money
            )
            or "other"
        )
    return decision
