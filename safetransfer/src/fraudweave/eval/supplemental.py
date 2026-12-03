"""Supplemental eval (frozen for `st-policy-0.3`; T-41, D-110, D-111), run at service level.

Loads `contracts/fixtures/eval_v03/`, a frozen synthetic set of 118 cases whose labels were written
from SPEC s4b by two labelers and adjudicated (AI-assisted, not a held-out benchmark, not real-world
accuracy). Guards, all checked before the first case:
- every file in FREEZE.json must match its SHA-256 (a modified file is refused);
- the running policy must be the frozen one (`POLICY_VERSION == FREEZE.policy_version`), except
  in the explicit drift test (`allow_policy_mismatch`, T-42);
- the database name must end in `_test` and `orgs`, `groups` and `evidence` must be empty.

Each case builds its own state on the throwaway database: the world (orgs, groups, official and
declared accounts) once, then per case the evidence rows, a screening cache (valid, other mode,
expired, or nothing), the channel mapping (`v1` uses `v1_mode`; `web` maps `web_test_session`
true to `mode=demo` and false to `mode=live`, and the form claim to a `user_declared`
ClaimContext) and the lookup provider (`web` only: a `MockAccountLookup` returning
`lookup_provider_would_return`; `v1` never gets one). `TransferRiskService.assess` is called
directly with a fixed clock.

The web channel is exercised at service level only: HTTP `/web` coverage (form validation, copy,
fragment handling) is T-42. This module never writes a fixture file.
"""

import json
import secrets
from dataclasses import dataclass, field
from datetime import UTC, date, datetime, timedelta
from pathlib import Path
from typing import Any, Literal

from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import Engine, delete
from sqlalchemy.orm import Session

from fraudweave.api.errors import ApiError
from fraudweave.common.banks import resolve_bank
from fraudweave.common.contracts import (
    ClaimContext,
    Mode,
    NameInquiry,
    RecipientInput,
    TransferRiskRequest,
)
from fraudweave.common.hashing import recipient_key
from fraudweave.common.normalize import mask_account, normalize_account_number
from fraudweave.common.vietqr.parse import vietqr_account_number
from fraudweave.eval.dataset import REPO_ROOT, FreezeError, Outcome, text_sha256
from fraudweave.eval.runner import check_database
from fraudweave.safetransfer.account_lookup import MockAccountLookup
from fraudweave.safetransfer.claim_providers import InMemoryScreeningCache
from fraudweave.safetransfer.name_inquiry_mock import NameInquiryMock
from fraudweave.safetransfer.policy import POLICY_VERSION
from fraudweave.safetransfer.service import TransferRiskService, normalize_recipient
from fraudweave.storage.db import make_session_factory
from fraudweave.storage.models import (
    SCAM_TYPES,
    Evidence,
    Group,
    GroupFundAccount,
    Org,
    OrgOfficialAccount,
)

SUPPLEMENTAL_DIR = REPO_ROOT / "contracts" / "fixtures" / "eval_v03"
FREEZE_FILE = "FREEZE.json"
_LOOKUP_CLIENT = "eval-v03"
_HOLDER = "SYNTHETIC HOLDER"  # the mock's name for `ok`; never part of any outcome
_EXPIRED_AGE = timedelta(minutes=31)  # cache entries live 30 minutes (contract s7)


class _Model(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)


class _Account(_Model):
    bank: str
    account_no: str


class _EvidenceItem(_Model):
    ref: str
    recipient: _Account
    source: str
    status: str
    synthetic: bool
    retracted: bool
    expires_at: datetime
    expires_at_relative: str


class _CacheFact(_Model):
    result: Literal["valid", "other_mode", "expired", "unknown", "evicted", "malformed"]
    context: dict[str, Any] | None = None
    note: str | None = None


class _Case(_Model):
    id: str
    channel: Literal["web", "v1"]
    web_test_session: bool | None = None
    v1_mode: Mode | None = None
    request: dict[str, Any]
    qr_decoded_fact: dict[str, Any] | None = None  # a note for the reader, not used to run
    screening_cache_fact: _CacheFact | None = None
    evidence: list[_EvidenceItem]
    lookup_provider_would_return: str | None


class _CaseFile(_Model):
    evaluation_instant: datetime
    cases: list[_Case]


class _Expected(_Model):
    http_status: Literal[200, 422]
    verdict: str | None
    recommended_action: str | None
    error_code: str | None
    contradiction_codes: list[str]
    reason_codes: list[str]
    rule: str  # a label for the reader only: nothing is derived from it


class _Label(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    id: str
    expected: _Expected


class _LabelFile(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    policy_version: str
    labels: list[_Label]


class _WorldOrg(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    org_id: str
    name: str
    aliases: list[str]
    synthetic: bool
    never_asks: list[str]
    official_accounts: list[_Account]


class _WorldGroup(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    guild_hash: str
    synthetic: bool
    payment_policy: Literal["declared_accounts_only", "none"]
    declared_fund_accounts: list[_Account]


class _Holder(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    account: _Account
    holder_type: Literal["personal", "organization", "unknown"]


class _World(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    orgs: list[_WorldOrg]
    groups: list[_WorldGroup]
    name_inquiry_mock: list[_Holder]


class _Freeze(BaseModel):
    model_config = ConfigDict(extra="ignore", frozen=True)

    policy_version: str
    evaluation_instant: datetime
    case_count: int
    files: dict[str, str] = Field(min_length=1)


@dataclass(frozen=True, slots=True)
class Mismatch:
    case_id: str
    expected: dict[str, object]
    actual: dict[str, object]


@dataclass(frozen=True, slots=True)
class SupplementalResult:
    total: int
    matches: int
    mismatches: list[Mismatch]
    false_greens: list[str]  # expected non-green, observed green
    unexpected: dict[str, str] = field(default_factory=dict)  # case id -> why it could not run
    lookup_calls: dict[str, int] = field(default_factory=dict)  # case id -> provider calls (T-42)

    @property
    def passes(self) -> bool:
        return self.matches == self.total and not self.false_greens and not self.unexpected


class _CountingLookup:
    """Wraps the mock provider and counts calls, so a case reports whether a lookup was made."""

    def __init__(self, inner: MockAccountLookup) -> None:
        self._inner = inner
        self.calls = 0

    def lookup(self, *args: Any, **kwargs: Any) -> Any:
        self.calls += 1
        return self._inner.lookup(*args, **kwargs)

    def __repr__(self) -> str:
        return "_CountingLookup()"


@dataclass(frozen=True, slots=True)
class _Loaded:
    freeze: _Freeze
    cases: list[_Case]
    labels: dict[str, _Expected]
    world: _World


def _read(path: Path) -> object:
    return json.loads(path.read_text(encoding="utf-8"))


def load_supplemental(
    eval_dir: Path = SUPPLEMENTAL_DIR, *, allow_policy_mismatch: bool = False
) -> _Loaded:
    """Load the set; refuses a changed file, a changed file list or a policy mismatch.

    `allow_policy_mismatch` exists only for the drift test (frozen 0.3 labels on the live 0.4
    policy, as in `eval.runner`); it is never the default and no script sets it.
    """
    freeze_path = eval_dir / FREEZE_FILE
    if not freeze_path.is_file():
        raise FreezeError("the supplemental set has no FREEZE.json")
    freeze = _Freeze.model_validate(_read(freeze_path))
    present = sorted(
        p.relative_to(eval_dir).as_posix()
        for p in eval_dir.rglob("*")
        if p.is_file() and p.name != FREEZE_FILE
    )
    if present != sorted(freeze.files):
        raise FreezeError("the files in the supplemental folder differ from the frozen list")
    changed = [n for n, digest in freeze.files.items() if text_sha256(eval_dir / n) != digest]
    if changed:
        raise FreezeError(f"frozen files changed: {changed}")
    if freeze.policy_version != POLICY_VERSION and not allow_policy_mismatch:
        raise FreezeError(
            f"labels are frozen for {freeze.policy_version}, policy is {POLICY_VERSION}"
        )
    case_file = _CaseFile.model_validate(_read(eval_dir / "cases.json"))
    label_file = _LabelFile.model_validate(_read(eval_dir / "labels.json"))
    labels = {label.id: label.expected for label in label_file.labels}
    ids = [case.id for case in case_file.cases]
    if len(ids) != freeze.case_count or set(ids) != set(labels) or len(set(ids)) != len(ids):
        raise FreezeError("labels must cover every case id exactly once")
    if label_file.policy_version != freeze.policy_version:
        raise FreezeError("labels and freeze name different policy versions")
    world = _World.model_validate(_read(eval_dir / "world.json"))
    return _Loaded(freeze=freeze, cases=case_file.cases, labels=labels, world=world)


def _key(account: _Account, hmac_key: bytes) -> tuple[str, str]:
    """(recipient_key, masked display); the digits stay in this function."""
    bank = resolve_bank(account.bank)
    digits = normalize_account_number(account.account_no)
    return recipient_key(bank.bank_bin, digits, hmac_key), mask_account(digits)


def _build_world(engine: Engine, world: _World, hmac_key: bytes) -> NameInquiryMock:
    with Session(engine) as session, session.begin():
        for org in world.orgs:
            session.add(
                Org(
                    org_id=org.org_id,
                    name=org.name,
                    aliases=org.aliases,
                    domains=[],
                    hotlines=[],
                    never_asks=org.never_asks,
                    source_url=f"https://example.invalid/eval/{org.org_id}",
                    verified_at=date(2026, 12, 1),
                    is_synthetic=org.synthetic,
                )
            )
        for group in world.groups:
            session.add(
                Group(
                    guild_hash=group.guild_hash,
                    payment_policy=group.payment_policy,
                    updated_at=datetime(2026, 12, 1, tzinfo=UTC),
                    is_synthetic=group.synthetic,
                )
            )
        session.flush()
        for org in world.orgs:
            for account in org.official_accounts:
                key, masked = _key(account, hmac_key)
                session.add(
                    OrgOfficialAccount(org_id=org.org_id, recipient_key=key, account_masked=masked)
                )
        for group in world.groups:
            for account in group.declared_fund_accounts:
                key, masked = _key(account, hmac_key)
                session.add(
                    GroupFundAccount(
                        guild_hash=group.guild_hash, recipient_key=key, account_masked=masked
                    )
                )
    holders = {
        _key(h.account, hmac_key)[0]: NameInquiry(
            holder_name_masked="***", holder_type=h.holder_type, source="mock"
        )
        for h in world.name_inquiry_mock
    }
    return NameInquiryMock(holders)


def _store_evidence(
    engine: Engine, items: list[_EvidenceItem], hmac_key: bytes, instant: datetime
) -> None:
    with Session(engine) as session, session.begin():
        session.execute(delete(Evidence))
        for index, item in enumerate(items):
            key, masked = _key(item.recipient, hmac_key)
            session.add(
                Evidence(
                    indicator_type="account",
                    indicator_key=key,
                    indicator_display=masked,
                    # one scam type per item, so two items on one account never share a dedup key
                    scam_type=SCAM_TYPES[index % len(SCAM_TYPES)],
                    source=item.source,
                    status="retracted" if item.retracted else item.status,
                    source_url="https://example.invalid/eval/warning"
                    if item.source == "public_warning"
                    else None,
                    distinct_reporters=1,
                    first_seen=instant - timedelta(days=900),
                    last_seen=instant - timedelta(days=900),
                    expires_at=item.expires_at,
                    is_synthetic=item.synthetic,
                )
            )


def _claim(case: _Case) -> ClaimContext | None:
    claim = case.request.get("claim")
    if not claim:
        return None
    return ClaimContext(**{"source": "user_declared", **claim})


def _mode(case: _Case) -> Mode:
    if case.channel == "v1":
        if case.v1_mode is None:
            raise ValueError("a v1 case needs v1_mode")
        return case.v1_mode
    return "demo" if case.web_test_session else "live"


def _request(case: _Case) -> TransferRiskRequest:
    return TransferRiskRequest(
        recipient=RecipientInput(**case.request["recipient"]),
        amount_band="1m_10m",  # the band never changes a verdict (D-039)
        screening_id=case.request.get("screening_id"),
        claim_context=_claim(case),
        mode=_mode(case),
    )


def _cache_for(case: _Case, mode: Mode, instant: datetime) -> InMemoryScreeningCache:
    cache = InMemoryScreeningCache()
    fact = case.screening_cache_fact
    screening_id = case.request.get("screening_id")
    if fact is None or not screening_id:
        return cache
    other: Mode = "live" if mode == "demo" else "demo"
    context = ClaimContext(**(fact.context or {"source": "discord_message"}))
    if fact.result == "valid":
        cache.put(screening_id, context, instant, mode=mode)
    elif fact.result == "other_mode":
        cache.put(screening_id, context, instant, mode=other)
    elif fact.result == "expired":
        cache.put(screening_id, context, instant - _EXPIRED_AGE, mode=mode)
    return cache  # unknown, evicted, malformed: nothing is stored under the id


def _provider(case: _Case, request: TransferRiskRequest, hmac_key: bytes) -> _CountingLookup | None:
    """`web` only: a mock that answers the frozen `lookup_provider_would_return`."""
    answer = case.lookup_provider_would_return
    if case.channel != "web" or answer is None:
        return None
    try:
        recipient = normalize_recipient(request.recipient, hmac_key)
    except ApiError:
        return None  # a 422 never reaches the lookup
    payload = request.recipient.vietqr_payload
    digits = (
        vietqr_account_number(payload)
        if payload
        else normalize_account_number(request.recipient.account_no or "")
    )
    return _CountingLookup(
        MockAccountLookup({(recipient.bank_bin, digits): _HOLDER if answer == "ok" else answer})
    )


def _observe(
    service: TransferRiskService, case: _Case, request: TransferRiskRequest, hmac_key: bytes
) -> tuple[Outcome, int]:
    """The outcome and how many times the lookup provider was called for this case."""
    provider = _provider(case, request, hmac_key)
    try:
        response = service.assess(
            request,
            f"eval_{case.id}",
            account_lookup=provider,
            lookup_client=_LOOKUP_CLIENT,
        )
    except ApiError as exc:
        if exc.status_code == 422:
            return Outcome(http_status=422, error_code=exc.code.value), 0  # type: ignore[arg-type]
        raise
    calls = provider.calls if provider is not None else 0
    return Outcome(
        http_status=200,
        verdict=response.verdict,
        recommended_action=response.recommended_action,
        contradiction_codes=[c.code for c in response.contradictions],
        reason_codes=list(response.reason_codes),
    ), calls


def _as_dict(outcome: Outcome | _Expected) -> dict[str, object]:
    return {
        "http_status": outcome.http_status,
        "verdict": outcome.verdict,
        "recommended_action": outcome.recommended_action,
        "error_code": outcome.error_code,
        "contradiction_codes": sorted(outcome.contradiction_codes),
        "reason_codes": sorted(outcome.reason_codes),
    }


def run_supplemental(
    engine: Engine,
    eval_dir: Path = SUPPLEMENTAL_DIR,
    *,
    loaded: _Loaded | None = None,
    allow_policy_mismatch: bool = False,
) -> SupplementalResult:
    """Run every case on the empty test database and compare the six outcome fields.

    A caller that already loaded (and so verified) the set may pass it as `loaded`.
    `allow_policy_mismatch` runs the frozen labels on the live policy (drift test only).
    """
    loaded = loaded or load_supplemental(eval_dir, allow_policy_mismatch=allow_policy_mismatch)
    check_database(engine)
    hmac_key = secrets.token_hex(32).encode()  # per run: every record is synthetic
    instant = loaded.freeze.evaluation_instant
    holders = _build_world(engine, loaded.world, hmac_key)
    factory = make_session_factory(engine)
    mismatches: list[Mismatch] = []
    false_greens: list[str] = []
    unexpected: dict[str, str] = {}
    lookup_calls: dict[str, int] = {}
    matches = 0
    for case in loaded.cases:
        try:
            request = _request(case)
            _store_evidence(engine, case.evidence, hmac_key, instant)
            service = TransferRiskService(
                factory,
                hmac_key,
                holders,
                _cache_for(case, request.mode, instant),
                clock=lambda: instant,
            )
            observed, lookup_calls[case.id] = _observe(service, case, request, hmac_key)
        except Exception as exc:  # noqa: BLE001  (a case that cannot run is reported, never skipped)
            unexpected[case.id] = type(exc).__name__
            continue
        expected = loaded.labels[case.id]
        actual, wanted = _as_dict(observed), _as_dict(expected)
        if actual == wanted:
            matches += 1
        else:
            mismatches.append(Mismatch(case.id, wanted, actual))
        if expected.verdict != "green" and observed.verdict == "green":
            false_greens.append(case.id)
    return SupplementalResult(
        total=len(loaded.cases),
        matches=matches,
        mismatches=mismatches,
        false_greens=false_greens,
        unexpected=unexpected,
        lookup_calls=lookup_calls,
    )


def render_supplemental_report(result: SupplementalResult, policy_version: str) -> str:
    """A short plain-text report; starts with the synthetic warning (from `fraudweave.eval`)."""
    from fraudweave.eval import SYNTHETIC_WARNING

    lines = [
        f"> {SYNTHETIC_WARNING}",
        "",
        f"Supplemental eval, {policy_version}: {result.matches}/{result.total} cases match.",
        f"False green (expected non-green, got green): {len(result.false_greens)}"
        + (f" {result.false_greens}" if result.false_greens else ""),
    ]
    total_calls = sum(result.lookup_calls.values())
    cases_with_calls = sum(1 for n in result.lookup_calls.values() if n > 0)
    lines.append(f"Provider calls: {total_calls} total, {cases_with_calls} cases with calls")
    if result.unexpected:
        lines.append(f"Could not run: {dict(result.unexpected)}")
    for m in result.mismatches:
        lines.append(f"MISMATCH {m.case_id}: expected {m.expected} got {m.actual}")
    return "\n".join(lines) + "\n"
