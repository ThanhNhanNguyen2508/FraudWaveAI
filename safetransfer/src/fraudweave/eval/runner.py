"""Run the frozen eval set over HTTP (ASGI) against an isolated test database (T-24).

Guards, all checked before the first request:
- the set must be frozen and unchanged (FREEZE.json), so the policy never runs on unfrozen labels;
- the running policy must be the frozen one (D-067: `st-policy-0.2`), and every response must
  carry that version, or the case is reported as unexpected. Since T-41 the live policy is 0.3,
  so this runner refuses to run (the 0.2 baseline is kept in eval_history/r2-d071/); only the
  drift test bypasses the guard, explicitly;
- the database name must end in `_test` and its `orgs`, `groups` and `evidence` tables must be
  empty (child tables hang off these; `audit_log` is not checked, it never affects a verdict).

Seeds are applied at the frozen ages before the frozen evaluation instant, and the service clock
is pinned to that instant, so evidence expiry is reproducible on any day. Requests are sent as
the validated model re-serialised (identical to the file today), so the set cannot hold a
schema-error (400) case. The runner reads labels only to report on them and writes no file.
"""

import secrets
from collections.abc import Mapping
from dataclasses import dataclass
from datetime import timedelta
from pathlib import Path

from fastapi.testclient import TestClient
from pydantic import ValidationError
from sqlalchemy import Engine, func, select
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from fraudweave.api.main import create_app
from fraudweave.api.rate_limit import RateLimiter
from fraudweave.config import Settings
from fraudweave.eval.dataset import (
    EVAL_DIR,
    EvalSet,
    FreezeError,
    Outcome,
    external_drift,
    load_eval_set,
)
from fraudweave.safetransfer.claim_providers import InMemoryScreeningCache
from fraudweave.safetransfer.name_inquiry_mock import NameInquiryMock
from fraudweave.safetransfer.policy import POLICY_VERSION
from fraudweave.safetransfer.service import TransferRiskService
from fraudweave.storage.db import make_session_factory
from fraudweave.storage.models import Evidence, Group, Org
from fraudweave.storage.seed import apply_seed, load_seed

TEST_DATABASE_SUFFIX = "_test"
_API_KEY_CLIENT = "eval"
_UNUSED_DATABASE_URL = "postgresql://unused.invalid/unused"  # the service is injected


class EvalDatabaseError(RuntimeError):
    """The target database is not an empty, isolated test database."""


@dataclass(frozen=True, slots=True)
class RunResult:
    eval_set: EvalSet
    observed: dict[str, Outcome]
    unexpected: dict[str, str]  # case id -> why it could not be scored (counted wrong)
    drift: list[str]  # product files the labels depend on that changed since the freeze


def check_database(engine: Engine) -> None:
    """Refuse anything but an empty database whose name ends in `_test`."""
    name = make_url(engine.url).database or ""
    if not name.endswith(TEST_DATABASE_SUFFIX):
        raise EvalDatabaseError(f"the eval needs a database ending in {TEST_DATABASE_SUFFIX}")
    with Session(engine) as session:
        for model in (Org, Group, Evidence):
            if session.scalar(select(func.count()).select_from(model)):
                raise EvalDatabaseError("the eval database must be empty before a run")


def _seed(engine: Engine, eval_set: EvalSet, eval_dir: Path, hmac_key: bytes) -> None:
    instant = eval_set.freeze.evaluation_instant
    with Session(engine) as session, session.begin():
        for batch, days in eval_set.freeze.seed_ages_days.items():
            seed = load_seed(eval_dir / "seed" / batch)
            apply_seed(session, seed, hmac_key, now=instant - timedelta(days=days))


def _outcome(status: int, body: Mapping[str, object]) -> Outcome:
    if status == 422:
        error = body.get("error")
        code = error.get("code") if isinstance(error, dict) else None
        return Outcome(http_status=422, error_code=code)  # type: ignore[arg-type]
    contradictions = body.get("contradictions") or []
    return Outcome(
        http_status=200,
        verdict=body.get("verdict"),  # type: ignore[arg-type]
        recommended_action=body.get("recommended_action"),  # type: ignore[arg-type]
        contradiction_codes=[c["code"] for c in contradictions],  # type: ignore[index, union-attr]
        reason_codes=list(body.get("reason_codes") or []),  # type: ignore[call-overload]
    )


def run_eval(
    engine: Engine, eval_dir: Path = EVAL_DIR, *, allow_policy_mismatch: bool = False
) -> RunResult:
    """Seed the empty test database, send every case over HTTP and collect the outcomes.

    `allow_policy_mismatch` exists only for the T-41 drift test, which runs the frozen 0.2 cases
    on the live 0.3 policy to list what changed. It is never the default and no script sets it;
    responses are then checked against the running policy instead of the frozen one.
    """
    eval_set = load_eval_set(eval_dir)  # raises FreezeError before anything else happens
    frozen_version = eval_set.freeze.policy_version
    if frozen_version != POLICY_VERSION and not allow_policy_mismatch:
        raise FreezeError(f"labels are frozen for {frozen_version}, the policy is {POLICY_VERSION}")
    expected_version = POLICY_VERSION if allow_policy_mismatch else frozen_version
    check_database(engine)
    hmac_key = secrets.token_hex(32).encode()  # per run: every record is synthetic
    _seed(engine, eval_set, eval_dir, hmac_key)
    instant = eval_set.freeze.evaluation_instant
    service = TransferRiskService(
        make_session_factory(engine),
        hmac_key,
        NameInquiryMock.from_file(eval_dir / "holders.json", hmac_key),
        InMemoryScreeningCache(),  # empty: every screening_id in the set is unknown
        clock=lambda: instant,
    )
    api_key = secrets.token_urlsafe(24)
    settings = Settings(
        database_url=_UNUSED_DATABASE_URL, hmac_key=hmac_key, api_keys={_API_KEY_CLIENT: api_key}
    )
    app = create_app(
        settings=settings,
        service=service,
        rate_limiter=RateLimiter(limit=len(eval_set.cases) + 1),
    )
    observed: dict[str, Outcome] = {}
    unexpected: dict[str, str] = {}
    with TestClient(app, headers={"X-API-Key": api_key}) as client:
        for case in eval_set.cases:
            body = case.request.model_dump(mode="json", exclude_none=True)
            response = client.post("/v1/transfer-risk", json=body)
            if response.status_code not in (200, 422):
                unexpected[case.id] = f"HTTP {response.status_code}"
                continue
            data = response.json()
            if response.status_code == 200 and data.get("policy_version") != expected_version:
                unexpected[case.id] = f"policy_version {data.get('policy_version')}"
                continue
            try:
                observed[case.id] = _outcome(response.status_code, data)
            except ValidationError:
                unexpected[case.id] = f"HTTP {response.status_code} with an unknown body shape"
    drift = external_drift(eval_set.freeze)
    return RunResult(eval_set=eval_set, observed=observed, unexpected=unexpected, drift=drift)
