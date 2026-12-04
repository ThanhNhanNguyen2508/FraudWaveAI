"""Load TV2's scenario pack and fixtures for `/demo`.

The pack and fixtures are the same files `npc_runner` uses, so both tools always say the same
thing. On top of them `/demo` only: refuses non-synthetic accounts (except an account an
organisation published itself, flagged `real_published` with its source, that no step reports or
confirms), gives the community report a new account per run, and attaches the QR images stored
next to this module.
"""

from __future__ import annotations

import re
import time
from collections.abc import Callable
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from fraudweave_tv2.npc_runner import load_fixtures, load_scenario_pack, render_template

PROJECT_ROOT = Path(__file__).resolve().parents[3]
PACK_NAME = "fraudwave_discord_scenarios_v1.json"
FIXTURES_NAME = "demo_fixtures.json"
ASSET_DIR = Path(__file__).resolve().parent / "assets"
SYNTHETIC_PREFIX = "999000"
STEP_TYPES = frozenset({"npc_message", "observe_guardian", "user_action", "observe_safetransfer"})
# The pack's name would read as a verified identity; the webhook is not one.
_ACTOR_NAMES = {"fund_anchor": "Thủ quỹ · NPC"}
_ACCOUNT = re.compile(r"[0-9]{6,19}")
_EVIDENCE_ACTIONS = frozenset({"discord_report", "discord_confirm"})


class ScenarioError(ValueError):
    """A scenario cannot run: missing fixture, missing asset or unsafe account."""


@dataclass(frozen=True)
class Scenario:
    id: str
    title: str
    steps: tuple[dict[str, Any], ...]
    actors: dict[str, str]
    fixtures: dict[str, Any]


def _pack(root: Path) -> dict[str, Any]:
    try:
        return load_scenario_pack(root / PACK_NAME)
    except (OSError, ValueError):
        raise ScenarioError(f"Cannot read {PACK_NAME}") from None


def _fixtures(root: Path) -> dict[str, Any]:
    try:
        return load_fixtures(root / FIXTURES_NAME)
    except (OSError, ValueError):
        raise ScenarioError(f"Cannot read {FIXTURES_NAME}") from None


def scenario_titles(root: Path = PROJECT_ROOT) -> list[tuple[str, str]]:
    return [(item["id"], item["title_vi"]) for item in _pack(root)["scenarios"]]


def fresh_account(now: float) -> str:
    """A new synthetic account per run, so evidence from an earlier run cannot leak in."""
    return f"{SYNTHETIC_PREFIX}{int(now) % 100_000_000:08d}"


def _bind(value: Any, fixtures: dict[str, Any]) -> Any:
    if isinstance(value, str):
        try:
            return render_template(value, fixtures)
        except ValueError as exc:
            raise ScenarioError(str(exc)) from None
    if isinstance(value, list):
        return [_bind(item, fixtures) for item in value]
    if isinstance(value, dict):
        return {key: _bind(item, fixtures) for key, item in value.items()}
    return value


def asset_path(key: str, asset_dir: Path = ASSET_DIR) -> Path:
    path = (asset_dir / f"{key}.png").resolve()
    if not path.is_relative_to(asset_dir.resolve()) or not path.is_file():
        raise ScenarioError(f"Missing QR image for {key}")
    return path


def _evidence_fixtures(pack: dict[str, Any]) -> set[str]:
    """Fixtures a scenario reports or confirms: these write evidence, so they must be synthetic."""
    return {
        step.get("recipient_fixture")
        for scenario in pack["scenarios"]
        for step in scenario["steps"]
        if step.get("action") in _EVIDENCE_ACTIONS
    }


def _is_published_real(item: dict[str, Any]) -> bool:
    """A real account an organisation published itself, with its source: read-only checks only."""
    source = str(item.get("source_url") or "")
    return (
        item.get("real_published") is True
        and bool(str(item.get("org_name") or "").strip())
        and source.startswith("https://")
    )


def published_fixtures(scenario: Scenario) -> dict[str, dict[str, Any]]:
    """The real published accounts this scenario uses, so its intro can say they are real."""
    used = {step.get("recipient_fixture") for step in scenario.steps}
    used |= {a.get("fixture") for step in scenario.steps for a in step.get("attachments", [])}
    return {
        key: item
        for key, item in scenario.fixtures.items()
        if key in used and _is_published_real(item)
    }


def _require_synthetic(fixtures: dict[str, Any], evidence_keys: set[str]) -> None:
    """Every account is synthetic, except a published one that no step reports or confirms."""
    for key, item in fixtures.items():
        account = item.get("account_no")
        if account is None:
            continue
        account = str(account)
        if not _ACCOUNT.fullmatch(account):
            raise ScenarioError(f"Fixture {key} is not a valid account")
        if account.startswith(SYNTHETIC_PREFIX):
            continue
        if not _is_published_real(item):
            raise ScenarioError(f"Fixture {key} is not a synthetic account")
        if key in evidence_keys or key == "community_report":
            raise ScenarioError(f"Fixture {key} is a real account and cannot be reported")


def load_scenario(
    scenario_id: str,
    root: Path = PROJECT_ROOT,
    *,
    clock: Callable[[], float] = time.time,
) -> Scenario:
    pack = _pack(root)
    fixtures = _fixtures(root)
    if "community_report" in fixtures:
        fixtures["community_report"]["account_no"] = fresh_account(clock())
    _require_synthetic(fixtures, _evidence_fixtures(pack))
    raw = next((item for item in pack["scenarios"] if item["id"] == scenario_id), None)
    if raw is None:
        raise ScenarioError("Unknown scenario")
    steps = _bind(raw["steps"], fixtures)
    actors = {key: item["display_name"] for key, item in pack["actors"].items()}
    actors.update({key: name for key, name in _ACTOR_NAMES.items() if key in actors})
    for step in steps:
        if step.get("type") not in STEP_TYPES:
            raise ScenarioError("Unknown step type")
        if step["type"] != "npc_message":
            continue
        if step.get("actor") not in actors:
            raise ScenarioError("Unknown actor")
        for attachment in step.get("attachments", []):
            asset_path(attachment["fixture"])
    return Scenario(raw["id"], raw["title_vi"], tuple(steps), actors, fixtures)
