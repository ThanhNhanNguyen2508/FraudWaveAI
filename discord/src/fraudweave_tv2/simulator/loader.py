"""Load TV2's scenario pack and fixtures for `/demo`.

The pack and fixtures are the same files `npc_runner` uses, so both tools always say the same
thing. On top of them `/demo` only: refuses non-synthetic accounts, gives the community report a
new account per run, and attaches the QR images stored next to this module.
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


def _require_synthetic(fixtures: dict[str, Any]) -> None:
    for key, item in fixtures.items():
        account = item.get("account_no")
        if account is None:
            continue
        account = str(account)
        if not _ACCOUNT.fullmatch(account) or not account.startswith(SYNTHETIC_PREFIX):
            raise ScenarioError(f"Fixture {key} is not a synthetic account")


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
    _require_synthetic(fixtures)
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
