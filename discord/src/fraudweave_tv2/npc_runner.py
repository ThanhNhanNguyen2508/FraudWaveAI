from __future__ import annotations

import argparse
import json
import os
import re
import sys
import time
from collections.abc import Callable, Mapping
from pathlib import Path
from typing import Any
from urllib.parse import urlsplit

import httpx
from dotenv import load_dotenv

_ALLOWED_WEBHOOK_HOSTS = frozenset(
    {
        "discord.com",
        "discordapp.com",
        "ptb.discord.com",
        "canary.discord.com",
    }
)
_WEBHOOK_PATH_RE = re.compile(r"^/api/webhooks/([0-9]+)/[A-Za-z0-9_.-]+$")
_PLACEHOLDER_RE = re.compile(r"\{\{([^{}]+)\}\}")


def validate_webhook_url(url: str) -> str:
    """Validate a Discord webhook URL without echoing secrets in error messages."""
    stripped = url.strip()
    if not stripped or "\r" in stripped or "\n" in stripped:
        raise ValueError("DISCORD_DEMO_WEBHOOK_URL must be configured")
    try:
        parsed = urlsplit(stripped)
    except ValueError:
        raise ValueError("DISCORD_DEMO_WEBHOOK_URL is not a valid URL") from None
    hostname = (parsed.hostname or "").lower()
    if (
        parsed.scheme != "https"
        or hostname not in _ALLOWED_WEBHOOK_HOSTS
        or parsed.username is not None
        or parsed.password is not None
        or parsed.query
        or parsed.fragment
        or not _WEBHOOK_PATH_RE.fullmatch(parsed.path)
    ):
        raise ValueError(
            "DISCORD_DEMO_WEBHOOK_URL must be an HTTPS Discord webhook URL "
            "(https://discord.com/api/webhooks/<id>/<token>)"
        )
    return stripped


def extract_webhook_id(webhook_url: str) -> int:
    """Extract the numeric webhook ID from a validated Discord webhook URL."""
    validated = validate_webhook_url(webhook_url)
    match = _WEBHOOK_PATH_RE.fullmatch(urlsplit(validated).path)
    if match is None:
        raise ValueError("Invalid Discord webhook URL path")
    return int(match.group(1))


def load_scenario_pack(path: Path) -> dict[str, Any]:
    """Load and minimally validate the scenario pack JSON."""
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict) or not isinstance(payload.get("scenarios"), list):
        raise ValueError("Scenario pack must be a JSON object with a scenarios list")
    return payload


def load_fixtures(path: Path) -> dict[str, dict[str, Any]]:
    """Load synthetic fixture bindings used to fill {{group.field}} placeholders."""
    payload = json.loads(path.read_text(encoding="utf-8"))
    if not isinstance(payload, dict):
        raise ValueError("Fixtures file must be a JSON object")
    fixtures: dict[str, dict[str, Any]] = {}
    for key, value in payload.items():
        if not isinstance(key, str) or not isinstance(value, Mapping):
            raise ValueError("Each fixture entry must map a group name to an object")
        fixtures[key] = dict(value)
    return fixtures


def render_template(text: str, fixtures: Mapping[str, Mapping[str, Any]]) -> str:
    """Substitute {{group.field}} placeholders from fixtures and fail on unresolved tokens."""

    def _replace(match: re.Match[str]) -> str:
        token = match.group(1).strip()
        if "." not in token:
            raise ValueError(f"Invalid placeholder format: {token}")
        group, field = token.split(".", 1)
        group_data = fixtures.get(group)
        if group_data is None or field not in group_data:
            raise ValueError(f"Missing fixture binding for placeholder: {token}")
        value = group_data[field]
        if value is None:
            raise ValueError(f"Empty fixture value for placeholder: {token}")
        if isinstance(value, (list, dict)):
            return json.dumps(value, ensure_ascii=False)
        return str(value)

    rendered = _PLACEHOLDER_RE.sub(_replace, text)
    if "{{" in rendered or "}}" in rendered:
        raise ValueError("Unresolved placeholder braces remain in rendered text")
    return rendered


def send_webhook_message(
    client: httpx.Client,
    webhook_url: str,
    *,
    username: str,
    content: str,
) -> None:
    """Post a single NPC message to Discord via webhook without logging the webhook URL."""
    payload = {
        "username": username[:80],
        "content": content,
        "allowed_mentions": {"parse": []},
    }
    try:
        response = client.post(webhook_url, json=payload)
        if response.status_code == 429:
            retry_after = 1.0
            try:
                data = response.json()
                if isinstance(data, Mapping) and isinstance(data.get("retry_after"), (int, float)):
                    retry_after = max(0.2, min(float(data["retry_after"]), 10.0))
            except ValueError:
                pass
            time.sleep(retry_after)
            response = client.post(webhook_url, json=payload)
    except httpx.HTTPError as exc:
        raise RuntimeError(f"Discord webhook request failed: {type(exc).__name__}") from None
    if not (200 <= response.status_code < 300):
        raise RuntimeError(f"Discord webhook request failed with HTTP {response.status_code}")


def list_scenarios(pack: Mapping[str, Any]) -> list[str]:
    """Format a human-readable list of scenarios in the pack."""
    lines: list[str] = []
    for scenario in pack.get("scenarios", []):
        if not isinstance(scenario, Mapping):
            continue
        sid = str(scenario.get("id", "?"))
        title = str(scenario.get("title_vi", ""))
        priority = str(scenario.get("priority", ""))
        npc_count = sum(
            1
            for step in scenario.get("steps", [])
            if isinstance(step, Mapping) and step.get("type") == "npc_message"
        )
        lines.append(f"{sid} [{priority}] - {title} ({npc_count} tin nhắn NPC)")
    return lines


def run_scenario(
    pack: Mapping[str, Any],
    fixtures: Mapping[str, Mapping[str, Any]],
    scenario_id: str,
    *,
    webhook_url: str | None = None,
    client: httpx.Client | None = None,
    speed: float = 1.0,
    dry_run: bool = False,
    no_pause: bool = False,
    input_fn: Callable[[str], str] = input,
    sleep_fn: Callable[[float], None] = time.sleep,
    output_fn: Callable[[str], None] = print,
) -> None:
    """Execute one scenario sequentially, sending NPC messages and pausing at user actions."""
    if speed < 0:
        raise ValueError("speed must be non-negative")
    scenarios = [
        item
        for item in pack.get("scenarios", [])
        if isinstance(item, Mapping) and item.get("id") == scenario_id
    ]
    if not scenarios:
        raise ValueError(f"Scenario not found: {scenario_id}")
    scenario = scenarios[0]
    actors = pack.get("actors", {})
    if not isinstance(actors, Mapping):
        actors = {}

    if not dry_run:
        if webhook_url is None:
            raise ValueError("webhook_url is required unless dry_run=True")
        validate_webhook_url(webhook_url)

    title_vi = str(scenario.get("title_vi", scenario_id))
    output_fn(f"=== Kịch bản {scenario_id}: {title_vi} ===")
    preconditions = scenario.get("preconditions", [])
    if isinstance(preconditions, list) and preconditions:
        output_fn("Điều kiện trước khi chạy:")
        for item in preconditions:
            output_fn(f"  - {render_template(str(item), fixtures)}")

    own_client = False
    active_client = client
    if not dry_run and active_client is None:
        active_client = httpx.Client(
            timeout=httpx.Timeout(20.0),
            headers={"User-Agent": "FraudWeave-Demo-NPC/0.1"},
        )
        own_client = True

    try:
        for step in scenario.get("steps", []):
            if not isinstance(step, Mapping):
                continue
            step_id = str(step.get("id", "?"))
            step_type = str(step.get("type", ""))

            if step_type == "npc_message":
                delay_ms = int(step.get("delay_ms", 0) or 0)
                if delay_ms > 0 and speed > 0:
                    sleep_fn((delay_ms / 1000.0) / speed)
                actor_key = str(step.get("actor", "member"))
                actor_info = actors.get(actor_key, {})
                username = (
                    str(actor_info.get("display_name", actor_key))
                    if isinstance(actor_info, Mapping)
                    else actor_key
                )
                content = render_template(str(step.get("text", "")), fixtures)
                if dry_run:
                    output_fn(f"[{step_id}] (DRY-RUN) {username}: {content}")
                else:
                    assert active_client is not None and webhook_url is not None
                    send_webhook_message(
                        active_client,
                        webhook_url,
                        username=username,
                        content=content,
                    )
                    output_fn(f"[{step_id}] {username} -> đã gửi")
                attachments = step.get("attachments", [])
                if isinstance(attachments, list) and attachments:
                    output_fn(
                        f"    (Lưu ý: bước [{step_id}] có đính kèm QR mẫu; "
                        "nếu cần test QR hãy gửi ảnh VietQR mẫu vào kênh.)"
                    )

            elif step_type == "user_action":
                instruction = render_template(str(step.get("instruction_vi", "")), fixtures)
                output_fn(f"[{step_id}] THAO TÁC NGƯỜI DÙNG: {instruction}")
                if not no_pause:
                    input_fn("    Nhấn Enter sau khi thao tác xong để tiếp tục...")

            elif step_type == "observe_guardian":
                ref = str(step.get("message_ref", "?"))
                output_fn(f"[{step_id}] QUAN SÁT GUARDIAN (cho tin nhắn {ref}):")
                checks = step.get("expected_checks", [])
                if isinstance(checks, list):
                    for check in checks:
                        output_fn(f"    - {render_template(str(check), fixtures)}")

            elif step_type == "observe_safetransfer":
                behavior = render_template(str(step.get("expected_behavior_vi", "")), fixtures)
                verdicts = step.get("expected_verdicts", [])
                verdict_text = (
                    ", ".join(render_template(str(v), fixtures) for v in verdicts)
                    if isinstance(verdicts, list)
                    else ""
                )
                output_fn(
                    f"[{step_id}] QUAN SÁT SAFETRANSFER "
                    f"(verdict kỳ vọng: {verdict_text}): {behavior}"
                )
    finally:
        if own_client and active_client is not None:
            active_client.close()

    output_fn(f"=== Hoàn tất kịch bản {scenario_id} ===")


def _default_project_root() -> Path:
    return Path(__file__).resolve().parents[2]


def main(argv: list[str] | None = None) -> int:
    project_root = _default_project_root()
    load_dotenv(dotenv_path=project_root / ".env", override=False)

    parser = argparse.ArgumentParser(
        prog="python -m fraudweave_tv2.npc_runner",
        description="Chạy kịch bản NPC trên Discord bằng Webhook",
    )
    parser.add_argument("scenario_id", nargs="?", help="Mã kịch bản cần chạy (ví dụ: S01)")
    parser.add_argument("--list", action="store_true", help="Liệt kê toàn bộ kịch bản")
    parser.add_argument(
        "--pack",
        type=Path,
        default=project_root / "fraudwave_discord_scenarios_v1.json",
        help="Đường dẫn file JSON kịch bản",
    )
    parser.add_argument(
        "--fixtures",
        type=Path,
        default=project_root / "demo_fixtures.json",
        help="Đường dẫn file JSON fixture giả lập",
    )
    parser.add_argument(
        "--speed",
        type=float,
        default=1.0,
        help="Tốc độ chạy delay_ms (ví dụ: 2.0 nhanh gấp đôi, 0 bỏ qua delay)",
    )
    parser.add_argument(
        "--dry-run",
        action="store_true",
        help="Chỉ in xem trước nội dung, không gửi tin nhắn thật lên Discord",
    )
    parser.add_argument(
        "--no-pause",
        action="store_true",
        help="Không dừng chờ Enter ở các bước thao tác người dùng",
    )
    args = parser.parse_args(argv)

    pack = load_scenario_pack(args.pack)
    if args.list:
        for line in list_scenarios(pack):
            print(line)
        return 0

    if not args.scenario_id:
        parser.error("Cần truyền mã kịch bản (ví dụ: S01) hoặc dùng --list")

    fixtures = load_fixtures(args.fixtures)
    webhook_url = None if args.dry_run else os.environ.get("DISCORD_DEMO_WEBHOOK_URL", "")
    try:
        run_scenario(
            pack,
            fixtures,
            args.scenario_id,
            webhook_url=webhook_url,
            speed=args.speed,
            dry_run=args.dry_run,
            no_pause=args.no_pause,
        )
    except (ValueError, RuntimeError) as exc:
        print(f"Lỗi: {exc}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
