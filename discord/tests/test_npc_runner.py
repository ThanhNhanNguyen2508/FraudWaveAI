from __future__ import annotations

import json
from pathlib import Path

import httpx
import pytest

from fraudweave_tv2.npc_runner import (
    extract_webhook_id,
    load_fixtures,
    load_scenario_pack,
    render_template,
    run_scenario,
    send_webhook_message,
    validate_webhook_url,
)

_DISCORD_ROOT = Path(__file__).resolve().parents[1]


def test_validate_webhook_url_accepts_discord_https_and_hides_secret_on_error() -> None:
    valid = "https://discord.com/api/webhooks/123456789012345678/secret-token_abc"
    assert validate_webhook_url(valid) == valid
    assert extract_webhook_id(valid) == 123456789012345678

    secret_marker = "super-secret-token-value"
    with pytest.raises(ValueError) as exc_info:
        validate_webhook_url(f"http://evil.example/api/webhooks/1/{secret_marker}")
    assert secret_marker not in str(exc_info.value)


def test_render_template_substitutes_and_rejects_missing_placeholders() -> None:
    fixtures = {"group_wrong": {"bank": "VCB", "account_no": "9990000000099"}}
    rendered = render_template(
        "Chuyển {{group_wrong.bank}} STK {{group_wrong.account_no}}", fixtures
    )
    assert rendered == "Chuyển VCB STK 9990000000099"

    with pytest.raises(ValueError, match="Missing fixture binding"):
        render_template("STK {{missing.account_no}}", fixtures)


def test_all_scenarios_render_cleanly_with_demo_fixtures() -> None:
    pack = load_scenario_pack(_DISCORD_ROOT / "fraudwave_discord_scenarios_v1.json")
    fixtures = load_fixtures(_DISCORD_ROOT / "demo_fixtures.json")

    scenario_ids = [s["id"] for s in pack["scenarios"]]
    assert scenario_ids == ["S01", "S02", "S03", "S04", "S05", "S06", "S07"]

    for sid in scenario_ids:
        lines: list[str] = []
        run_scenario(
            pack,
            fixtures,
            sid,
            speed=0,
            dry_run=True,
            no_pause=True,
            output_fn=lines.append,
        )
        joined = "\n".join(lines)
        assert "{{" not in joined
        assert "}}" not in joined


def test_send_webhook_message_posts_expected_payload() -> None:
    captured: list[dict[str, object]] = []

    def _handler(request: httpx.Request) -> httpx.Response:
        captured.append(json.loads(request.content.decode("utf-8")))
        return httpx.Response(204)

    client = httpx.Client(transport=httpx.MockTransport(_handler))
    try:
        send_webhook_message(
            client,
            "https://discord.com/api/webhooks/123456789012345678/test-token",
            username="Minh · NPC",
            content="Tin nhắn thử nghiệm",
        )
    finally:
        client.close()

    assert captured == [
        {
            "username": "Minh · NPC",
            "content": "Tin nhắn thử nghiệm",
            "allowed_mentions": {"parse": []},
        }
    ]
