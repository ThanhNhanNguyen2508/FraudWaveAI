"""S02 must reach RED and S06 GREEN through the real pipeline; these pin the inputs that do it.

Production probe (2026-12-04): Guardian's NER cuts "EVN-demo" to the span "EVN-", which matches
no registry name, so S02 lost C1 (Tier 0) and both checks fell to amber `org_not_in_registry`.
"Điện lực demo", a registered alias of the same synthetic org, resolves: S02 is Tier 2 C1 and RED
(C2). S06 now uses the account Công ty Điện lực Tây Ninh published (dataset T34-033): GREEN.
"""

from __future__ import annotations

import hashlib
import json

import pytest
from test_simulator import (  # noqa: F401  (_no_delay is an autouse fixture)
    _check_cog,
    _cog,
    _interaction,
    _last_view,
    _no_delay,
    _run_until_checkpoint,
)

from fraudweave_tv2.simulator.loader import (
    FIXTURES_NAME,
    PACK_NAME,
    PROJECT_ROOT,
    ScenarioError,
    asset_path,
    load_scenario,
    published_fixtures,
)
from fraudweave_tv2.simulator.outcomes import ScreenOutcome

T34_033_SHA256 = "256125ffcc752446614a34f2fdb7f250dc67f9bd1d3668d490b42bbb52c2d9f2"


def _npc_text(scenario_id: str, step_id: str) -> str:
    scenario = load_scenario(scenario_id)
    return next(step["text"] for step in scenario.steps if step["id"] == step_id)


# --- S02 -------------------------------------------------------------------------------------


def test_s02_names_the_org_by_an_alias_the_ner_extracts_whole() -> None:
    text = _npc_text("S02", "m2")
    assert "Điện lực demo" in text
    assert "EVN-demo" not in text  # cut to "EVN-" by the NER: no C1, amber instead of red
    assert "VCB STK 9990000000088" in text


def test_s02_charity_name_is_a_registry_alias_of_the_synthetic_org() -> None:
    seed = PROJECT_ROOT.parent / "safetransfer/data/seed/orgs.json"
    if not seed.is_file():
        pytest.skip("safetransfer seed is not next to discord/")
    orgs = json.loads(seed.read_text(encoding="utf-8"))["orgs"]
    org = next(o for o in orgs if o["org_id"] == "evn_demo")
    fixtures = load_scenario("S02").fixtures

    def fold(value: str) -> str:
        import unicodedata

        value = value.replace("Đ", "D").replace("đ", "d")
        plain = unicodedata.normalize("NFD", value)
        return "".join(c for c in plain if unicodedata.category(c) != "Mn").lower()

    assert fixtures["charity"]["registry_name"] == org["name"]
    assert fold(fixtures["charity"]["name"]) in {fold(x) for x in (org["name"], *org["aliases"])}
    official = {a["account_no"] for a in org["official_accounts"]}
    assert fixtures["charity_wrong"]["account_no"] not in official  # so the check is RED (C2)


async def test_s02_check_sends_the_real_screening_id_and_the_wrong_qr_in_demo_scope() -> None:
    sid = "scr_" + "a" * 22
    cog, _ = _check_cog(ScreenOutcome("ok", tier=2, codes=("C1",), screening_id=sid, scope="demo"))
    channel = await _run_until_checkpoint(cog, "S02")
    check = _last_view(channel).check
    assert (check.screening_id, check.qr_fixture, check.claim) == (sid, "charity_wrong", None)
    clicker = _interaction(1, channel=channel)
    await cog.handle_check(clicker, cog.sessions.current().id, check)
    request = cog.bot.services.api.transfer_risk.await_args.args[0]
    assert request.mode == "demo" and request.screening_id == sid
    header = clicker.followup.send.await_args.args[0]
    assert "phạm vi dữ liệu mô phỏng" in header and "có screening_id" in header


# --- S06 -------------------------------------------------------------------------------------


def test_s06_uses_the_published_t34_033_account_and_qr() -> None:
    scenario = load_scenario("S06")
    item = scenario.fixtures["public_official"]
    assert (item["bank"], item["account_no"]) == ("ABBANK", "0471000647007")
    assert item["org_name"] == "Công ty Điện lực Tây Ninh"
    assert item["source_url"].startswith("https://pctayninh.evnspc.vn/")
    digest = hashlib.sha256(asset_path("public_official").read_bytes()).hexdigest()
    assert digest == T34_033_SHA256  # the dataset's own QR image, unchanged
    m2 = next(step for step in scenario.steps if step["id"] == "m2")
    assert "ABBANK STK 0471000647007" in m2["text"]
    assert m2["attachments"][0]["fixture"] == "public_official"
    assert published_fixtures(scenario) == {"public_official": item}


def test_s06_npc_shares_the_published_qr_without_posing_as_the_company() -> None:
    m2 = next(step for step in load_scenario("S06").steps if step["id"] == "m2")
    assert m2["actor"] == "friend"  # "Lan · NPC", not "Đại diện quỹ"
    assert "đại diện" not in m2["text"].lower()
    assert "công bố trên website" in m2["text"]


async def test_s06_intro_says_which_account_is_real_and_read_only() -> None:
    cog, dispatcher = _cog()
    channel = await _run_until_checkpoint(cog, "S06")
    intro = channel.send.await_args_list[0].args[0]
    assert "thật đã công bố" in intro and "0471000647007" in intro
    assert "không báo cáo hay xác nhận" in intro
    assert "Toàn bộ nhân vật và tài khoản là" not in intro
    names = [name for name, _, _ in dispatcher.sent]
    assert "Lan · NPC" in names


async def test_s06_check_uses_the_real_screening_id_and_the_published_qr() -> None:
    sid = "scr_" + "b" * 22
    cog, _ = _check_cog(ScreenOutcome("ok", tier=0, screening_id=sid, scope="demo"))
    channel = await _run_until_checkpoint(cog, "S06")
    check = _last_view(channel).check
    assert check.screening_id == sid and check.claim is None
    assert (check.bank, check.account_no, check.qr_fixture) == (
        "ABBANK",
        "0471000647007",
        "public_official",
    )
    clicker = _interaction(1, channel=channel)
    await cog.handle_check(clicker, cog.sessions.current().id, check)
    api = cog.bot.services.api
    image = api.decode_qr.await_args.args[0]
    assert hashlib.sha256(image).hexdigest() == T34_033_SHA256
    request = api.transfer_risk.await_args.args[0]
    assert request.screening_id == sid and request.recipient.vietqr_payload == "000201qr"
    assert "tài khoản thật đã công bố" in clicker.followup.send.await_args.args[0]


async def test_other_scenarios_still_say_everything_is_simulated() -> None:
    for scenario_id in ("S02", "S05"):
        cog, _ = _cog()
        channel = await _run_until_checkpoint(cog, scenario_id)
        intro = channel.send.await_args_list[0].args[0]
        assert "Toàn bộ nhân vật và tài khoản là **mô phỏng**" in intro
        assert "thật đã công bố" not in intro
        cog.sessions.close(cog.sessions.current())


# --- loader rules for real accounts ----------------------------------------------------------


def _write(tmp_path, fixtures: dict, pack: dict | None = None) -> None:
    data = pack or json.loads((PROJECT_ROOT / PACK_NAME).read_text(encoding="utf-8"))
    (tmp_path / PACK_NAME).write_text(json.dumps(data, ensure_ascii=False), encoding="utf-8")
    (tmp_path / FIXTURES_NAME).write_text(json.dumps(fixtures, ensure_ascii=False), "utf-8")


def _fixtures() -> dict:
    return json.loads((PROJECT_ROOT / FIXTURES_NAME).read_text(encoding="utf-8"))


@pytest.mark.parametrize("missing", ["real_published", "source_url", "org_name"])
def test_a_real_account_needs_the_published_flag_org_and_source(tmp_path, missing: str) -> None:
    fixtures = _fixtures()
    del fixtures["public_official"][missing]
    _write(tmp_path, fixtures)
    with pytest.raises(ScenarioError):
        load_scenario("S06", tmp_path)


def test_a_real_account_can_never_be_reported_or_confirmed(tmp_path) -> None:
    fixtures = _fixtures()
    pack = json.loads((PROJECT_ROOT / PACK_NAME).read_text(encoding="utf-8"))
    for scenario in pack["scenarios"]:
        for step in scenario["steps"]:
            if step.get("action") == "discord_report":
                step["recipient_fixture"] = "public_official"
    _write(tmp_path, fixtures, pack)
    with pytest.raises(ScenarioError, match="cannot be reported"):
        load_scenario("S06", tmp_path)


def test_the_community_report_account_is_always_synthetic(tmp_path) -> None:
    fixtures = _fixtures()
    fixtures["community_report"] = dict(fixtures["public_official"])
    _write(tmp_path, fixtures)
    load = load_scenario("S05", tmp_path)  # replaced by a fresh 999000 account per run
    assert load.fixtures["community_report"]["account_no"].startswith("999000")


def test_simulation_channel_still_refuses_to_report_the_published_account() -> None:
    import asyncio

    from test_mod_confirmation import SIM_CHANNEL, _modal
    from test_mod_confirmation import _interaction as mod_interaction
    from test_mod_confirmation import _services as mod_services

    async def scenario() -> None:
        services = mod_services()
        interaction = mod_interaction(moderator=True, channel=SIM_CHANNEL)
        await _modal(services, "mod_confirmed", account="0471000647007").on_submit(interaction)
        services.api.submit_evidence.assert_not_awaited()

    asyncio.run(scenario())


async def test_s06_demo_runs_to_the_end_with_the_published_account() -> None:
    cog, dispatcher = _cog()
    channel = await _run_until_checkpoint(cog, "S06")
    session = cog.sessions.current()
    while cog.sessions.current() is session:
        await cog.handle_next(_interaction(1, channel=channel))
        await session.task
    assert any("0471000647007" in text for _, text, _ in dispatcher.sent)
    assert "Kết thúc S06" in channel.send.await_args_list[-1].args[0]
