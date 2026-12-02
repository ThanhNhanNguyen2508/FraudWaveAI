"""The SafeTransfer Check page files (T-23, D-064): no secret, no outside origin, no unsafe DOM.

The page is plain HTML, CSS and JavaScript with no build step, so these tests read the files
themselves. How it behaves in a browser (tabs, stale answers, the demo presets) is checked by hand;
it is not verified by these tests [CHƯA KIỂM CHỨNG until TV3 runs the manual check].
"""

import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from fraudweave.api.routers.web import ASSETS, DEMO_GROUPS, DEMO_PRESETS, WEB_DIR

ROOT = Path(__file__).resolve().parents[2]
HTML = (WEB_DIR / "index.html").read_text(encoding="utf-8")
JS = (WEB_DIR / "app.js").read_text(encoding="utf-8")
CSS = (WEB_DIR / "style.css").read_text(encoding="utf-8")
FILES = {"index.html": HTML, "app.js": JS, "style.css": CSS}


def test_the_page_files_exist_where_the_plan_says() -> None:
    assert WEB_DIR == ROOT / "web" / "safetransfer-check"
    assert set(ASSETS) == {"app.js", "style.css"}
    assert all((WEB_DIR / name).is_file() for name in FILES)


def test_the_page_has_the_group_picker_and_the_two_ways_to_enter_a_recipient() -> None:
    for fragment in (
        'id="group"',
        'id="group-field"',
        'id="tab-manual"',
        'id="tab-qr"',
        'id="account"',
    ):
        assert fragment in HTML
    assert 'type="file"' in HTML and "image/png,image/jpeg" in HTML


@pytest.mark.parametrize("name", FILES)
def test_no_api_key_or_secret_is_in_the_page(name) -> None:
    text = FILES[name].lower()

    for forbidden in (
        "x-api-key",
        "api_key",
        "apikey",
        "api-key",
        "hmac",
        "bearer",
        "authorization",
    ):
        assert forbidden not in text, forbidden


@pytest.mark.parametrize("name", FILES)
def test_nothing_is_loaded_from_another_origin(name) -> None:
    urls = re.findall(r"""(?:https?:)?//[A-Za-z0-9][^\s"'`)>]*""", FILES[name])

    assert urls == []


@pytest.mark.parametrize("name", ["app.js"])
def test_nothing_is_stored_in_the_browser_and_the_dom_is_not_built_from_strings(name) -> None:
    for forbidden in (
        "localStorage",
        "sessionStorage",
        "indexedDB",
        "document.cookie",
        "innerHTML",
        "outerHTML",
        "insertAdjacentHTML",
        "document.write",
        "eval(",
        "new Function",
        "navigator.sendBeacon",
    ):
        assert forbidden not in JS, forbidden


def test_requests_carry_no_credentials_and_the_marker_header() -> None:
    assert 'credentials: "omit"' in JS
    assert '"X-Requested-With": "safetransfer-web"' in JS
    assert 'cache: "no-store"' in JS


def test_the_page_never_sends_a_mode_the_server_decides_it() -> None:
    assert not re.search(r"\bmode\b\s*:", JS)
    assert '"mode"' not in JS


def test_the_html_has_no_inline_script_style_or_event_handler() -> None:
    assert not re.search(r"<script(?![^>]*\ssrc=)", HTML)
    assert not re.search(r"\sstyle\s*=", HTML)
    assert not re.search(r"\son[a-z]+\s*=", HTML)


def test_every_id_the_script_reads_exists_in_the_html() -> None:
    html_ids = set(re.findall(r'id="([^"]+)"', HTML))
    script_ids = set(re.findall(r'\$\("([^"]+)"\)', JS))

    assert script_ids <= html_ids, script_ids - html_ids


def test_green_copy_never_says_an_toan() -> None:
    assert "an toàn" not in HTML.lower()
    assert "an toàn" not in JS.lower()


def test_a_system_failure_is_drawn_differently_from_the_grey_verdict() -> None:
    assert "Không kiểm tra được" in JS and "unavailable" in JS
    assert re.search(r"\.unavailable\s*{[^}]*dashed", CSS)
    assert re.search(r"\.verdict-grey\s*{[^}]*solid|\.verdict-grey\s*{[^}]*border-color", CSS)
    assert "verdict-${result.verdict}" in JS


def test_an_old_answer_cannot_overwrite_a_newer_input() -> None:
    assert JS.count("!== state.checkSeq") >= 2  # after the await, for both the answer and the error
    assert "function invalidate" in JS and "state.checkSeq += 1" in JS
    assert "abort(" in JS


def test_the_page_is_mobile_first_and_readable_without_colour() -> None:
    assert 'name="viewport"' in HTML and "min-height: 48px" in CSS
    assert '"aria-hidden": "true"' in JS and "ICONS" in JS  # an icon and a word, not only a colour
    assert 'lang="vi"' in HTML


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
def test_the_script_parses() -> None:
    result = subprocess.run(
        ["node", "--check", str(WEB_DIR / "app.js")], capture_output=True, text=True, timeout=30
    )

    assert result.returncode == 0, result.stderr


# --- the demo data handed to the page is the seed and the golden cases ---------------------------


def _golden(case_id: str) -> dict:
    path = next((ROOT / "contracts" / "fixtures" / "transfer").glob(f"{case_id.lower()}_*.json"))
    return json.loads(path.read_text(encoding="utf-8"))


@pytest.mark.parametrize("preset", DEMO_PRESETS, ids=lambda p: p.id)
def test_each_preset_is_exactly_its_golden_case(preset) -> None:
    case = _golden(preset.id)
    request = case["request"]

    assert (preset.bank, preset.account_no) == (
        request["recipient"]["bank"],
        request["recipient"]["account_no"],
    )
    assert preset.amount_band == request["amount_band"]
    assert preset.claimed_role == request["claim_context"]["claimed_role"]
    assert preset.guild_hash == request["claim_context"]["guild_hash"]


def test_the_demo_group_is_the_seeded_one() -> None:
    seeded = json.loads((ROOT / "data" / "seed" / "groups.json").read_text(encoding="utf-8"))

    assert [g.guild_hash for g in DEMO_GROUPS] == [g["guild_hash"] for g in seeded["groups"]]


def test_the_keyboard_can_reach_both_tabs_and_a_stale_qr_answer_is_dropped() -> None:
    assert all(key in JS for key in ("ArrowRight", "ArrowLeft", "Home", "End"))
    assert JS.count("state.qrSeq += 1") == 1 and "mine !== state.qrSeq" in JS
    assert "state.orgSeq += 1" in JS and "mine !== state.orgSeq" in JS


def test_a_demo_hotline_is_not_called_official() -> None:
    assert "!org.is_synthetic" in JS and "Đường dây nóng chính thức" in JS


def test_the_page_cannot_be_submitted_before_its_configuration_has_loaded() -> None:
    assert re.search(r'id="submit"[^>]*\sdisabled', HTML)
    assert "submitButton.disabled = false;" in JS


def test_pressing_a_key_on_the_selected_tab_keeps_the_shown_answer() -> None:
    assert "if (target !== state.tab) setTab(target)" in JS


def test_choosing_a_preset_drops_pending_org_suggestions() -> None:
    body = JS[JS.index("function applyPreset") : JS.index("async function start")]

    assert "clearTimeout(state.orgTimer)" in body and "state.orgSeq += 1" in body


# --- T-29: a Guardian screening_id arrives in the URL fragment ------------------------------------


def test_the_script_reads_the_fragment_and_strips_it_from_the_address_bar() -> None:
    assert "location.hash" in JS
    assert "history.replaceState" in JS
    assert "location.pathname + location.search" in JS
    assert "URLSearchParams" in JS and "hashchange" in JS


def test_the_js_sid_pattern_is_the_server_pattern() -> None:
    from fraudweave.api.web_models import SCREENING_ID_PATTERN

    match = re.search(r"SID_PATTERN\s*=\s*/(.+?)/;", JS)

    assert match is not None
    assert match.group(1) == SCREENING_ID_PATTERN


def test_the_screening_id_is_kept_in_memory_only_and_never_put_in_a_url() -> None:
    assert "state.sid" in JS
    for forbidden in ("?sid", "&sid", "sid=${", '"sid="'):
        assert forbidden not in JS, forbidden
    assert "body.screening_id = state.sid" in JS


def test_the_discord_context_notice_is_honest_and_says_no_an_toan_nowhere() -> None:
    assert "Liên kết này không chứng minh người nhận đáng tin" in JS
    assert "Bỏ ngữ cảnh Discord" in HTML
    assert "Liên kết từ Discord không hợp lệ" in JS
    assert "Liên kết từ Discord đã hết hạn" in JS
    assert "an toàn" not in JS.lower()


def test_an_expired_link_is_dropped_not_retried_silently() -> None:
    assert '"screening_expired"' in JS
    assert 'source === "discord_message"' in JS


def test_the_claim_fields_are_switched_off_while_a_discord_link_is_in_use() -> None:
    assert 'for (const id of ["org", "role", "group"]) $(id).disabled = locked;' in JS
    assert 'id="sid-fields-hint"' in HTML and "nên các ô dưới đây không được dùng" in HTML
    body = JS[JS.index("function buildBody") : JS.index("async function onSubmit")]
    assert '!$("org").disabled' in body and '!$("role").disabled' in body
    assert '!$("group").disabled' in body


def test_a_preset_drops_the_discord_context_first() -> None:
    body = JS[JS.index("function applyPreset") : JS.index("async function start")]

    assert body.index("clearSid()") < body.index('setTab("manual")')


def test_the_clear_button_is_guarded_by_the_loaded_config() -> None:
    handler = JS[JS.index('$("sid-clear").addEventListener') : JS.index("  start();")]

    assert re.search(r"clearSid\(\);\s*if \(state\.config\) invalidate\(\);", handler)


def test_the_discord_section_depends_on_the_request_not_on_the_current_state() -> None:
    assert "function renderResult(payload, sentWithSid)" in JS
    assert "renderResult(res.data, sentWithSid)" in JS
    assert "Tin nhắn Discord không nêu tổ chức hay vai trò nào" in JS


def test_an_expired_notice_goes_away_when_the_form_changes() -> None:
    body = JS[JS.index("function invalidate") : JS.index("function setTab")]

    assert 'state.sidNotice === "expired"' in body
    assert "Kết quả kiểm tra chỉ dựa trên thông tin bạn nhập." in JS
