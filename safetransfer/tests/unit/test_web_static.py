"""The SafeTransfer Check page files (T-23, D-064): no secret, no outside origin, no unsafe DOM.

The page is plain HTML, CSS and JavaScript with no build step, so these tests read the files
themselves. How it behaves in a browser (tabs, stale answers, the demo presets) is checked by hand;
it is not verified by these tests [CHƯA KIỂM CHỨNG until TV3 runs the manual check].
"""

import hashlib
import json
import re
import shutil
import subprocess
from pathlib import Path

import pytest

from fraudweave.api.routers.web import ASSET_FILES, ASSETS, DEMO_GROUPS, DEMO_PRESETS, WEB_DIR

ROOT = Path(__file__).resolve().parents[2]
HTML = (WEB_DIR / "index.html").read_text(encoding="utf-8")
JS = (WEB_DIR / "app.js").read_text(encoding="utf-8")
LOGIC = (WEB_DIR / "logic.js").read_text(encoding="utf-8")
CSS = (WEB_DIR / "style.css").read_text(encoding="utf-8")
# First-party files. The vendored jsQR is not scanned: it is pinned by hash instead (T-42).
FILES = {"index.html": HTML, "app.js": JS, "logic.js": LOGIC, "style.css": CSS}
JSQR_SHA256 = "bc40c8a15196236b2314db0856f72ca0b49980cd5413b8c852a7349f5fee0859"


def test_the_page_files_exist_where_the_plan_says() -> None:
    assert WEB_DIR == ROOT / "web" / "safetransfer-check"
    assert set(ASSETS) == {"app.js", "logic.js", "style.css", "jsQR-1.4.0.js"}
    assert all((WEB_DIR / name).is_file() for name in FILES)
    assert all((WEB_DIR / path).is_file() for path in ASSET_FILES.values())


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


@pytest.mark.parametrize("name", ["app.js", "logic.js"])
def test_nothing_is_stored_in_the_browser_and_the_dom_is_not_built_from_strings(name) -> None:
    text = FILES[name]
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
        assert forbidden not in text, forbidden


def test_requests_send_only_the_same_origin_session_cookie_and_the_marker_header() -> None:
    assert 'credentials: "same-origin"' in JS and 'credentials: "include"' not in JS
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
    assert (
        JS.count("!state.gate.isCurrent(token)") >= 2
    )  # after the await: the answer and the error
    assert "function invalidate" in JS and "state.gate.invalidate()" in JS
    assert "abort(" in JS


def test_the_page_is_mobile_first_and_readable_without_colour() -> None:
    assert 'name="viewport"' in HTML and "min-height: 48px" in CSS
    assert '"aria-hidden": "true"' in JS and "ICONS" in JS  # an icon and a word, not only a colour
    assert 'lang="vi"' in HTML


@pytest.mark.skipif(shutil.which("node") is None, reason="node is not installed")
@pytest.mark.parametrize("name", ["app.js", "logic.js"])
def test_the_script_parses(name) -> None:
    result = subprocess.run(
        ["node", "--check", str(WEB_DIR / name)], capture_output=True, text=True, timeout=30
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
    assert "function renderResult(payload, sentWithSid, sent)" in JS
    assert "renderResult(res.data, sentWithSid, sent)" in JS
    assert "Tin nhắn Discord không nêu tổ chức hay vai trò nào" in JS


def test_an_expired_notice_goes_away_when_the_form_changes() -> None:
    body = JS[JS.index("function invalidate") : JS.index("function setTab")]

    assert 'state.sidNotice === "expired"' in body
    assert "Kết quả kiểm tra chỉ dựa trên thông tin bạn nhập." in JS


# --- T-42: camera scanner, auto-check, test session, vendored jsQR -------------------------------


def test_the_vendored_jsqr_is_the_audited_file_byte_for_byte() -> None:
    vendor = WEB_DIR / "vendor"

    assert hashlib.sha256((vendor / "jsQR-1.4.0.js").read_bytes()).hexdigest() == JSQR_SHA256
    assert JSQR_SHA256 in (vendor / "README.md").read_text(encoding="utf-8")
    assert (vendor / "jsQR-1.4.0.LICENSE").read_text(encoding="utf-8").lstrip().startswith("Apache")
    assert ASSET_FILES == {"jsQR-1.4.0.js": "vendor/jsQR-1.4.0.js"}


def test_the_vendor_readme_names_the_public_source_not_a_local_path() -> None:
    text = (WEB_DIR / "vendor" / "README.md").read_text(encoding="utf-8")

    assert "https://registry.npmjs.org/jsqr/-/jsqr-1.4.0.tgz" in text
    assert not re.search(r"[A-Za-z]:\\", text)  # no Windows drive path


def test_the_vendor_file_is_never_line_ending_converted() -> None:
    rules = (ROOT / ".gitattributes").read_text(encoding="utf-8")

    assert "web/safetransfer-check/vendor/* -text" in rules


def test_logic_is_loaded_before_the_app_script() -> None:
    assert HTML.index("/web/assets/logic.js") < HTML.index("/web/assets/app.js")
    assert "window.FWLogic" in JS and "module.exports" in LOGIC


def test_the_page_loads_jsqr_lazily_and_only_from_its_own_origin() -> None:
    assert "jsQR" not in HTML  # not in the markup: it is added to the page only when needed
    assert JS.count("/web/assets/jsQR-1.4.0.js") == 1
    assert 'createElement("script")' in JS


def test_the_camera_asks_for_the_back_camera_video_only_and_stops_every_track() -> None:
    assert 'facingMode: { ideal: "environment" }' in JS and "audio: false" in JS
    assert "getTracks()" in JS and "track.stop()" in JS
    for event in ("visibilitychange", "pagehide"):
        assert event in JS
    assert "playsinline" in HTML and "muted" in HTML and "autoplay" in HTML
    assert "isSecureContext" in JS


def test_the_camera_sends_one_still_frame_through_the_upload_path() -> None:
    assert JS.count('"/qr"') == 1  # the file upload and the camera share one request path
    assert 'toBlob((blob) => resolve(blob), "image/jpeg", 0.9)' in JS
    assert "MediaRecorder" not in JS and "WebSocket" not in JS and "RTCPeerConnection" not in JS


def test_the_browser_detects_a_qr_but_never_decides_the_recipient() -> None:
    assert "BarcodeDetector" in JS and "qr_code" in JS
    assert "vietqr_payload: state.qr.payload" in JS  # the payload comes from the server's answer
    assert "parseVietqr" not in JS and "crc" not in JS.lower()


def test_a_check_starts_from_one_function_and_the_form_runs_it_on_edit() -> None:
    assert JS.count("async function runCheck") == 1
    assert 'runCheck("button")' in JS and 'runCheck("auto")' in JS
    assert "state.gate.begin(" in JS and "DEBOUNCE" not in JS and "DEBOUNCE" not in LOGIC


def test_the_html_never_says_demo_and_demo_words_live_only_in_the_demo_text_block() -> None:
    assert "demo" not in HTML.lower()
    block = JS[JS.index("const DEMO_TEXT") : JS.index("const SIMULATED_NOTE")]
    outside = JS.replace(block, "")
    literals = re.findall(r'"([^"\\\n]*)"', outside)
    # "badge demo" is a CSS class, not text a visitor reads
    shown = [t for t in literals if "demo" in t.lower() and " " in t and t != "badge demo"]
    assert shown == []


def test_the_live_page_has_its_own_simulated_data_wording() -> None:
    assert '"Dữ liệu tình huống mô phỏng."' in JS
    assert "demo ? DEMO_TEXT.resultNote : SIMULATED_NOTE" in JS
    assert 'demo ? DEMO_TEXT.orgBadge : "Dữ liệu mô phỏng"' in JS


def test_evidence_links_are_https_only_and_open_safely() -> None:
    assert "safeHttpsUrl" in JS and 'rel: "noopener noreferrer"' in JS and 'target: "_blank"' in JS


def test_green_shows_the_server_disclaimer_and_the_page_adds_no_safety_claim() -> None:
    assert "payload.disclaimer_vi" in JS
    assert "an toàn" not in LOGIC.lower() and "an toàn" not in CSS.lower()


def test_the_page_shows_the_public_warning_note_from_the_server() -> None:
    assert "payload.public_warning_note_vi" in JS
    assert "an toàn" not in JS[JS.index("public_warning_note_vi") :][:200].lower()


def test_the_test_session_code_is_never_kept() -> None:
    body = JS[JS.index("async function onSessionSubmit") : JS.index("async function onSessionExit")]

    assert 'input.value = ""' in body
    assert body.index('input.value = ""') < body.index('call("/test-session"')
    assert 'type="password"' in HTML and 'id="session-exit"' in HTML
    assert "Mã phiên kiểm thử" in HTML and "Thoát phiên kiểm thử" in HTML


def test_the_page_shows_what_was_typed_or_the_masked_number_from_a_scan() -> None:
    assert "sent && sent.digits ? sent.digits : recipient.account_masked" in JS
    assert "payload.holder_name" in JS


def _function_body(name: str) -> str:
    start = JS.index(name)
    end = JS.find("\n  }\n", start)
    return JS[start:end]


def test_every_way_out_of_the_camera_calls_stop_camera() -> None:
    assert "stopCamera()" in _function_body("function setTab")
    assert "stopCamera()" in _function_body("async function onQrFile")
    assert "stopCamera(cameraErrorText(error))" in _function_body("async function openCamera")
    assert "stopCamera(CAMERA_TEXT.hidden)" in JS and '"visibilitychange"' in JS
    assert 'window.addEventListener("pagehide", () => stopCamera())' in JS
    assert '$("cam-stop").addEventListener("click", () => stopCamera(""))' in JS
    upload = _function_body("async function uploadFrame")
    assert upload.index("stopCamera();") < upload.index("return acceptQr(res.data)")
    assert upload.count("stopCamera(") >= 4  # success, no blob, network failure, fatal refusal


def test_the_camera_session_bookkeeping_lives_in_logic_and_the_page_uses_it() -> None:
    assert "function createCameraSession" in LOGIC
    opener = _function_body("async function openCamera")
    assert "camera.session.begin()" in opener
    assert 'camera.session.offer(token, stream) === "stop"' in opener
    assert "stopTracks(stream)" in opener  # an overtaken stream is stopped
    assert opener.count("camera.session.isCurrent(token)") >= 3  # after every await
    assert "camera.session.release()" in _function_body("function stopCamera")
    assert "loopCurrent(token)" in _function_body("async function scanTick")
    assert "beginSend(token)" in _function_body("async function sendFrame")
    assert "camera.stream" not in JS  # no second copy of the stream outside the session


def test_nothing_runs_a_check_from_a_keystroke_or_a_timer_that_waits_for_typing() -> None:
    assert "setTimeout(() => runCheck" not in JS
    start = JS.index('form.addEventListener("input"')
    keystroke = JS[start : JS.index('form.addEventListener("change"')]
    assert "maybeAutoRun" not in keystroke and "runCheck" not in keystroke
    org_input = _function_body("function onOrgInput")
    assert "maybeAutoRun" not in org_input and "runCheck" not in org_input


def test_completion_events_start_the_automatic_check() -> None:
    assert 'maybeAutoRun(event.target.tagName === "SELECT" ? "select" : "change")' in JS
    assert 'maybeAutoRun("blur")' in JS and 'maybeAutoRun("enter")' in JS
    assert 'maybeAutoRun("decode")' in _function_body("function acceptQr")
    assert "L.shouldAutoRun(" in _function_body("function maybeAutoRun")
    assert 'event.key !== "Enter"' in JS
    assert re.search(r"preventDefault\(\);\s+maybeAutoRun\(\"enter\"\)", JS)


def test_the_amount_must_be_chosen_before_anything_runs() -> None:
    assert 'fillSelect($("amount"), [["", "Chọn khoảng số tiền"]' in JS
    assert 'if (!$("amount").value) return { error:' in JS


def test_a_shown_result_is_bound_to_its_request_and_expires_after_five_minutes() -> None:
    assert "state.shown = { key: L.requestKey(built.body), issuedAt: Date.now() }" in JS
    assert "state.shown = null" in _function_body("function invalidate")
    freshness = _function_body("function checkFreshness")
    assert "L.shownResultState(" in freshness and "STALE_TEXT" in freshness
    assert "Kết quả đã cũ. Hãy kiểm tra lại trước khi chuyển tiền." in JS
    assert "setInterval(checkFreshness, L.FRESHNESS_POLL_MS)" in JS
    assert 'window.addEventListener("focus", () => onResume("focus"))' in JS
    assert "checkFreshness()" in _function_body("function onResume")  # tidy when no recheck
    assert "RESULT_TTL_MS = 5 * 60 * 1000" in LOGIC


def test_a_stale_answer_is_rechecked_by_the_next_user_action_not_by_the_timer() -> None:
    assert "const RECHECK_TRIGGERS" in LOGIC and '"timer"' not in LOGIC
    recheck = _function_body("function maybeRecheck")
    assert "L.shouldRecheck(" in recheck and "state.gate.invalidate()" in recheck
    assert 'runCheck("auto", true)' in recheck
    assert "maybeRecheck(trigger)" in _function_body("function maybeAutoRun")
    assert 'onResume("focus")' in JS and 'onResume("visible")' in JS
    assert "maybeRecheck" not in _function_body("function checkFreshness")  # the timer path
    assert "setInterval(checkFreshness, L.FRESHNESS_POLL_MS)" in JS
    run = _function_body("async function runCheck")
    assert "staleNote" in run and "STALE_TEXT" in run


def test_a_failure_never_auto_resends_and_a_dropped_sid_rekeys_the_shown_answer() -> None:
    assert "event.relatedTarget === resultBox" in JS
    fail_body = LOGIC[LOGIC.index("fail(token)") : LOGIC.index("rekey(newKey)")]
    assert "lastKey = null" not in fail_body
    render = _function_body("function renderResult")
    assert "state.gate.rekey(key)" in render and "state.shown = { ...state.shown, key }" in render
    assert render.index("state.sid = null") < render.index("state.gate.rekey(key)")


def test_the_registry_owner_section_follows_the_org_flag_and_is_built_safely() -> None:
    source = JS
    start = source.index("payload.registry_owner")
    block = source[start : source.index("Ngữ cảnh từ tin nhắn Discord")]

    assert "owner.is_synthetic" in block  # the badge follows the org, not the scope
    assert "L.safeHttpsUrl(result.registry_match.source_url)" in block
    assert "innerHTML" not in block
    assert "sameAsClaimed" in block  # the same org is never shown twice
