/* SafeTransfer Check (T-23, D-064; T-42 auto-check, camera scanner, test session). Talks only to its own
 * server (/web/api); holds no secret. Everything is built from DOM nodes and text, never from HTML
 * strings. Nothing is stored in the browser. Pure logic (dedup, scanner states, cooldowns) is in logic.js.
 * Verdict wording and the reasons come from the server (reasons.py); this file only lays them out.
 * T-29: a Guardian link may carry a screening id in the URL fragment (#sid=scr_...). It is read once,
 * removed from the address bar at once, kept in memory only, and sent in the body of /check only.
 */
(() => {
  "use strict";

  const L = window.FWLogic;
  const API = "/web/api";
  const HEADERS = { "X-Requested-With": "safetransfer-web" };
  const TIMEOUT_MS = 10000;
  const MAX_IMAGE_BYTES = 5 * 1024 * 1024;

  const AMOUNTS = [
    ["lt_1m", "Dưới 1 triệu đồng"],
    ["1m_10m", "Từ 1 đến 10 triệu đồng"],
    ["10m_50m", "Từ 10 đến 50 triệu đồng"],
    ["gt_50m", "Trên 50 triệu đồng"],
  ];
  const ROLES = [
    ["", "Không nêu"],
    ["org_staff", "Nhân viên của tổ chức"],
    ["bank_staff", "Nhân viên ngân hàng"],
    ["police", "Công an"],
    ["teacher", "Giáo viên"],
    ["admin", "Quản trị viên"],
    ["treasurer", "Thủ quỹ"],
    ["org_support", "Hỗ trợ của tổ chức"],
    ["other", "Khác"],
  ];
  const ICONS = { red: "✕", amber: "!", grey: "?", green: "✓" };
  const ERROR_TEXT = {
    invalid_recipient: "Số tài khoản không hợp lệ. Hãy kiểm tra lại.",
    unknown_bank: "Ngân hàng này chưa được hỗ trợ.",
    invalid_qr: "Không đọc được mã QR trong ảnh. Hãy thử ảnh rõ hơn hoặc nhập số tài khoản.",
  };
  // Shown only when the server says the page is in demo mode; the live page never carries these.
  const DEMO_TEXT = {
    banner: "Chế độ demo: mọi dữ liệu ở đây là mô phỏng, không phải dữ liệu thật.",
    presets: "Ca mẫu (chỉ ở chế độ demo, dữ liệu mô phỏng):",
    group: "Nhóm (chỉ có ở chế độ demo)",
    resultNote:
      "Kết quả này dùng dữ liệu mô phỏng (demo): tổ chức, nhóm, chủ tài khoản hoặc báo cáo mẫu. Không phải dữ liệu thật.",
    orgBadge: "Tổ chức demo",
  };
  const STALE_TEXT = "Kết quả đã cũ. Hãy kiểm tra lại trước khi chuyển tiền.";
  const SIMULATED_NOTE = "Dữ liệu tình huống mô phỏng.";
  const CAMERA_TEXT = {
    opening: "Đang mở camera…",
    aim: "Đưa mã VietQR vào khung hình.",
    aimManual: "Bấm “Chụp” khi mã VietQR nằm trong khung hình.",
    reading: "Đang đọc mã QR…",
    retry: "Chưa đọc được mã. Hãy giữ mã rõ nét, đủ sáng và thử lại.",
    fallback: "Chưa đọc được mã sau nhiều lần. Hãy tải ảnh mã VietQR hoặc nhập số tài khoản.",
    denied: "Bạn chưa cho phép dùng camera. Hãy cho phép, hoặc tải ảnh mã VietQR, hoặc nhập số tài khoản.",
    missing: "Không tìm thấy camera. Hãy tải ảnh mã VietQR hoặc nhập số tài khoản.",
    failed: "Không bật được camera. Hãy tải ảnh mã VietQR hoặc nhập số tài khoản.",
    hidden: "Camera đã tắt vì trang bị ẩn.",
    busy: "Bạn thao tác hơi nhanh.",
    later: "Chưa đọc được ảnh lúc này. Hãy thử lại sau.",
  };

  // sid-fragment:begin (the Node check in the scratch folder evaluates exactly this block)
  // Same shape as SCREENING_ID_PATTERN on the server: TV1's "scr_" + 22 base64url characters.
  const SID_PATTERN = /^scr_[A-Za-z0-9_-]{22}$/;

  // Pure: { present: the fragment names a sid (valid or not), sid: the id, or null when not valid }.
  function parseSidFragment(hash) {
    const text = typeof hash === "string" ? hash.replace(/^#/, "") : "";
    if (!text) return { present: false, sid: null };
    const params = new URLSearchParams(text);
    if (!params.has("sid")) return { present: false, sid: null };
    const value = params.get("sid");
    return { present: true, sid: SID_PATTERN.test(value) ? value : null };
  }
  // sid-fragment:end

  const $ = (id) => document.getElementById(id);
  const form = $("check-form");
  const resultBox = $("result");
  const submitButton = $("submit");

  const state = {
    tab: "manual",
    qr: null, // { payload, bank, masked }: kept in memory only
    config: null,
    gate: L.createCheckGate(), // dedup + stale-answer guard: any change invalidates, old answers are dropped
    scanner: L.createScanner(), // camera states: idle, starting, scanning, sending, done, error, stopped
    staleKey: null, // key of the answer the 'too old' note replaced, until a new one arrives
    shown: null, // { key, issuedAt } of the answer on screen: it is bound to the input that produced it
    qrSeq: 0,
    orgSeq: 0,
    controller: null,
    qrController: null,
    orgTimer: null,
    sid: null, // Guardian screening id: in memory only, never stored and never put in a URL
    sidNotice: null, // null | "valid" | "invalid" | "expired"
  };
  // The live camera: nothing here outlives stopCamera() (no frame, no blob, no stream is kept).
  const camera = { session: L.createCameraSession(), timer: null, detector: null, busy: false, scratch: null, jsqr: null };

  function el(tag, props, ...children) {
    const node = document.createElement(tag);
    for (const [key, value] of Object.entries(props || {})) {
      if (key === "class") node.className = value;
      else node.setAttribute(key, value);
    }
    for (const child of children) {
      if (child === null || child === undefined || child === false) continue;
      node.append(child.nodeType ? child : document.createTextNode(String(child)));
    }
    return node;
  }

  function fillSelect(select, pairs) {
    select.replaceChildren(...pairs.map(([value, label]) => el("option", { value }, label)));
  }

  // ---- network ---------------------------------------------------------------------------------
  // Resolves { ok, status, data, retryAfter }; rejects on a network failure, a timeout or an abort.
  async function call(path, options, controller) {
    const timer = setTimeout(() => controller.abort("timeout"), TIMEOUT_MS);
    try {
      const response = await fetch(API + path, {
        ...options,
        headers: { ...HEADERS, ...(options.headers || {}) },
        credentials: "same-origin", // only the test-session cookie (Path=/web) ever travels
        cache: "no-store",
        signal: controller.signal,
      });
      let data = null;
      try {
        data = await response.json();
      } catch (_) {
        data = null;
      }
      return {
        ok: response.ok,
        status: response.status,
        data,
        retryAfter: Number(response.headers.get("Retry-After")) || null,
      };
    } finally {
      clearTimeout(timer);
    }
  }

  // ---- result area -----------------------------------------------------------------------------
  function clearResult() {
    resultBox.replaceChildren();
  }

  function showResult(card, focus = true) {
    resultBox.replaceChildren(card);
    if (focus) resultBox.focus({ preventScroll: false });
  }

  // "Could not check" is NOT a verdict: dashed border, warning sign, and no colour of a verdict.
  function showUnavailable(message, retryAfter) {
    const lines = [message || "Chưa có kết quả cho tài khoản này. Hãy thử lại sau."];
    if (retryAfter) lines.push(`Thử lại sau khoảng ${retryAfter} giây.`);
    lines.push("Đây không phải là kết quả về tài khoản. Hãy kiểm tra bằng kênh chính thức trước khi chuyển.");
    showResult(
      el(
        "div",
        { class: "card unavailable", role: "alert" },
        el("h2", {}, el("span", { class: "icon", "aria-hidden": "true" }, "⚠"), "Không kiểm tra được"),
        ...lines.map((line) => el("p", {}, line)),
      ),
    );
  }

  // A problem with what the user typed: a plain note, not a failure of the check.
  function showNote(message, focus = true) {
    showResult(el("div", { class: "card", role: "alert" }, el("p", {}, message)), focus);
  }

  function showFailure(res) {
    const code = res && res.data && res.data.error && res.data.error.code;
    if (res && res.status === 429) {
      return showUnavailable("Bạn thao tác hơi nhanh.", res.retryAfter);
    }
    if (res && res.status === 400) {
      return showNote("Thông tin chưa hợp lệ. Hãy kiểm tra lại các ô đã nhập.");
    }
    if (res && res.status === 422 && ERROR_TEXT[code]) {
      return showNote(ERROR_TEXT[code]);
    }
    return showUnavailable(null, res && res.retryAfter);
  }

  // ---- Guardian link (T-29) --------------------------------------------------------------------
  const SID_TEXT = {
    valid:
      "Đang dùng ngữ cảnh từ tin nhắn Discord (liên kết dùng được trong 30 phút). Liên kết này không chứng minh người nhận đáng tin; hãy nhập số tài khoản bạn định chuyển.",
    invalid: "Liên kết từ Discord không hợp lệ. Bạn vẫn có thể tự nhập thông tin để kiểm tra.",
    expired:
      "Liên kết từ Discord đã hết hạn hoặc không còn dùng được. Kết quả kiểm tra chỉ dựa trên thông tin bạn nhập.",
  };

  function showSidNotice(kind) {
    state.sidNotice = kind;
    $("sid-notice").hidden = !kind;
    $("sid-text").textContent = kind ? SID_TEXT[kind] : "";
    $("sid-clear").hidden = kind !== "valid";
    // With a valid link the server takes the claim from the Discord message alone, so the claim
    // fields are switched off rather than left to be silently ignored.
    const locked = kind === "valid";
    for (const id of ["org", "role", "group"]) $(id).disabled = locked;
    $("sid-fields-hint").hidden = !locked;
    if (locked) {
      clearTimeout(state.orgTimer);
      state.orgSeq += 1; // suggestions on their way no longer apply
      $("org-list").replaceChildren();
    }
  }

  function clearSid() {
    state.sid = null;
    showSidNotice(null);
  }

  // Reads the fragment, then removes it from the address bar whether or not it was usable, so the id
  // is not left in the history entry, a bookmark or a copied link. Returns true if a sid was named.
  function applySidHash() {
    const hash = location.hash;
    if (!hash) return false;
    let parsed;
    try {
      parsed = parseSidFragment(hash);
    } catch (_) {
      parsed = { present: true, sid: null };
    }
    history.replaceState(history.state, "", location.pathname + location.search);
    if (!parsed.present) return false;
    state.sid = parsed.sid;
    showSidNotice(parsed.sid ? "valid" : "invalid");
    return true;
  }

  function onHashChange() {
    // Before the configuration has loaded nothing is shown and the submit button must stay off.
    if (applySidHash() && state.config) invalidate();
  }

  function section(title, ...children) {
    return el("section", {}, el("h3", {}, title), ...children);
  }

  function evidenceItem(record, labels) {
    const label = labels[record.source] || "Nguồn khác";
    const date = L.formatDateVi(record.first_seen);
    const item = el("li", {}, date ? `${label}, từ ${date}` : label);
    const url = L.safeHttpsUrl(record.source_url);
    if (url) {
      item.append(" ", el("a", { href: url, rel: "noopener noreferrer", target: "_blank" }, "Xem nguồn"));
    }
    return item;
  }

  // `sentWithSid` is what THIS request carried, not what the page holds now (the id may be dropped
  // while the answer is on its way). `sent` is the digits typed for THIS request (null for a QR).
  function renderResult(payload, sentWithSid, sent) {
    const result = payload.result;
    const demo = payload.environment === "demo";
    const card = el(
      "div",
      { class: `card verdict-${result.verdict}`, role: "status" },
      el(
        "h2",
        {},
        el("span", { class: "icon", "aria-hidden": "true" }, ICONS[result.verdict] || "?"),
        payload.verdict_label_vi,
      ),
      el("p", { class: "action" }, payload.action_label_vi),
    );
    if (payload.disclaimer_vi) card.append(el("p", { class: "disclaimer" }, payload.disclaimer_vi));

    if (result.demo_data_used) {
      card.append(el("p", { class: "demo-note" }, demo ? DEMO_TEXT.resultNote : SIMULATED_NOTE));
    }

    const reasons = [];
    for (const item of result.contradictions) reasons.push(item.message_vi);
    for (const code of result.reason_codes) {
      const text = payload.reason_messages_vi[code];
      if (text && !reasons.includes(text)) reasons.push(text);
    }
    if (reasons.length) {
      card.append(section("Lý do", el("ul", {}, ...reasons.map((text) => el("li", {}, text)))));
    }

    // Typed in: show exactly what was typed. Scanned: only the masked number the server read.
    const recipient = result.recipient;
    const shown = sent && sent.digits ? sent.digits : recipient.account_masked;
    card.append(section("Người nhận", el("p", {}, `${recipient.bank_short} ${shown}`)));

    const holder = result.name_inquiry;
    const holderLines = [];
    if (payload.holder_name) {
      holderLines.push(el("p", { class: "holder-name" }, `Chủ tài khoản: ${payload.holder_name}`));
    } else if (payload.scope === "synthetic" && holder && holder.holder_type !== "unknown") {
      holderLines.push(el("p", {}, `Chủ tài khoản (mô phỏng): ${holder.holder_name_masked}`));
    }
    if (holderLines.length) card.append(section("Tên chủ tài khoản", ...holderLines));

    const org = payload.claimed_org;
    if (org) {
      const name = el("p", {}, org.name);
      if (org.is_synthetic) {
        name.append(el("span", { class: "badge demo" }, demo ? DEMO_TEXT.orgBadge : "Dữ liệu mô phỏng"));
      }
      const parts = [name];
      const alt = result.official_alternative;
      if (alt && alt.hotline && !org.is_synthetic) {
        parts.push(el("p", {}, `Đường dây nóng chính thức: ${alt.hotline}`));
      }
      const altUrl = alt && !org.is_synthetic ? L.safeHttpsUrl(alt.source_url) : null;
      if (altUrl) {
        parts.push(el("p", {}, el("a", { href: altUrl, rel: "noopener noreferrer", target: "_blank" }, "Nguồn thông tin chính thức")));
      }
      card.append(section("Tổ chức được nhắc tới", ...parts));
    }

    const owner = payload.registry_owner;
    const sameAsClaimed = org && owner && org.org_id === owner.org_id;
    if (owner && !sameAsClaimed) {
      const name = el("p", {}, owner.name);
      if (owner.is_synthetic) {
        name.append(el("span", { class: "badge demo" }, demo ? DEMO_TEXT.orgBadge : "Dữ liệu mô phỏng"));
      }
      const parts = [name];
      const ownerUrl = owner.is_synthetic ? null : L.safeHttpsUrl(result.registry_match.source_url);
      if (ownerUrl) {
        parts.push(el("p", {}, el("a", { href: ownerUrl, rel: "noopener noreferrer", target: "_blank" }, "Nguồn thông tin chính thức")));
      }
      card.append(section("Tài khoản chính thức của tổ chức", ...parts));
    }

    if (sentWithSid && !result.reason_codes.includes("screening_expired")) {
      const named = result.claim_used && result.claim_used.source === "discord_message";
      card.append(
        section(
          "Ngữ cảnh từ tin nhắn Discord",
          el(
            "p",
            {},
            named
              ? "Phần người nhận tự xưng (tổ chức, vai trò) được lấy từ tin nhắn Discord, không phải do bạn nhập. Số tài khoản vẫn là số bạn nhập."
              : "Tin nhắn Discord không nêu tổ chức hay vai trò nào, nên kết quả chỉ dựa trên số tài khoản bạn nhập.",
          ),
        ),
      );
    }

    const summary = result.evidence_summary;
    const records = result.evidence || [];
    if ((summary && (summary.verified > 0 || summary.unverified > 0)) || records.length) {
      const parts = [];
      if (summary && (summary.verified > 0 || summary.unverified > 0)) {
        const lines = [];
        if (summary.verified > 0) lines.push(`${summary.verified} báo cáo đã được xác minh`);
        if (summary.unverified > 0) lines.push(`${summary.unverified} báo cáo chưa xác minh`);
        parts.push(el("p", {}, lines.join(", ")));
      }
      if (records.length) {
        const labels = payload.evidence_source_labels_vi || {};
        parts.push(el("ul", { class: "evidence-list" }, ...records.map((record) => evidenceItem(record, labels))));
      }
      if (payload.public_warning_note_vi) {
        parts.push(el("p", { class: "public-warning-note" }, payload.public_warning_note_vi));
      }
      card.append(section("Báo cáo về tài khoản này", ...parts));
    }
    showResult(card);
    // An unknown or expired link is not retried silently: the answer above rests on the form only.
    if (result.reason_codes.includes("screening_expired")) {
      state.sid = null;
      showSidNotice("expired");
      // The shown answer stays bound to the request without the dropped id, and that content is
      // not sent again by the next blur.
      const rebuilt = buildBody();
      if (rebuilt.body && state.shown) {
        const key = L.requestKey(rebuilt.body);
        state.shown = { ...state.shown, key };
        state.gate.rekey(key);
      }
    }
  }

  // ---- state changes ---------------------------------------------------------------------------
  // Any edit makes the shown answer stale: remove it and drop any answer still on its way.
  function invalidate() {
    state.shown = null;
    state.staleKey = null;
    state.gate.invalidate();
    if (state.controller) state.controller.abort("changed");
    state.controller = null;
    submitButton.disabled = false;
    clearResult();
    if (state.sidNotice === "expired") showSidNotice(null); // it belonged to the result just cleared
  }

  function setTab(tab) {
    stopCamera();
    state.tab = tab;
    for (const name of ["manual", "qr"]) {
      const selected = name === tab;
      $(`tab-${name}`).setAttribute("aria-selected", String(selected));
      $(`tab-${name}`).tabIndex = selected ? 0 : -1;
      $(`panel-${name}`).hidden = !selected;
    }
    invalidate();
  }

  function buildBody() {
    const body = { recipient: null, amount_band: $("amount").value };
    if (state.tab === "qr") {
      if (!state.qr) return { error: "Hãy quét hoặc tải một ảnh mã VietQR trước." };
      body.recipient = { vietqr_payload: state.qr.payload };
    } else {
      const account = $("account").value.trim();
      if (!account) return { error: "Hãy nhập số tài khoản." };
      body.recipient = { bank: $("bank").value, account_no: account };
    }
    if (!$("amount").value) return { error: "Hãy chọn khoảng số tiền." };
    if (state.sid) body.screening_id = state.sid;
    // Disabled fields (a valid Discord link is in use) are not sent: the id alone supplies the claim.
    if (!$("org").disabled) {
      const org = $("org").value.trim();
      if (org) body.claimed_org_raw = org;
    }
    if (!$("role").disabled && $("role").value) body.claimed_role = $("role").value;
    if (!$("group").disabled && !$("group-field").hidden && $("group").value) {
      body.guild_hash = $("group").value;
    }
    return { body };
  }

  async function onSubmit(event) {
    event.preventDefault();
    await runCheck("button");
  }

  // The one way a check starts, whatever the input: "auto" (an input was completed) or "button".
  async function runCheck(trigger, staleNote = false) {
    const explicit = trigger === "button";
    const built = buildBody();
    if (built.error) {
      if (explicit) showNote(built.error);
      return;
    }
    const manual = state.tab === "manual";
    if (!explicit && manual && !L.manualReady($("bank").value, $("account").value)) return;
    // Same content as the answer shown or on its way: nothing to do (the button may repeat a finished check).
    const token = state.gate.begin(L.requestKey(built.body), explicit && state.controller === null);
    if (token === null) return;
    if (state.controller) state.controller.abort("changed");
    const sentWithSid = Boolean(built.body.screening_id);
    const sent = manual ? { digits: L.normalizeAccount($("account").value) } : null;
    const controller = new AbortController();
    state.controller = controller;
    submitButton.disabled = true;
    const waiting = el("p", { class: "hint", role: "status" }, "Đang kiểm tra…");
    // A stale answer keeps its note on screen until the new answer arrives.
    if (staleNote) resultBox.replaceChildren(el("p", { class: "hint" }, STALE_TEXT), waiting);
    else resultBox.replaceChildren(waiting);
    let res;
    try {
      res = await call("/check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(built.body),
      }, controller);
    } catch (_) {
      if (!state.gate.isCurrent(token)) return; // the input changed: this answer no longer applies
      state.gate.fail(token);
      state.controller = null;
      submitButton.disabled = false;
      return showUnavailable("Hệ thống chưa trả lời kịp.");
    }
    if (!state.gate.isCurrent(token)) return;
    state.controller = null;
    submitButton.disabled = false;
    if (res.ok && res.data && res.data.result) {
      state.staleKey = null;
      state.shown = { key: L.requestKey(built.body), issuedAt: Date.now() };
      return renderResult(res.data, sentWithSid, sent);
    }
    state.gate.fail(token);
    showFailure(res);
  }

  // A keystroke or any other edit: the shown answer no longer matches the input, so it goes away
  // (unless the content is in fact the same). A keystroke never starts a check.
  function onEdit() {
    const built = buildBody();
    if (built.body && state.gate.hasKey(L.requestKey(built.body))) return;
    invalidate();
  }

  // The input is complete (a field was left, Enter, a select changed, a scan decoded): check by
  // itself, but only when bank + account (or a decoded QR) + amount are all there and the same
  // content is not already shown or on its way.
  function formFields() {
    return {
      tab: state.tab,
      bank: $("bank").value,
      account: $("account").value,
      amount: $("amount").value,
      hasQr: Boolean(state.qr),
    };
  }

  // The answer on screen, or the one whose "too old" note is on screen, as a state for the logic.
  function shownState(key) {
    if (state.shown) return L.shownResultState(state.shown, key, Date.now());
    return state.staleKey !== null && state.staleKey === key ? "stale" : "none";
  }

  // The ordinary next action (focus, Enter, leaving a field, a select) on a stale answer whose
  // input is still complete checks again by itself. Returns true when it did.
  function maybeRecheck(trigger) {
    if (state.controller) return false;
    const built = buildBody();
    if (!built.body) return false;
    const key = L.requestKey(built.body);
    if (!L.shouldRecheck(shownState(key), trigger, formFields())) return false;
    state.shown = null;
    state.staleKey = null;
    state.gate.invalidate(); // the dedup must not swallow the repeat of a stale answer
    runCheck("auto", true);
    return true;
  }

  function maybeAutoRun(trigger) {
    if (maybeRecheck(trigger)) return;
    const built = buildBody();
    if (!built.body) return;
    if (L.shouldAutoRun(trigger, formFields(), L.requestKey(built.body), state.gate.lastKey)) {
      runCheck("auto");
    }
  }

  // A shown answer older than RESULT_TTL_MS, or no longer matching the input, is removed and the
  // visitor is told to check again before transferring.
  function checkFreshness() {
    if (!state.shown || state.controller) return;
    const built = buildBody();
    const key = built.body ? L.requestKey(built.body) : null;
    const verdict = L.shownResultState(state.shown, key, Date.now());
    if (verdict === "fresh") return;
    invalidate();
    if (verdict === "stale") {
      state.staleKey = key; // remembered so the next user action can check again
      showNote(STALE_TEXT, false);
    }
  }

  // The page came back (focus, visible): a stale answer is checked again, otherwise it is tidied.
  function onResume(trigger) {
    if (!maybeRecheck(trigger)) checkFreshness();
  }

  // ---- QR: one request path for a camera frame and an uploaded file -----------------------------
  // Resolves { stale: true } when the input changed meanwhile, else { res } (null on a network failure).
  async function sendQrImage(image) {
    if (state.qrController) state.qrController.abort("changed");
    state.qrSeq += 1; // an answer on its way for an older image no longer applies
    const mine = state.qrSeq;
    const controller = new AbortController();
    state.qrController = controller;
    const data = new FormData();
    data.append("image", image);
    let res = null;
    try {
      res = await call("/qr", { method: "POST", body: data }, controller);
    } catch (_) {
      res = null;
    }
    if (mine !== state.qrSeq) return { stale: true };
    return { res };
  }

  // Keeps the payload the server decoded and starts the check; the browser never parses the QR itself.
  function acceptQr(data) {
    const recipient = data.recipient;
    state.qr = { payload: data.vietqr_payload, bank: recipient.bank_short, masked: recipient.account_masked };
    $("qr-status").textContent = `Đã đọc: ${recipient.bank_short} ${recipient.account_masked}`;
    maybeAutoRun("decode");
  }

  function qrFailureText(res) {
    const code = res && res.data && res.data.error && res.data.error.code;
    if (res && res.status === 429) return `Bạn thao tác hơi nhanh. Thử lại sau ${res.retryAfter || 3} giây.`;
    if (res && res.status === 422 && ERROR_TEXT[code]) return ERROR_TEXT[code];
    return CAMERA_TEXT.later;
  }

  async function onQrFile(event) {
    const input = event.target;
    const file = input.files && input.files[0];
    stopCamera();
    state.qr = null;
    invalidate();
    const status = $("qr-status");
    if (!file) {
      status.textContent = "";
      return;
    }
    if (!["image/png", "image/jpeg"].includes(file.type) || file.size > MAX_IMAGE_BYTES) {
      status.textContent = "Chỉ nhận ảnh PNG hoặc JPEG, tối đa 5 MB.";
      input.value = "";
      return;
    }
    status.textContent = CAMERA_TEXT.reading;
    const out = await sendQrImage(file);
    input.value = ""; // the image itself is not kept
    if (out.stale) return;
    if (out.res && out.res.ok && out.res.data && out.res.data.recipient) return acceptQr(out.res.data);
    status.textContent = out.res ? qrFailureText(out.res) : CAMERA_TEXT.later;
  }

  // ---- camera ----------------------------------------------------------------------------------
  function cameraSupported() {
    return Boolean(window.isSecureContext && navigator.mediaDevices && navigator.mediaDevices.getUserMedia);
  }

  function stopTracks(stream) {
    for (const track of stream.getTracks()) track.stop();
  }

  // Stops every track and forgets everything about the camera. Safe to call at any time, any number of times.
  function stopCamera(message) {
    const wasOn = camera.session.stream !== null || state.scanner.state === "starting";
    clearTimeout(camera.timer);
    camera.timer = null;
    const held = camera.session.release(); // also makes every pending open, loop and upload stale
    if (held) stopTracks(held);
    $("cam-video").srcObject = null;
    camera.detector = null;
    camera.busy = false;
    camera.scratch = null;
    state.scanner.stop();
    $("cam-live").hidden = true;
    $("cam-capture").hidden = true;
    $("cam-start").hidden = !cameraSupported();
    if (message !== undefined && (wasOn || message)) $("qr-status").textContent = message;
  }

  function cameraErrorText(error) {
    const name = error && error.name;
    if (name === "NotAllowedError" || name === "SecurityError") return CAMERA_TEXT.denied;
    if (name === "NotFoundError" || name === "OverconstrainedError") return CAMERA_TEXT.missing;
    return CAMERA_TEXT.failed;
  }

  function loadJsQr() {
    if (window.jsQR) return Promise.resolve();
    if (camera.jsqr) return camera.jsqr;
    camera.jsqr = new Promise((resolve, reject) => {
      const script = document.createElement("script");
      script.src = "/web/assets/jsQR-1.4.0.js"; // self-hosted, audited, loaded only when needed
      script.onload = () => resolve();
      script.onerror = () => {
        camera.jsqr = null;
        reject(new Error("jsQR"));
      };
      document.head.append(script);
    });
    return camera.jsqr;
  }

  // The browser's own detector if it reads QR codes, else jsQR, else null (the "Chụp" button).
  // It only says that a QR is in view; the server decides who the recipient is.
  async function makeDetector() {
    if ("BarcodeDetector" in window) {
      try {
        const formats = await window.BarcodeDetector.getSupportedFormats();
        if (formats.includes("qr_code")) {
          const native = new window.BarcodeDetector({ formats: ["qr_code"] });
          return {
            async detect(video) {
              const codes = await native.detect(video);
              return codes.length ? codes[0].rawValue : null;
            },
          };
        }
      } catch (_) {
        // fall through to jsQR
      }
    }
    try {
      await loadJsQr();
    } catch (_) {
      return null;
    }
    return {
      async detect(video) {
        const size = L.scaleToFit(video.videoWidth, video.videoHeight, L.MAX_DETECT_SIDE);
        if (!size.width) return null;
        if (!camera.scratch) camera.scratch = document.createElement("canvas");
        camera.scratch.width = size.width;
        camera.scratch.height = size.height;
        const context = camera.scratch.getContext("2d", { willReadFrequently: true });
        context.drawImage(video, 0, 0, size.width, size.height);
        const image = context.getImageData(0, 0, size.width, size.height);
        const code = window.jsQR(image.data, size.width, size.height, { inversionAttempts: "dontInvert" });
        return code ? code.data : null;
      },
    };
  }

  // The one frame that is sent: the full camera frame, at most MAX_FRAME_SIDE on its long side.
  function frameToBlob(video) {
    const size = L.scaleToFit(video.videoWidth, video.videoHeight, L.MAX_FRAME_SIDE);
    if (!size.width) return Promise.resolve(null);
    const canvas = document.createElement("canvas");
    canvas.width = size.width;
    canvas.height = size.height;
    canvas.getContext("2d").drawImage(video, 0, 0, size.width, size.height);
    return new Promise((resolve) => canvas.toBlob((blob) => resolve(blob), "image/jpeg", 0.9));
  }

  // `rawValue` is what the detector read (null for a manual capture). The scanner is already `sending`.
  // `token` is the camera attempt this upload belongs to; a closed or replaced camera drops it.
  async function sendFrame(rawValue, token) {
    if (!camera.session.beginSend(token)) return; // one upload at a time, and only for this attempt
    try {
      await uploadFrame(rawValue, token);
    } finally {
      camera.session.endSend(token);
    }
  }

  async function uploadFrame(rawValue, token) {
    const status = $("qr-status");
    status.textContent = CAMERA_TEXT.reading;
    const blob = await frameToBlob($("cam-video"));
    if (!camera.session.isCurrent(token)) return;
    if (!blob) {
      state.scanner.fail();
      return stopCamera(CAMERA_TEXT.failed);
    }
    const out = await sendQrImage(blob);
    // closed or replaced while waiting: the answer belongs to nobody
    if (out.stale || !camera.session.isCurrent(token) || state.scanner.state !== "sending") return;
    const res = out.res;
    if (res && res.ok && res.data && res.data.recipient) {
      state.scanner.succeeded(rawValue);
      stopCamera();
      return acceptQr(res.data);
    }
    if (!res) {
      state.scanner.fail();
      return stopCamera(CAMERA_TEXT.later);
    }
    const code = res.data && res.data.error && res.data.error.code;
    const decision = state.scanner.rejected(res.status, code, res.retryAfter, performance.now());
    if (decision.action === "cooldown") status.textContent = CAMERA_TEXT.retry;
    else if (decision.action === "wait") status.textContent = qrFailureText(res);
    else stopCamera(decision.action === "fallback" ? CAMERA_TEXT.fallback : qrFailureText(res));
  }

  async function scanTick(token) {
    camera.timer = null;
    if (!camera.session.loopCurrent(token)) return; // an old loop ends here
    const video = $("cam-video");
    if (!camera.busy && camera.detector && video.videoWidth > 0 && state.scanner.canDetect(performance.now())) {
      camera.busy = true;
      try {
        const raw = await camera.detector.detect(video);
        if (raw && camera.session.loopCurrent(token) && state.scanner.detect(raw, performance.now())) {
          await sendFrame(raw, token);
        }
      } catch (_) {
        // a frame the detector could not use is simply skipped
      } finally {
        if (camera.session.isCurrent(token)) camera.busy = false;
      }
    }
    if (camera.session.loopCurrent(token)) {
      camera.timer = setTimeout(() => scanTick(token), L.SCAN_INTERVAL_MS);
    }
  }

  async function openCamera() {
    if (!cameraSupported() || !state.scanner.start()) return;
    const token = camera.session.begin();
    state.qr = null;
    invalidate();
    $("cam-start").hidden = true;
    $("cam-live").hidden = false;
    $("qr-status").textContent = CAMERA_TEXT.opening;
    let stream;
    try {
      stream = await navigator.mediaDevices.getUserMedia({
        video: { facingMode: { ideal: "environment" } },
        audio: false,
      });
    } catch (error) {
      if (!camera.session.isCurrent(token)) return; // closed meanwhile: nothing to report
      state.scanner.fail();
      return stopCamera(cameraErrorText(error));
    }
    // Closed (or closed and opened again) while the permission prompt was up: this stream is not wanted.
    if (camera.session.offer(token, stream) === "stop") {
      stopTracks(stream);
      return;
    }
    const video = $("cam-video");
    video.srcObject = stream;
    try {
      await video.play();
    } catch (_) {
      // autoplay is requested in the markup; a refused play() is not fatal
    }
    if (!camera.session.isCurrent(token) || state.scanner.state !== "starting") return;
    state.scanner.started();
    const detector = await makeDetector();
    if (!camera.session.isCurrent(token)) return;
    camera.detector = detector;
    $("cam-capture").hidden = detector !== null;
    $("qr-status").textContent = detector ? CAMERA_TEXT.aim : CAMERA_TEXT.aimManual;
    scanTick(token);
  }

  async function captureNow() {
    const token = camera.session.token;
    if (state.scanner.detect(null, performance.now())) await sendFrame(null, token);
  }

  // ---- test session (T-42) -----------------------------------------------------------------------
  function applySessionUi() {
    const config = state.config;
    $("session-form").hidden = !config.test_session_available || config.test_session;
    $("session-active").hidden = !config.test_session;
  }

  async function onSessionSubmit(event) {
    event.preventDefault();
    const input = $("session-code");
    const code = input.value;
    input.value = ""; // the code is never kept
    const status = $("session-status");
    if (code.length < 8) {
      status.textContent = "Mã chưa đúng.";
      return;
    }
    let res;
    try {
      res = await call("/test-session", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({ code }),
      }, new AbortController());
    } catch (_) {
      status.textContent = "Chưa kết nối được. Hãy thử lại sau.";
      return;
    }
    if (res.status === 429) status.textContent = `Bạn thao tác hơi nhanh. Thử lại sau ${res.retryAfter || 60} giây.`;
    else if (!res.ok) status.textContent = "Mã chưa đúng.";
    else {
      status.textContent = "";
      await refreshConfig();
    }
  }

  async function onSessionExit() {
    try {
      await call("/test-session", { method: "DELETE" }, new AbortController());
    } catch (_) {
      // the cookie expires on its own; the next config read shows the truth
    }
    await refreshConfig();
  }

  // A new session (or none) changes which data answers, so any shown answer is dropped.
  async function refreshConfig() {
    let res;
    try {
      res = await call("/config", { method: "GET" }, new AbortController());
    } catch (_) {
      return;
    }
    if (!res.ok || !res.data) return;
    state.config = res.data;
    applySessionUi();
    invalidate();
  }

  // ---- organisation suggestions ----------------------------------------------------------------
  function onOrgInput() {
    onEdit();
    clearTimeout(state.orgTimer);
    state.orgSeq += 1; // suggestions on their way for older text no longer apply
    const text = $("org").value.trim();
    if (text.length < 2) {
      $("org-list").replaceChildren();
      return;
    }
    state.orgTimer = setTimeout(async () => {
      const mine = state.orgSeq;
      let res;
      try {
        res = await call(`/orgs?q=${encodeURIComponent(text)}`, { method: "GET" }, new AbortController());
      } catch (_) {
        return;
      }
      if (mine !== state.orgSeq || !res.ok || !res.data) return;
      $("org-list").replaceChildren(
        ...res.data.orgs.map((org) => {
          const option = el("option", { value: org.name });
          if (org.is_synthetic) option.label = `${org.name} (mô phỏng)`;
          return option;
        }),
      );
    }, 250);
  }

  // ---- start-up --------------------------------------------------------------------------------
  function applyPreset(preset) {
    clearSid(); // a preset fills role and group itself, so the Discord context is dropped first
    clearTimeout(state.orgTimer); // suggestions for text that is about to be cleared
    state.orgSeq += 1;
    $("org-list").replaceChildren();
    setTab("manual");
    $("bank").value = preset.bank;
    $("account").value = preset.account_no;
    $("amount").value = preset.amount_band;
    $("role").value = preset.claimed_role;
    $("org").value = "";
    if (!$("group-field").hidden) $("group").value = preset.guild_hash;
    invalidate();
  }

  async function start() {
    fillSelect($("amount"), [["", "Chọn khoảng số tiền"], ...AMOUNTS]);
    fillSelect($("role"), ROLES);
    let res;
    try {
      res = await call("/config", { method: "GET" }, new AbortController());
    } catch (_) {
      return showUnavailable("Chưa tải được cấu hình trang.");
    }
    if (!res.ok || !res.data) return showUnavailable("Chưa tải được cấu hình trang.");
    state.config = res.data;
    fillSelect($("bank"), res.data.banks.map((bank) => [bank.short_name, `${bank.name} (${bank.short_name})`]));
    const banner = $("env-banner");
    if (res.data.environment === "demo") {
      banner.textContent = DEMO_TEXT.banner;
      banner.hidden = false;
      $("presets-hint").textContent = DEMO_TEXT.presets;
      document.querySelector('label[for="group"]').textContent = DEMO_TEXT.group;
      fillSelect($("group"), [["", "Không chọn nhóm"], ...res.data.demo_groups.map((g) => [g.guild_hash, g.label])]);
      $("group-field").hidden = res.data.demo_groups.length === 0;
      const buttons = res.data.presets.map((preset) => {
        const button = el("button", { type: "button" }, preset.label);
        button.addEventListener("click", () => applyPreset(preset));
        return button;
      });
      $("preset-buttons").replaceChildren(...buttons);
      $("presets").hidden = buttons.length === 0;
    }
    applySessionUi();
    $("cam-start").hidden = !cameraSupported();
    $("cam-hint").hidden = cameraSupported();
    submitButton.disabled = false;
    form.addEventListener("submit", onSubmit);
    form.addEventListener("input", (event) => {
      if (event.target.id !== "org" && event.target.id !== "qr-file") onEdit();
    });
    form.addEventListener("change", (event) => {
      if (event.target.id === "qr-file") return;
      onEdit();
      maybeAutoRun(event.target.tagName === "SELECT" ? "select" : "change");
    });
    // Leaving a text field, or Enter in it, completes the input. (Enter is handled here so the
    // browser's own form submit does not repeat a check that was just started.)
    form.addEventListener("focusout", (event) => {
      // Focus moving to the result box (an error card takes it) is not the user leaving the field.
      if (event.relatedTarget === resultBox) return;
      if (event.target.tagName === "INPUT" && event.target.type === "text") maybeAutoRun("blur");
    });
    form.addEventListener("keydown", (event) => {
      if (event.key !== "Enter" || event.target.tagName !== "INPUT") return;
      event.preventDefault();
      maybeAutoRun("enter");
    });
    // The age of the shown answer is checked on a timer and whenever the page comes back.
    setInterval(checkFreshness, L.FRESHNESS_POLL_MS);
    window.addEventListener("focus", () => onResume("focus"));
    $("org").addEventListener("input", onOrgInput);
    $("qr-file").addEventListener("change", onQrFile);
    $("cam-start").addEventListener("click", openCamera);
    $("cam-capture").addEventListener("click", captureNow);
    $("cam-stop").addEventListener("click", () => stopCamera(""));
    $("session-form").addEventListener("submit", onSessionSubmit);
    $("session-exit").addEventListener("click", onSessionExit);
    // The camera never stays on behind a hidden or closed page.
    document.addEventListener("visibilitychange", () => {
      if (document.hidden) stopCamera(CAMERA_TEXT.hidden);
      else onResume("visible");
    });
    window.addEventListener("pagehide", () => stopCamera());
    $("tab-manual").addEventListener("click", () => setTab("manual"));
    $("tab-qr").addEventListener("click", () => setTab("qr"));
    // Keyboard: arrows, Home and End move between the two tabs (the unselected one is not in the
    // tab order, so without this a keyboard user could never reach the QR tab).
    for (const name of ["manual", "qr"]) {
      $(`tab-${name}`).addEventListener("keydown", (event) => {
        const keys = { ArrowLeft: "manual", ArrowUp: "manual", Home: "manual", ArrowRight: "qr", ArrowDown: "qr", End: "qr" };
        const target = keys[event.key];
        if (!target) return;
        event.preventDefault();
        if (target !== state.tab) setTab(target); // keep a shown answer when nothing changes
        $(`tab-${target}`).focus();
      });
    }
  }

  // The fragment is read and stripped before any network call (start() is the first one).
  applySidHash();
  window.addEventListener("hashchange", onHashChange);
  $("sid-clear").addEventListener("click", () => {
    clearSid();
    if (state.config) invalidate(); // same guard as onHashChange: the button stays off until config loads
  });
  start();
})();
