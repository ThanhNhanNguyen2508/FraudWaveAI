/* SafeTransfer Check (T-23, D-064). Talks only to its own server (/web/api); holds no secret.
 * Everything is built from DOM nodes and text, never from HTML strings. Nothing is stored in the browser.
 * Verdict wording and the reasons come from the server (reasons.py); this file only lays them out.
 * T-29: a Guardian link may carry a screening id in the URL fragment (#sid=scr_...). It is read once,
 * removed from the address bar at once, kept in memory only, and sent in the body of /check only.
 */
(() => {
  "use strict";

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
    checkSeq: 0, // bumped on every change: an answer that arrives for an older value is dropped
    qrSeq: 0,
    orgSeq: 0,
    controller: null,
    qrController: null,
    orgTimer: null,
    sid: null, // Guardian screening id: in memory only, never stored and never put in a URL
    sidNotice: null, // null | "valid" | "invalid" | "expired"
  };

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
        credentials: "omit",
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
  function showNote(message) {
    showResult(el("div", { class: "card", role: "alert" }, el("p", {}, message)));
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

  // `sentWithSid` is what THIS request carried, not what the page holds now (the id may be dropped
  // while the answer is on its way).
  function renderResult(payload, sentWithSid) {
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

    if (result.demo_data_used) {
      card.append(
        el(
          "p",
          { class: "demo-note" },
          "Kết quả này dùng dữ liệu mô phỏng (demo): tổ chức, nhóm, chủ tài khoản hoặc báo cáo mẫu. Không phải dữ liệu thật.",
        ),
      );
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

    const recipient = result.recipient;
    card.append(section("Người nhận", el("p", {}, `${recipient.bank_short} ${recipient.account_masked}`)));

    const holder = result.name_inquiry;
    const holderLines = [];
    if (demo && holder && holder.holder_type !== "unknown") {
      holderLines.push(el("p", {}, `Chủ tài khoản (mô phỏng): ${holder.holder_name_masked}`));
    }
    holderLines.push(
      el("p", { class: "muted" }, "Chưa xác minh tên chủ tài khoản qua ngân hàng: SafeTransfer không gọi ngân hàng."),
    );
    card.append(section("Tên chủ tài khoản", ...holderLines));

    const org = payload.claimed_org;
    if (org) {
      const name = el("p", {}, org.name);
      if (org.is_synthetic) name.append(el("span", { class: "badge demo" }, "Tổ chức demo"));
      const parts = [name];
      const alt = result.official_alternative;
      if (alt && alt.hotline && !org.is_synthetic) {
        parts.push(el("p", {}, `Đường dây nóng chính thức: ${alt.hotline}`));
      }
      if (alt && alt.source_url && !org.is_synthetic && alt.source_url.startsWith("https://")) {
        parts.push(el("p", {}, el("a", { href: alt.source_url, rel: "noopener noreferrer", target: "_blank" }, "Nguồn thông tin chính thức")));
      }
      card.append(section("Tổ chức được nhắc tới", ...parts));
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
    if (summary && (summary.verified > 0 || summary.unverified > 0)) {
      const lines = [];
      if (summary.verified > 0) lines.push(`${summary.verified} báo cáo đã được xác minh`);
      if (summary.unverified > 0) lines.push(`${summary.unverified} báo cáo chưa xác minh`);
      card.append(section("Báo cáo về tài khoản này", el("p", {}, lines.join(", "))));
    }
    showResult(card);
    // An unknown or expired link is not retried silently: the answer above rests on the form only.
    if (result.reason_codes.includes("screening_expired")) {
      state.sid = null;
      showSidNotice("expired");
    }
  }

  // ---- state changes ---------------------------------------------------------------------------
  // Any edit makes the shown answer stale: remove it and drop any answer still on its way.
  function invalidate() {
    state.checkSeq += 1;
    if (state.controller) state.controller.abort("changed");
    state.controller = null;
    submitButton.disabled = false;
    clearResult();
    if (state.sidNotice === "expired") showSidNotice(null); // it belonged to the result just cleared
  }

  function setTab(tab) {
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
      if (!state.qr) return { error: "Hãy tải một ảnh mã VietQR trước." };
      body.recipient = { vietqr_payload: state.qr.payload };
    } else {
      const account = $("account").value.trim();
      if (!account) return { error: "Hãy nhập số tài khoản." };
      body.recipient = { bank: $("bank").value, account_no: account };
    }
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
    const built = buildBody();
    if (built.error) return showNote(built.error);
    invalidate();
    const mine = state.checkSeq;
    const sentWithSid = Boolean(built.body.screening_id);
    const controller = new AbortController();
    state.controller = controller;
    submitButton.disabled = true;
    resultBox.replaceChildren(el("p", { class: "hint", role: "status" }, "Đang kiểm tra…"));
    let res;
    try {
      res = await call("/check", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify(built.body),
      }, controller);
    } catch (_) {
      if (mine !== state.checkSeq) return; // the input changed: this answer no longer applies
      submitButton.disabled = false;
      return showUnavailable("Hệ thống chưa trả lời kịp.");
    }
    if (mine !== state.checkSeq) return;
    submitButton.disabled = false;
    if (res.ok && res.data && res.data.result) return renderResult(res.data, sentWithSid);
    showFailure(res);
  }

  // ---- QR upload -------------------------------------------------------------------------------
  async function onQrFile(event) {
    const input = event.target;
    const file = input.files && input.files[0];
    state.qr = null;
    invalidate();
    if (state.qrController) state.qrController.abort("changed");
    state.qrSeq += 1; // an answer on its way for an older file no longer applies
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
    const mine = state.qrSeq;
    const controller = new AbortController();
    state.qrController = controller;
    status.textContent = "Đang đọc mã QR…";
    const data = new FormData();
    data.append("image", file);
    let res;
    try {
      res = await call("/qr", { method: "POST", body: data }, controller);
    } catch (_) {
      if (mine !== state.qrSeq) return;
      status.textContent = "Chưa đọc được ảnh lúc này. Hãy thử lại sau.";
      return;
    } finally {
      input.value = ""; // the image itself is not kept
    }
    if (mine !== state.qrSeq) return;
    if (res.ok && res.data && res.data.recipient) {
      const recipient = res.data.recipient;
      state.qr = { payload: res.data.vietqr_payload, bank: recipient.bank_short, masked: recipient.account_masked };
      status.textContent = `Đã đọc: ${recipient.bank_short} ${recipient.account_masked}`;
      return;
    }
    const code = res.data && res.data.error && res.data.error.code;
    if (res.status === 429) status.textContent = `Bạn thao tác hơi nhanh. Thử lại sau ${res.retryAfter || 3} giây.`;
    else if (res.status === 422 && ERROR_TEXT[code]) status.textContent = ERROR_TEXT[code];
    else status.textContent = "Chưa đọc được ảnh lúc này. Hãy thử lại sau.";
  }

  // ---- organisation suggestions ----------------------------------------------------------------
  function onOrgInput() {
    invalidate();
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
          if (org.is_synthetic) option.label = `${org.name} (demo)`;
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
    fillSelect($("amount"), AMOUNTS);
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
      banner.textContent = "Chế độ demo: mọi dữ liệu ở đây là mô phỏng, không phải dữ liệu thật.";
      banner.hidden = false;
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
    submitButton.disabled = false;
    form.addEventListener("submit", onSubmit);
    form.addEventListener("input", (event) => {
      if (event.target.id !== "org" && event.target.id !== "qr-file") invalidate();
    });
    form.addEventListener("change", (event) => {
      if (event.target.id !== "qr-file") invalidate();
    });
    $("org").addEventListener("input", onOrgInput);
    $("qr-file").addEventListener("change", onQrFile);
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
