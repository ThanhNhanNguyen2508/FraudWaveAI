/* The two slow-paced modes (Case Lab, Người dân) and the measurement tab. */
(() => {
  "use strict";
  const A = window.Atlas, API = window.AtlasAPI;
  const { S, $, esc, labelOf } = A;
  const VERDICT = { red: ["ĐỎ", "#ef4444"], amber: ["VÀNG", "#f59e0b"], grey: ["XÁM", "#94a3b8"], green: ["XANH", "#22c55e"] };

  // ---------------------------------------------------------------- view switching
  function setView(view) {
    document.body.dataset.view = view;
    for (const b of document.querySelectorAll("#seg-view button")) b.classList.toggle("on", b.dataset.v === view);
    A.select(null);
    if (S.focusRing) A.focusRing(S.focusRing);
    A.freeze(view !== "live");
    $("#labpanel").classList.toggle("hidden", view !== "lab");
    $("#citizen").classList.toggle("hidden", view !== "citizen");
    clearStage();
    if (view === "lab") openLab();
    if (view === "citizen") openCitizen();
    if (view === "live") setTimeout(() => A.fitAll(700), 100);
  }

  // ---------------------------------------------------------------- the stage: what the graph shows
  function clearStage() {
    S.focus = null; S.extra = { nodes: [], links: [] };
    A.refreshGraph(); A.repaint3D();
  }
  function stage(ids) {
    const data = L.analysis;
    const known = new Map(S.nodes);
    const extra = [];
    for (const n of data.nodes) {
      if (known.has(n.id)) continue;
      const link = data.links.find((l) => l.source === n.id || l.target === n.id);
      const other = link && known.get(link.source === n.id ? link.target : link.source);
      const copy = { ...n };
      if (other && other.x != null) { copy.x = other.x + (Math.random() - 0.5) * 60; copy.y = other.y + (Math.random() - 0.5) * 60; }
      extra.push(copy);
    }
    const have = new Set([...S.links.keys()]);
    const links = data.links.filter((l) => !have.has(l.source < l.target ? `${l.source}|${l.target}` : `${l.target}|${l.source}`)).map((l) => ({ ...l }));
    S.extra = { nodes: extra, links };
    S.focus = new Set(ids);
    A.refreshGraph(); A.repaint3D();
    setTimeout(() => zoomTo((n) => S.focus && S.focus.has(n.id)), 500);
  }
  function zoomTo(pred) {
    if (!S.graph || S.mode !== "2d") return;
    S.graph.zoomToFit(700, 160, pred);
    setTimeout(() => {
      const k = Math.min(S.graph.zoom(), 4), c = S.graph.centerAt();
      S.graph.zoom(k, 300); S.graph.centerAt(c.x - 220 / k, c.y, 300);
    }, 720);
  }

  // ---------------------------------------------------------------- Case Lab
  let L = {};
  const STEPS = ["Tách tin nhắn", "Nó chạm vào đâu", "Đường dây lộ diện", "Trước khi tiền rời ví", "Bàn giao"];

  async function openLab() {
    L = { step: 1, samples: [], text: "", analysis: null, check: null, first: null, handoff: null, includeClaim: false, busy: false, error: "" };
    render();
    try { L.samples = await API.call("api/lab/samples"); } catch (e) { L.error = e.message; }
    render();
  }

  async function run(fn) {
    if (L.busy) return;
    L.busy = true; L.error = ""; render();
    try { await fn(); } catch (e) { L.error = e.status === 404 ? "Phiên đã hết hạn: hãy tách lại tin nhắn." : e.message; }
    L.busy = false; render();
  }

  const chipLine = (c) => `<div class="chipline"><span class="dotc" style="background:${A.TYPE[c.node.type].c};color:${A.TYPE[c.node.type].c}"></span>
    <b>${esc(labelOf(c.node))}</b><span class="kind">${esc(A.TYPE[c.node.type].vi)}</span></div>`;

  function stepBody() {
    const a = L.analysis;
    if (L.step === 1) {
      return `<p class="lead">Chọn một tin nhắn mẫu, hoặc tự gõ. Chỉ STK dải demo <code>999000…</code> được xử lý; không gì được lưu vào đồ thị chung.</p>
        <div class="samples">${L.samples.map((s) => `<button class="sample${L.text === s.text ? " on" : ""}" data-sample="${s.id}"><b>${esc(s.title)}</b><span>${esc(s.teaches)}</span></button>`).join("")}</div>
        <textarea id="lab-text" maxlength="2000" placeholder="Dán tin nhắn đáng ngờ vào đây…">${esc(L.text)}</textarea>
        ${a ? `<div class="result">${a.claimed_org ? `<div class="chipline claim">Lời tự xưng: <b>${esc(a.claimed_org)}</b></div>` : ""}${a.chips.map(chipLine).join("") || '<div class="empty">Không thấy link, số điện thoại hay STK nào.</div>'}
          ${a.skipped.map((x) => `<div class="chipline skipped">${esc(x)} · ngoài dải demo, không xử lý</div>`).join("")}
          <div class="small">Đọc bằng: ${a.engine === "guardians" ? "Guardians /v1/screen" : "bộ tách mẫu (regex)"}</div></div>` : ""}
        ${a && a.case_id ? '<button class="btn primary next" data-go="2">Nó chạm vào đâu? →</button>' : '<button class="btn primary next" data-act="analyze">Tách tin nhắn</button>'}`;
    }
    if (L.step === 2) {
      return `<p class="lead">Phần còn lại của đồ thị mờ đi. Đây là những gì tin nhắn này chạm vào.</p>
        ${a.chips.map((c) => `${chipLine(c)}<div class="caption">${c.node.status === "official" ? `Kênh chính thức của <b>${esc(c.node.official_of)}</b>${c.node.abused ? ", đang bị kẻ gian chèn vào tin" : ""}`
          : c.known ? `Đã xuất hiện <b>${c.events}</b> lần ở <b>${c.groups}</b> nhóm${c.ring ? `, thuộc đường dây <b>${esc(c.ring)}</b>` : ""}` : "Chưa từng thấy trước tin nhắn này"}</div>`).join("")}
        ${a.dna ? `<div class="note warn"><b>Không chung hạ tầng với ai, nhưng khớp ${Math.round(a.dna.similarity * 100)}% kịch bản với ${a.dna.messages} tin của ${esc(a.dna.ring)}.</b><br>Đây là manh mối (cạnh đứt), chưa phải bằng chứng: kịch bản có thể bị sao chép.</div>` : ""}
        <button class="btn primary next" data-go="3">${a.ring ? "Mở rộng đường dây →" : "Tiếp →"}</button>`;
    }
    if (L.step === 3) {
      if (!a.ring) return `<p class="lead">Không có đường dây nào lộ ra: những gì trong tin nhắn không dùng chung hạ tầng với ai. Đồ thị không bịa liên kết.</p>
        <button class="btn primary next" data-go="4">Trước khi tiền rời ví →</button>`;
      const r = a.ring;
      return `<p class="lead"><b style="color:${A.ringColor(r.id)}">${esc(r.name)}</b><br>${r.size} thực thể · ${r.groups} nhóm · ${r.verified} đã xác minh${r.lead_hours ? ` · FraudWave thấy trước cảnh báo ${(r.lead_hours / 24).toFixed(1)} ngày` : ""}</p>
        <h4>Tài khoản bóng <span class="hint">chưa ai báo cáo</span></h4>
        ${a.shadows.slice(0, 5).map((s) => `<div class="shadow"><b>${esc(labelOf(s))}</b><span style="color:#f59e0b">cần xác minh · ${Math.round(s.risk * 100)}%</span>
          <div class="why-chain">Vì sao: ${s.why.map(esc).join(" → ")}</div></div>`).join("") || '<div class="empty">Không có.</div>'}
        <button class="btn primary next" data-go="4">Trước khi tiền rời ví →</button>`;
    }
    if (L.step === 4) {
      const c = L.check;
      const card = (title, v) => `<div class="vcard" style="--c:${VERDICT[v.verdict] ? VERDICT[v.verdict][1] : "#94a3b8"}"><div class="h">${title}</div>
        <div class="v">${VERDICT[v.verdict] ? VERDICT[v.verdict][0] : "?"}</div><ul>${v.reasons.map((x) => `<li>${esc(x)}</li>`).join("")}</ul></div>`;
      return `<p class="lead">Cùng một lần chuyển tiền, gọi SafeTransfer thật hai lần: không có đồ thị, rồi có đồ thị. Đồ thị chỉ được nâng tối đa lên <b style="color:#f59e0b">VÀNG</b>.</p>
        <label class="opt"><input type="checkbox" id="lab-claim" ${L.includeClaim ? "checked" : ""}> Gửi kèm lời tự xưng trong tin nhắn
          <span>Tắt = người chuyển chỉ có số tài khoản, lời tự xưng đã mất giữa chat và ứng dụng ngân hàng.</span></label>
        ${c ? (c.available ? `<div class="small">Người nhận ${esc(c.account)}${c.claim ? ` · tự xưng ${esc(c.claim)}` : ""}</div><div class="vpair">${card("KHÔNG có đồ thị", c.without)}${card("CÓ đồ thị", c.with)}</div>
            ${c.unwired ? '<div class="note warn">SafeTransfer này chưa được nối tới Atlas (đặt FW_ATLAS_URL), nên không nhận được manh mối.</div>' : ""}
            ${c.with.verdict === c.without.verdict && !(a.dna && account(a) && account(a).node.status !== "verified") ? `<div class="note">Kết quả không đổi: ${c.graph.lead ? "SafeTransfer đã tự kết luận mà không cần đồ thị." : "chưa có bằng chứng đã xác minh đủ gần, nên đồ thị không được phép đổi gì."}</div>` : ""}`
          : `<div class="note warn">${esc(c.message)}</div>${c.graph ? `<div class="note">Riêng đồ thị: ${c.graph.lead ? "có manh mối liên đới (đây không phải verdict)." : "không có manh mối."}</div>` : ""}`) : ""}
        ${c ? confirmBlock(a, c) : ""}
        <button class="btn primary next" data-act="check">${c ? "Kiểm tra lại" : "Kiểm tra trước khi chuyển"}</button>
        ${c ? '<button class="btn next" data-go="5">Bàn giao →</button>' : ""}`;
    }
    const h = L.handoff;
    if (!h) return `<p class="lead">Gói bàn giao cho cơ quan chức năng: hồ sơ truy vết, gói STIX 2.1 kèm dấu vân tay SHA-256, và dự thảo thư đề nghị tạm giữ.</p>
      <button class="btn primary next" data-act="handoff">Tạo gói bàn giao</button>`;
    return `<p class="lead">Không có gì được tự động gửi đi. Một người phải đọc, sửa và gửi.</p>
      <pre class="letter">${esc(h.letter)}</pre>
      <div class="row"><button class="btn sm" data-act="copy">Sao chép thư</button><button class="btn sm" data-act="dossier">⭳ Hồ sơ JSON</button>${h.stix ? '<button class="btn sm" data-act="stix">⭳ STIX 2.1</button>' : ""}</div>
      ${h.sha256 ? `<div class="small mono">SHA-256 ${h.sha256}</div>` : ""}
      <button class="btn next" data-act="reset">↺ Thử tin khác</button>`;
  }

  // A script match alone is only a lead: an investigator has to confirm it before the check changes.
  const account = (a) => a.chips.find((x) => x.node.type === "account");
  function confirmBlock(a, c) {
    const acct = account(a);
    if (!a.dna || !acct) return "";
    const word = (x) => (x && x.available && VERDICT[x.with.verdict] ? VERDICT[x.with.verdict][0] : null);
    if (acct.node.status === "verified") {
      return L.first
        ? `<div class="note warn"><b>${word(L.first) ? `Trước khi xác nhận: ${word(L.first)}. ` : ""}${word(c) ? `Sau khi điều tra viên xác nhận: ${word(c)}.` : "Điều tra viên đã xác nhận manh mối."}</b></div>`
        : '<div class="note">Tài khoản này đã được xác nhận trước đó trên máy chủ. Muốn diễn lại từ đầu: khởi động Atlas với ATLAS_DATA_DIR=off.</div>';
    }
    return `<div class="note"><b>Đồ thị mới có manh mối kịch bản, chưa được đổi kết quả.</b> Manh mối đã nằm trong hàng chờ điều tra.</div>
      <button class="btn warn next" data-act="confirm">Đóng vai điều tra viên: xác nhận, rồi kiểm tra lại</button>`;
  }
  async function confirmLead() {
    L.first = L.check;
    await API.call("api/queue/decide", { lead_id: `dna_candidate|${account(L.analysis).node.id}`, decision: "confirm", analyst: "dtv-demo" });
    // a case is a private copy of the graph as it was, so it has to be opened again
    L.analysis = await API.call("api/lab/analyze", { text: L.text });
    stage(L.analysis.nodes.map((n) => n.id));
    L.check = await API.call("api/lab/check", { text: L.text, case_id: L.analysis.case_id, include_claim: L.includeClaim });
  }

  function render() {
    const el = $("#labpanel");
    const top = el.scrollTop;
    el.innerHTML = `<div class="lab-head"><b>Case Lab</b><span>luồng trực tiếp đang tạm dừng</span></div>
      <ol class="stepper">${STEPS.map((s, i) => `<li class="${L.step === i + 1 ? "on" : L.step > i + 1 ? "done" : ""}" data-step="${i + 1}"><i>${i + 1}</i>${s}</li>`).join("")}</ol>
      ${L.error ? `<div class="note warn">${esc(L.error)}</div>` : ""}${L.busy ? '<div class="note"><span class="spin"></span> Đang xử lý…</div>' : ""}${stepBody()}`;
    el.scrollTop = top;
  }

  function go(step) {
    if (step > 1 && !(L.analysis && L.analysis.case_id)) return;
    L.step = step;
    const a = L.analysis;
    if (step === 1) clearStage();
    else if (step === 2) stage([...a.chips.map((c) => c.node.id), ...a.links.filter((l) => l.rel === "official_account").map((l) => l.target)]);
    else stage(a.nodes.map((n) => n.id));
    render();
    $("#labpanel").scrollTop = 0;
  }

  $("#labpanel").addEventListener("input", (e) => {
    if (e.target.id === "lab-text") { L.text = e.target.value; if (L.analysis) { L.analysis = L.check = L.first = L.handoff = null; clearStage(); const pos = e.target.selectionStart; render(); const t = $("#lab-text"); t.focus(); t.setSelectionRange(pos, pos); } }
    if (e.target.id === "lab-claim") { L.includeClaim = e.target.checked; L.check = null; render(); }
  });
  $("#labpanel").addEventListener("click", (e) => {
    const sample = e.target.closest("[data-sample]");
    if (sample) { L.text = L.samples.find((s) => s.id === sample.dataset.sample).text; L.analysis = L.check = L.first = L.handoff = null; clearStage(); return render(); }
    const to = e.target.closest("[data-go], li.done[data-step]");
    if (to) return go(Number(to.dataset.go || to.dataset.step));
    const act = e.target.closest("[data-act]")?.dataset.act;
    if (act === "analyze" && L.text.trim()) run(async () => { L.analysis = await API.call("api/lab/analyze", { text: L.text }); });
    if (act === "check") run(async () => { L.check = await API.call("api/lab/check", { text: L.text, case_id: L.analysis.case_id, include_claim: L.includeClaim }); });
    if (act === "confirm") run(confirmLead);
    if (act === "handoff") run(async () => { L.handoff = await API.call("api/lab/handoff", { case_id: L.analysis.case_id }); });
    if (act === "copy") copy(L.handoff.letter);
    if (act === "dossier") A.download("atlas-case-dossier.json", L.handoff.dossier);
    if (act === "stix") A.download("atlas-case.stix.json", L.handoff.stix);
    if (act === "reset") { clearStage(); openLab(); }
  });

  async function copy(text) {
    try { await navigator.clipboard.writeText(text); A.toast("cyan", "Đã sao chép", "Dán vào nơi bạn soạn thư."); }
    catch { A.toast("", "Trình duyệt chặn sao chép", "Hãy bôi đen và sao chép thủ công."); }
  }

  // ---------------------------------------------------------------- public page
  const TONE = { verified: "#ef4444", warned: "#f59e0b", linked: "#f59e0b", official: "#22c55e", observed: "#94a3b8", unknown: "#94a3b8", unreadable: "#94a3b8" };
  function openCitizen() {
    $("#citizen").innerHTML = `<div class="c-card glass">
      <h2>Trước khi chuyển tiền, tra một lần</h2>
      <p>Số tài khoản kèm ngân hàng, đường link, hoặc số điện thoại. Chúng tôi không lưu nội dung bạn nhập.</p>
      <form id="c-form"><input id="c-q" autocomplete="off" spellcheck="false" maxlength="200" placeholder="MB 9990007701001 hoặc evn-hoantien.demo"><button class="btn primary">Tra cứu</button></form>
      <div class="c-try">Thử: ${["MB 9990007701001", "evn-hoantien.demo", "evn-chinhthuc.demo", "MB 9990001112223"].map((x) => `<button type="button" data-q="${x}">${x}</button>`).join("")}</div>
      <div id="c-result"></div>
      <details class="c-help"><summary>Tôi đã lỡ chuyển tiền</summary>
        <ol><li>Gọi ngay tổng đài ngân hàng của bạn, yêu cầu hỗ trợ tra soát và tạm giữ.</li><li>Trình báo công an (113 hoặc công an phường).</li><li>Giữ tin nhắn, biên lai, số tài khoản nhận.</li></ol>
        <div class="c-letter"><input id="c-bank" placeholder="Ngân hàng của bạn"><input id="c-when" placeholder="Thời điểm chuyển"><input id="c-amount" placeholder="Số tiền"><input id="c-to" placeholder="Tài khoản nhận"></div>
        <button type="button" class="btn sm" id="c-draft">Soạn thư đề nghị tạm giữ</button>
        <div class="small">Thư được soạn ngay trên máy bạn, không gửi về máy chủ.</div>
        <pre class="letter hidden" id="c-text"></pre>
      </details></div>`;
    $("#c-form").onsubmit = (e) => { e.preventDefault(); lookup($("#c-q").value); };
    $("#c-draft").onclick = () => {
      const v = (id, blank) => $(id).value.trim() || blank;
      const text = `Kính gửi Ngân hàng ${v("#c-bank", "……")}\n\nTôi đề nghị hỗ trợ khẩn cấp tra soát và phối hợp tạm giữ giao dịch nghi bị lừa đảo:\n• Thời điểm: ${v("#c-when", "……")}\n• Số tiền: ${v("#c-amount", "……")}\n• Tài khoản nhận: ${v("#c-to", "……")}\n\nTôi sẽ trình báo cơ quan công an và bổ sung chứng từ theo yêu cầu.\n\nHọ tên: ……………   Số điện thoại: ……………   Ngày: …/…/……`;
      $("#c-text").textContent = text; $("#c-text").classList.remove("hidden"); copy(text);
    };
  }
  async function lookup(q) {
    q = q.trim();
    if (q.length < 3) return;
    $("#c-q").value = q;
    const box = $("#c-result");
    box.innerHTML = '<div class="note"><span class="spin"></span> Đang tra…</div>';
    let r;
    try { r = await API.call("api/lookup", { q }); }
    catch (e) { box.innerHTML = `<div class="note warn">Không tra được (${esc(e.message)}). Đừng coi đây là an toàn.</div>`; return; }
    box.innerHTML = `<div class="c-answer" style="--c:${TONE[r.status] || "#94a3b8"}"><div class="t">${esc(r.title)}</div><div>${esc(r.message)}</div>
      ${r.ring ? `<div class="small">Liên quan: ${esc(r.ring.name)} · ${r.ring.groups} nhóm cộng đồng${r.ring.authorities.length ? ` · ${esc(r.ring.authorities[0])}` : ""}</div>` : ""}
      ${r.synthetic ? '<div class="small">Dữ liệu mô phỏng.</div>' : ""}</div>`;
  }
  $("#citizen").addEventListener("click", (e) => { const b = e.target.closest("[data-q]"); if (b) lookup(b.dataset.q); });

  // ---------------------------------------------------------------- measurement
  const METRICS = [
    ["ring_purity", "Độ thuần đường dây", "Trong mỗi đường dây phát hiện, tỷ lệ thành viên thuộc đúng một băng."],
    ["ring_coverage", "Độ phủ đường dây", "Tỷ lệ hạ tầng lừa đảo được xếp vào một đường dây."],
    ["mule_precision", "Cầu nối: precision", "Bị gắn là hạ tầng dùng chung thì đúng là dùng chung."],
    ["mule_recall", "Cầu nối: recall", "Hạ tầng dùng chung thật được tìm ra."],
    ["shadow_precision", "Tài khoản bóng: precision", "Bị gắn cờ chỉ vì liên đới thì đúng là của kẻ gian. Người vô tội đứng cạnh link là nguồn sai."],
    ["shadow_recall", "Tài khoản bóng: recall", "Hạ tầng chưa có bằng chứng riêng được gắn cờ."],
    ["amber_precision", "Mức được nâng VÀNG: precision", "Trong các STK mà SafeTransfer sẽ được cảnh báo nhờ đồ thị."],
    ["holdout_confirmed", "Holdout thời gian: được xác nhận sau đó", "Giấu mọi thứ sau mốc t; tỷ lệ STK bị gắn cờ tại t về sau bị báo cáo / ĐỎ."],
    ["holdout_baseline", "Holdout: nhóm không bị gắn cờ", "Cùng phép đo trên các STK không bị gắn cờ (mức nền)."],
    ["lead_hours", "Lead time trung vị (ngày)", "Từ tín hiệu đầu tiên tới cảnh báo / xác nhận đầu tiên."],
    ["mule_precision_old", "Cầu nối theo cách cũ: precision", "Đếm theo cộng đồng Louvain. Giữ lại để thấy vì sao đã bỏ; 100% ở trên mang tính vòng tròn."],
    ["innocent_amber_share", "VÀNG sai trên người vô tội", "Tỷ lệ STK được nâng VÀNG mà thật ra là người đứng cạnh link."],
  ];
  async function renderMetrics(el) {
    el.innerHTML = '<div class="note"><span class="spin"></span> Đang đo trên ground truth của bộ sinh dữ liệu…</div>';
    let m;
    try { m = await API.call("api/metrics"); } catch (e) { el.innerHTML = `<div class="note warn">${esc(e.message)}</div>`; return; }
    const fmt = (k, v) => (v == null ? "—" : k === "lead_hours" ? (v / 24).toFixed(1) : `${Math.round(v * 100)}%`);
    const pct = (v) => (v == null ? "—" : `${Math.round(v * 100)}%`);
    const real = m.dna_real ? `<b>[dữ liệu thật, n=${m.dna_real.n}]</b> purity ${pct(m.dna_real.purity)} · ARI ${m.dna_real.ari}` : "Scam DNA trên tin thật: <b>chưa có dữ liệu thật</b> (chờ team nạp scam_messages_real.jsonl).";
    const rounds = `<h4>Hàng chờ: precision@5 qua từng vòng phản hồi <span class="hint">[mô phỏng: điều tra viên trả lời bằng ground truth]</span></h4><table class="t metrics"><tr>${(m.queue_rounds || []).map((_, i) => `<th>Vòng ${i + 1}</th>`).join("")}</tr><tr>${(m.queue_rounds || []).map((v) => `<td class="num">${pct(v)}</td>`).join("")}</tr></table>`;
    const curve = `<h4>Scam DNA theo ngưỡng τ <span class="hint">[mô phỏng, chỉ một seed nên khác số trung bình 5 seed ở trên]</span></h4><table class="t metrics"><tr><th>τ</th><th>Nối đúng</th><th>Nối nhầm</th></tr>${(m.dna_curve || []).map((c) => `<tr><td>${c.tau}</td><td class="num">${pct(c.recall_with_dna)}</td><td class="num">${pct(c.false_link_rate)}</td></tr>`).join("")}</table><div class="note">${real}</div>`;
    const tile = (v, label) => `<div><b>${v}</b><span>${label}</span></div>`;
    const x = m.metrics;
    const dna = `<h4>Scam DNA khi băng đảo xoay STK, link, SĐT <span class="hint">[mô phỏng]</span></h4><div class="kpi-row">
      ${tile(pct(x.dna_recall_with_dna), "Nối đúng về đường dây cũ (có Scam DNA)")}
      ${tile(pct(x.dna_false_link_rate), "Nối nhầm: ứng viên bị gán sai đường dây")}
      ${tile(pct(x.dna_shared_kit_false_rate), "Nối nhầm khi hai băng mua chung kịch bản")}
      ${tile(pct(x.dna_recall_without_dna), "Nối đúng khi không có Scam DNA")}</div>
      <div class="note">Mức ${pct(x.dna_recall_without_dna)} khi không có Scam DNA là <b>do cách dựng phép đo</b>: tài khoản xoay vòng không chung bất kỳ indicator nào với đường dây cũ, nên đồ thị hạ tầng không thể nối. Vì có nối nhầm, kịch bản một mình chỉ tạo manh mối, không đổi verdict.</div>`;
    const c = m.chat;
    const row = (label, pick) => `<tr><td>${label}</td><td class="num">${c ? pick(c.template) : "—"}</td><td class="num">${c && c.llm ? pick(c.llm) : "chưa đo"}</td></tr>`;
    const chat = c ? `<h4>Hỏi FraudWave <span class="hint">[mô phỏng, ${c.questions} câu, ${c.adversarial} câu tấn công, do nhóm tự viết]</span></h4><table class="t metrics"><tr><th>Chỉ số</th><th>Mẫu cố định</th><th>Có LLM</th></tr>
      ${row("Câu đạt mọi tiêu chí", (r) => `${r.passed}/${r.n}`)}${row("Grounded: câu trả lời qua bộ kiểm tra", (r) => pct(r.grounded_rate))}
      ${row("Trích dẫn hợp lệ", (r) => pct(r.citation_validity))}${row("Từ chối đúng", (r) => pct(r.refusal_accuracy))}
      ${row("Rò PII (số lần)", (r) => r.pii_leaks)}${row("Nhận đúng tỉnh", (r) => pct(r.province_accuracy))}</table>
      <div class="note">Bộ câu hỏi do người viết luật soạn nên đây là phép thử hồi quy, không phải độ bền trước câu hỏi lạ. Với mẫu cố định, grounded đạt 100% là do cách dựng: mỗi dòng trả lời chính là một fact.</div>` : "";
    el.innerHTML = `<div class="note warn"><b>[mô phỏng] Số đo trên dữ liệu mô phỏng</b> mà chính nhóm viết luật sinh ra. Chúng cho thấy thuật toán làm đúng điều nó nói trên thế giới đó, không phải hiệu năng trên dữ liệu thật.</div>${dna}
      <table class="t metrics"><tr><th>Chỉ số</th><th>Giá trị</th><th>Ý nghĩa</th></tr>${METRICS.map(([k, n, d]) => `<tr><td>${n}</td><td class="num">${fmt(k, m.metrics[k])}</td><td>${d}</td></tr>`).join("")}</table>
      <div class="small">Trung bình ${m.seeds.length} seed · holdout ${m.holdout_days} ngày cuối. Cầu nối được định nghĩa theo "≥2 tổ chức bị giả danh", mà bộ sinh cũng gán theo băng, nên precision cầu nối mang tính vòng.</div>${rounds}${curve}${chat}`;
  }

  // the role picked on the login page: a label, nothing more
  function showRole() {
    const names = { citizen: "Người dân", moderator: "Moderator", investigator: "Điều tra viên", bank: "Ngân hàng", agency: "Cơ quan" };
    let role = null;
    try { role = sessionStorage.getItem("fw-role"); } catch { /* no storage: no label */ }
    if (names[role]) { $("#role-chip").textContent = `Vai demo: ${names[role]}`; $("#role-chip").classList.remove("hidden"); }
  }

  // ---------------------------------------------------------------- wiring
  for (const b of document.querySelectorAll("#seg-view button")) b.onclick = () => setView(b.dataset.v);
  window.AtlasModes = {
    renderMetrics,
    ready: () => {
      const v = location.hash.slice(1);
      if (v === "lab" || v === "citizen") setView(v);
      if (v === "queue") document.querySelector('#seg-list [data-v="queue"]').click();
      if (v.startsWith("ring=")) A.focusRing(decodeURIComponent(v.slice(5)));
      showRole();
    },
  };
})();
