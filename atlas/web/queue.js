/* Investigator queue: what to check first, why it is there, and what a decision changed. */
(() => {
  "use strict";
  const A = window.Atlas, API = window.AtlasAPI;
  const { S, $, esc } = A;
  let board = { leads: [], record: {} }, open = null, outcome = "";

  const analyst = () => {
    try { return localStorage.getItem("fw-analyst") || "dtv-demo"; } catch { return "dtv-demo"; }
  };
  const shown = (l) => (l.type === "new_ring" || l.type === "wave" ? l.label : l.label.replace(/\./g, "[.]"));

  async function load() {
    try { board = await API.call("api/queue"); } catch { return; }
    render();
  }
  function render() {
    $("#queue-count").textContent = board.leads.length || "";
    const record = (t) => { const r = board.record[t]; return r && r.decided ? `loại này: ${r.confirmed}/${r.decided} đúng` : "chưa có phản hồi"; };
    $("#queue").innerHTML = (outcome ? `<div class="note">${outcome}</div>` : "") + (board.leads.map((l) => `
      <div class="ring lead-card${open === l.id ? " on" : ""}" data-lead="${esc(l.id)}" style="--rc:#f59e0b">
        <div class="row1"><span class="rid">${esc(l.type_vi)}</span><span class="rname">${esc(shown(l))}</span><span class="rsz">${l.priority.toFixed(1)}</span></div>
        <div class="small">${esc(l.reason)}${l.waiting ? " · <b>đang chờ thêm</b>" : ""}</div>
        ${open === l.id ? `<h4>Vì sao xếp ở đây</h4><ul class="why">${l.why.map((w) => `<li>${esc(w)}</li>`).join("")}</ul>
          <div class="small">${record(l.type)}${l.synthetic ? " · dữ liệu mô phỏng" : ""}</div>
          <input class="reason" maxlength="200" placeholder="Lý do (bắt buộc khi bác bỏ)">
          <div class="row"><button class="btn primary sm" data-do="confirm">Xác nhận</button><button class="btn warn sm" data-do="reject">Bác bỏ</button><button class="btn sm" data-do="needs_more">Cần thêm</button></div>` : ""}
      </div>`).join("") || '<div class="empty">Hàng chờ đang trống.</div>');
  }

  async function decide(lead, decision, reason) {
    if (decision === "reject" && !reason) return A.toast("", "Cần lý do", "Ghi lý do trước khi bác bỏ.");
    let r;
    try { r = await API.call("api/queue/decide", { lead_id: lead, decision, reason, analyst: analyst() }); }
    catch (e) { return A.toast("", "Không ghi được quyết định", e.status === 409 ? "Mục này có bằng chứng đã xác minh, không bác bỏ ở đây được." : e.message); }
    board = r.queue; open = null;
    const moved = r.changed.slice(0, 6).map((c) => `${esc(c.label)} <b>${Math.round(c.before * 100)}% → ${Math.round(c.after * 100)}%</b>`).join("<br>");
    outcome = `Đã ghi quyết định.${moved ? `<br>${moved}` : " Không điểm rủi ro nào đổi."}${r.dropped_leads.length ? `<br>${r.dropped_leads.length} lead phụ thuộc rời hàng chờ.` : ""}`;
    for (const c of r.changed) { const n = S.nodes.get(c.id); if (n) { n.risk = c.after; n._flash = performance.now(); } }
    render();
  }

  $("#queue").addEventListener("click", (e) => {
    const card = e.target.closest("[data-lead]");
    if (!card) return;
    const lead = board.leads.find((l) => l.id === card.dataset.lead);
    const act = e.target.closest("[data-do]");
    if (act) return decide(lead.id, act.dataset.do, card.querySelector(".reason").value.trim());
    if (e.target.closest("input")) return;
    open = open === lead.id ? null : lead.id;
    outcome = "";
    render();
    // on a phone the detail panel would cover the decision buttons
    if (innerWidth <= 760) return;
    if (open && S.nodes.has(lead.subject)) A.select(lead.subject, true);
    else if (open && lead.ring) A.focusRing(lead.ring);
  });
  for (const b of document.querySelectorAll("#seg-list button")) b.onclick = () => {
    document.querySelectorAll("#seg-list button").forEach((x) => x.classList.toggle("on", x === b));
    $("#rings").classList.toggle("hidden", b.dataset.v !== "rings");
    $("#queue").classList.toggle("hidden", b.dataset.v !== "queue");
    if (b.dataset.v === "queue") load();
  };
  setInterval(() => { if (!open && !document.body.dataset.view?.match(/lab|citizen/)) load(); }, 8000);
  window.addEventListener("load", () => setTimeout(load, 1500));
})();
