/* "Hỏi FraudWave": answers with their sources. Works on any page that loads api.js. */
(() => {
  "use strict";
  const API = window.AtlasAPI;
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  const role = () => (window.Atlas && document.body.dataset.view !== "citizen" ? "investigator" : "citizen");
  const day = (iso) => (iso ? iso.split("-").reverse().join("/") : "");
  const web = (url) => (/^https?:\/\//.test(url || "") ? url : null);
  let suggestions = null;

  document.body.insertAdjacentHTML("beforeend", `
    <button type="button" class="chat-open" id="chat-open" aria-expanded="false" aria-controls="chat">Hỏi FraudWave</button>
    <section class="chat hidden" id="chat" aria-label="Hỏi FraudWave">
      <header><div><h2>Hỏi FraudWave</h2><p>Trả lời có nguồn. Nội dung bạn hỏi không được lưu.</p></div>
        <button type="button" class="chat-close" id="chat-close">Đóng</button></header>
      <div class="chat-log" id="chat-log" aria-live="polite"></div>
      <div class="chat-try" id="chat-try"></div>
      <form id="chat-form"><label class="sr-only" for="chat-q">Câu hỏi</label>
        <input id="chat-q" autocomplete="off" maxlength="1000" placeholder="Hỏi về cảnh báo, STK, link…">
        <button type="submit">Gửi</button></form>
    </section>`);
  const $ = (id) => document.getElementById(id);
  const log = $("chat-log");

  function source(f, i) {
    const name = web(f.url) ? `<a href="${esc(f.url)}" target="_blank" rel="noopener noreferrer">${esc(f.source)}</a>` : esc(f.source);
    return `<li><b>${i + 1}</b> ${name}${f.date ? ` · ${day(f.date)}` : ""}${f.synthetic ? ' <span class="sim">mô phỏng</span>' : ""}</li>`;
  }
  function answer(r) {
    const number = new Map(r.facts.map((f, i) => [f.fact_id, i + 1]));
    const lines = r.answer.split("\n").map((line) => `<p>${esc(line).replace(/\s*\[(F\d+)\]/g, (_, id) => `<sup>${number.get(id) || "?"}</sup>`)}</p>`).join("");
    const cards = r.cards.map((c) => c.type === "ring"
      ? `<div class="chat-card"><div><b>${esc(c.id)}</b> ${esc(c.name)} · ${c.size} thực thể</div><button type="button" data-ring="${esc(c.id)}">Mở trên Atlas</button></div>`
      : `<div class="chat-card"><div><b>${esc(c.name)}</b>${c.former ? ` · gồm ${esc(c.former)} cũ` : ""}</div></div>`).join("");
    return `${lines}${cards}
      ${r.warning ? `<p class="chat-warn">${esc(r.warning)}</p>` : ""}
      ${r.facts.length ? `<ol class="chat-src">${r.facts.map(source).join("")}</ol>` : ""}
      <p class="chat-foot">${esc(r.footer)}${r.mode === "llm" ? " Câu chữ do mô hình viết lại, đã qua bộ kiểm tra." : ""}</p>`;
  }

  async function ask(text) {
    text = text.trim();
    if (!text) return;
    const mine = document.createElement("div"), theirs = document.createElement("div");
    mine.className = "msg me";
    mine.textContent = text.replace(/\d(?:[\s.-]?\d){5,}/g, (m) => "******" + m.replace(/\D/g, "").slice(-4));
    theirs.className = "msg bot";
    theirs.innerHTML = "<p>Đang tra…</p>";
    log.append(mine, theirs);
    $("chat-q").value = "";
    mine.scrollIntoView({ block: "start" });
    try { theirs.innerHTML = answer(await API.call("api/chat", { text, role: role() })); }
    catch (e) {
      const why = e.status === 429 ? "Bạn hỏi hơi nhanh, chờ một phút rồi thử lại." : e.offline ? "Bản ghi chỉ trả lời được các câu gợi ý." : "Không kết nối được máy chủ.";
      theirs.innerHTML = `<p class="chat-warn">${why} Đừng coi việc không có câu trả lời là an toàn.</p>`;
    }
    mine.scrollIntoView({ block: "start" });
  }

  async function open(show) {
    $("chat").classList.toggle("hidden", !show);
    $("chat-open").setAttribute("aria-expanded", String(show));
    if (!show) return $("chat-open").focus();
    $("chat-q").focus();
    try { suggestions = suggestions || (await API.call("api/chat/suggestions")); } catch { suggestions = {}; }
    $("chat-try").innerHTML = (suggestions[role()] || []).map((q) => `<button type="button">${esc(q)}</button>`).join("");
  }

  $("chat-open").onclick = () => open($("chat").classList.contains("hidden"));
  $("chat-close").onclick = () => open(false);
  $("chat").addEventListener("keydown", (e) => { if (e.key === "Escape") { e.stopPropagation(); open(false); } });
  $("chat-form").onsubmit = (e) => { e.preventDefault(); ask($("chat-q").value); };
  $("chat-try").addEventListener("click", (e) => { const b = e.target.closest("button"); if (b) ask(b.textContent); });
  log.addEventListener("click", (e) => {
    const b = e.target.closest("[data-ring]");
    if (!b) return;
    if (!window.Atlas) return void (location.href = `atlas#ring=${encodeURIComponent(b.dataset.ring)}`);
    open(false);
    document.querySelector('#seg-view [data-v="live"]').click();
    if (window.Atlas.S.focusRing !== b.dataset.ring) window.Atlas.focusRing(b.dataset.ring);
  });
  window.FraudWaveChat = { ask: (q) => { open(true); ask(q); }, open: () => open(true) };
})();
