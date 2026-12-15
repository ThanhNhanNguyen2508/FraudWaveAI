/* A lesson in not being phished. The role only changes what the demo shows: it is not security. */
(() => {
  "use strict";
  const { MARKS, read, save, page } = window.FraudWaveSite;
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s).replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);

  // the part that names the owner: the last two labels, or three under .com.vn and the like
  const host = location.hostname;
  const local = ["", "localhost", "127.0.0.1", "[::1]"].includes(host);
  const whole = local || /^[\d.]+$|:/.test(host);
  const keep = /\.(com|net|org|gov|edu)\.vn$/.test(host) ? 3 : 2;
  const labels = host.split(".");
  const main = whole ? host || "tệp trên máy bạn" : labels.slice(-keep).join(".");
  const before = whole ? "" : labels.slice(0, -keep).join(".");
  $("domain").innerHTML = `${before ? `${esc(before)}.` : ""}<b>${esc(main)}</b>`;
  $("domain-note").textContent = local
    ? "Bạn đang chạy bản demo trên chính máy này. Trên mạng, hãy đọc phần được tô đậm: đó là chủ của trang, mọi chữ đứng trước nó ai cũng đặt được."
    : "Phần được tô đậm là chủ của trang. Mọi chữ đứng trước nó ai cũng đặt được.";

  function trust(message = "") {
    const id = read(), mine = MARKS[id];
    $("trust").innerHTML = mine
      ? `<div class="shown">${mine[1]}<div><b>${mine[0]}</b><p class="muted">Trang thật luôn hiện dấu bạn đã chọn; trang giả thì không biết.
          Không thấy đúng dấu này thì dừng lại.</p><button type="button" class="linklike" id="change">Đổi dấu</button></div></div>`
      : `<p class="muted">Chọn một dấu. Lần sau, trang thật hiện lại đúng dấu đó; một trang sao chép giao diện thì không biết bạn đã chọn gì.</p>
         <div class="marks">${Object.entries(MARKS).map(([k, [name, svg]]) => `<button type="button" data-mark="${k}">${svg}${name}</button>`).join("")}</div>`;
    if (message) $("trust").insertAdjacentHTML("beforeend", `<p class="muted" role="status">${message}</p>`);
  }
  $("trust").addEventListener("click", (e) => {
    const chosen = e.target.closest("[data-mark]");
    if (chosen) trust(save(chosen.dataset.mark) ? "" : "Trình duyệt không cho lưu, nên lần sau dấu sẽ không hiện lại.");
    if (e.target.id === "change") { save(null); trust(); }
  });
  trust();

  const ROLES = [
    ["citizen", "Người dân", "Tra cứu trước khi chuyển tiền", "atlas#citizen"],
    ["moderator", "Moderator", "Cảnh báo cộng đồng và đợt sóng", "atlas"],
    ["investigator", "Điều tra viên", "Hàng chờ manh mối", "atlas#queue"],
    ["bank", "Ngân hàng", "Một giao dịch, có và không có đồ thị", "atlas#lab"],
    ["agency", "Cơ quan chức năng", "Đường dây và hồ sơ bàn giao", "atlas#ring=R-01"],
  ];
  $("roles").innerHTML = ROLES.map(([id, name, what]) => `<button type="button" data-role="${id}"><b>${name}</b><span>${what}</span></button>`).join("");
  $("roles").addEventListener("click", (e) => {
    const b = e.target.closest("[data-role]");
    if (!b) return;
    const [id, , , target] = ROLES.find((r) => r[0] === b.dataset.role);
    // a display preference only; the server never reads it
    document.cookie = `fw_role=${id}; path=/; max-age=43200; SameSite=Lax`;
    try { sessionStorage.setItem("fw-role", id); } catch { /* the page still opens */ }
    location.href = page(target);
  });
})();
