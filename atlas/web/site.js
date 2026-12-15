/* Shared by home and login: the trust mark, and links that still work when opened as files. */
(() => {
  "use strict";
  const shape = (d) => `<svg viewBox="0 0 48 48" fill="none" stroke="currentColor" stroke-width="3" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${d}</svg>`;
  const MARKS = {
    la: ["Chiếc lá", shape('<path d="M10 38C8 18 22 8 40 8c2 20-10 32-30 30zM10 40l20-22"/>')],
    thuyen: ["Con thuyền", shape('<path d="M6 30h36l-7 10H13zM23 30V8l14 18H23"/>')],
    chuong: ["Cái chuông", shape('<path d="M12 34c4-4 2-18 12-22 10 4 8 18 12 22zM20 40h8M24 6v6"/>')],
    non: ["Cái nón", shape('<path d="M6 34L24 8l18 26zM6 34c8 6 28 6 36 0"/>')],
    trang: ["Vầng trăng", shape('<path d="M30 8a17 17 0 1010 30A20 20 0 0130 8z"/>')],
    nui: ["Ngọn núi", shape('<path d="M4 40l15-28 8 14 5-7 12 21zM15 20l4 5 4-5"/>')],
    o: ["Cái ô", shape('<path d="M6 24a18 18 0 0136 0zM24 24v13a4 4 0 01-8 0"/>')],
    khoa: ["Chìa khoá", shape('<circle cx="15" cy="24" r="9"/><path d="M24 24h19M36 24v8M43 24v6"/>')],
  };
  const read = () => { try { return localStorage.getItem("fw-mark"); } catch { return null; } };
  const save = (id) => { try { if (id) localStorage.setItem("fw-mark", id); else localStorage.removeItem("fw-mark"); return true; } catch { return false; } };
  window.FraudWaveSite = { MARKS, read, save };

  if (location.protocol === "file:") {
    const file = { atlas: "index.html", "dang-nhap": "login.html", "./": "home.html" };
    for (const a of document.querySelectorAll("a[href]")) {
      const [page, hash] = a.getAttribute("href").split("#");
      if (file[page]) a.setAttribute("href", file[page] + (hash ? `#${hash}` : ""));
    }
    window.FraudWaveSite.page = (p) => p.replace(/^atlas/, "index.html");
  } else window.FraudWaveSite.page = (p) => p;

  const slot = document.querySelector("[data-mine]");
  const mine = MARKS[read()];
  if (slot && mine) slot.innerHTML = `${mine[1]} Dấu của bạn: ${mine[0]}`;
})();
