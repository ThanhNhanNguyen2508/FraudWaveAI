/* Home: the kinds being warned about, provinces when real data allows, the quick check. */
(() => {
  "use strict";
  const API = window.AtlasAPI;
  const $ = (id) => document.getElementById(id);
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  const icon = (d) => `<svg viewBox="0 0 48 48" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${d}</svg>`;

  // Written by the team for awareness. The sample messages are invented and carry no real channel.
  const KINDS = {
    impersonation_org: {
      title: "Giả danh cơ quan, công ty",
      icon: icon('<path d="M6 42h36M10 42V18l14-10 14 10v24M19 42V30h10v12M16 22h4M28 22h4"/>'),
      sample: "Điện lực thông báo: quý khách được hoàn tiền, truy cập đường link để nhận trong hôm nay.",
      signs: ["Gửi link hoặc số lạ, không phải kênh chính thức", "Đòi đóng phí trước để được hoàn tiền", "Ép làm ngay trong ngày"],
      todo: "Tự tìm số tổng đài chính thức rồi gọi lại. Không dùng số hay link trong tin.",
    },
    job_task: {
      title: "Việc nhẹ, làm nhiệm vụ",
      icon: icon('<rect x="8" y="14" width="32" height="26" rx="3"/><path d="M18 14V9h12v5M16 27l5 5 11-11"/>'),
      sample: "Tuyển cộng tác viên chốt đơn tại nhà, hoa hồng cao, nạp tiền để mở đơn đầu tiên.",
      signs: ["Việc đơn giản mà thu nhập cao bất thường", "Phải nạp tiền mới được làm tiếp", "Nhóm chat liên tục khoe đã nhận tiền"],
      todo: "Không nạp tiền để được làm việc. Đã nạp thì dừng lại, đừng nạp thêm để “rút vốn”.",
    },
    phishing_link: {
      title: "Đường link giả",
      icon: icon('<path d="M20 28l8-8M17 21l-6 6a7 7 0 0010 10l6-6M31 27l6-6a7 7 0 00-10-10l-6 6"/><path d="M36 36l6 6M42 36l-6 6"/>'),
      sample: "Hồ sơ của anh/chị cần cập nhật sinh trắc học, vào đường link trước 17 giờ.",
      signs: ["Tên miền lạ, gần giống tên thật", "Hỏi mật khẩu, mã OTP hoặc đòi cài ứng dụng", "Doạ khoá quyền lợi nếu chậm"],
      todo: "Không mở link. Tự vào ứng dụng hoặc trang chính thức mà bạn vẫn dùng.",
    },
    investment: {
      title: "Đầu tư lãi cao",
      icon: icon('<path d="M6 40h36M10 40V28M20 40V20M30 40V24M40 40V10M10 18l10-8 10 6 10-10"/>'),
      sample: "Chuyên gia đọc lệnh miễn phí, cam kết lãi mỗi tuần, nạp vốn tối thiểu để vào nhóm.",
      signs: ["Cam kết lãi, không nói rủi ro", "Tiền vào tài khoản cá nhân", "Rút được lần đầu, lần sau phải đóng thêm phí"],
      todo: "Không chuyển tiền cho người mới quen trên mạng. Kiểm tra giấy phép của đơn vị.",
    },
    impersonation_role: {
      title: "Giả người quen, giáo viên",
      icon: icon('<circle cx="24" cy="16" r="8"/><path d="M8 42c2-10 9-14 16-14s14 4 16 14M33 8l6-3M36 15h7"/>'),
      sample: "Cô đang họp, phụ huynh đóng giúp khoản quỹ lớp trước 8 giờ sáng mai.",
      signs: ["Số hoặc tài khoản mới", "Bảo đừng gọi vì đang bận", "Xin chuyển gấp, hẹn giải thích sau"],
      todo: "Gọi số bạn đã lưu từ trước, hoặc hỏi một người thứ ba.",
    },
    fake_fundraising: {
      title: "Quyên góp giả",
      icon: icon('<path d="M24 40S8 31 8 19a8 8 0 0116-3 8 8 0 0116 3c0 12-16 21-16 21z"/>'),
      sample: "Đồng bào vùng lũ cần giúp gấp, mọi đóng góp xin chuyển vào tài khoản này.",
      signs: ["Tài khoản cá nhân đứng tên đợt quyên góp", "Ảnh gây xúc động, không có đơn vị đứng ra", "Giục chuyển ngay"],
      todo: "Chỉ góp qua kênh của tổ chức bạn tự tìm được.",
    },
    loan: {
      title: "Cho vay thu phí trước",
      icon: icon('<circle cx="24" cy="24" r="16"/><path d="M24 14v20M30 18h-9a4 4 0 000 8h6a4 4 0 010 8h-10"/>'),
      sample: "Duyệt vay trong 5 phút, đóng phí bảo hiểm khoản vay để được giải ngân.",
      signs: ["Đòi phí trước khi giải ngân", "Không hỏi khả năng trả nợ", "Liên hệ chỉ qua tin nhắn"],
      todo: "Không đóng bất kỳ phí nào trước. Vay ở tổ chức tín dụng có địa chỉ rõ.",
    },
  };

  const from = (sources, synthetic) => {
    if (!sources.length) return "Chưa có nguồn trong kho cảnh báo.";
    const one = sources.map((s) => {
      const link = /^https?:\/\//.test(s.url) && !/\.invalid(\/|$)/.test(new URL(s.url).host) ? s.url : null;
      return `${link ? `<a href="${esc(link)}" target="_blank" rel="noopener noreferrer">${esc(s.name)}</a>` : esc(s.name)} ${esc(s.date)}`;
    }).join(", ");
    return `Nguồn: ${one}${synthetic ? " (mô phỏng)" : ""}`;
  };

  function render(t) {
    const shown = t.types.length ? t.types : Object.keys(KINDS).map((type) => ({ type, sources: [] }));
    $("kinds-note").textContent = t.synthetic
      ? "Chưa có dữ liệu cảnh báo thật, nên chưa xếp được kiểu nào đang tăng. Thứ tự và nguồn dưới đây là mô phỏng."
      : `Xếp theo số cảnh báo công khai đã thu thập trong ${t.days} ngày, tính đến ${t.updated}.`;
    $("kinds").innerHTML = shown.filter((k) => KINDS[k.type]).map((k) => {
      const c = KINDS[k.type];
      return `<article class="kind">${c.icon}<h3>${esc(c.title)}</h3>
        <blockquote><span class="sim">mẫu mô phỏng</span><br>${esc(c.sample)}</blockquote>
        <ul>${c.signs.map((s) => `<li>${esc(s)}</li>`).join("")}</ul>
        <p class="todo"><b>Nên làm:</b> ${esc(c.todo)}</p>
        <p class="from">${k.count ? `${k.count} cảnh báo. ` : ""}${from(k.sources, t.synthetic)}</p></article>`;
    }).join("");
    $("places").innerHTML = t.provinces
      ? `<p class="muted">Số cảnh báo công khai đã thu thập, không phải số vụ. ${t.days} ngày, tính đến ${esc(t.updated)}.</p>
         <ul class="places">${t.provinces.map((p) => `<li><span>${esc(p.name)}</span><b>${p.count}</b></li>`).join("")}</ul>
         ${t.province_warning ? `<p class="muted">${esc(t.province_warning)}</p>` : ""}`
      : '<div class="empty">Chưa có dữ liệu thật đủ để chia theo tỉnh. FraudWave không điền số thay thế.</div>';
    $("honest").textContent = t.synthetic
      ? `Đây là bản demo. Đường dây, tài khoản, tin nhắn và kho cảnh báo đều là mô phỏng. Kho cảnh báo mẫu ghi đến ${t.updated}.`
      : `Đường dây, tài khoản, tin nhắn trên đồ thị là mô phỏng. Kho cảnh báo công khai cập nhật đến ${t.updated}.`;
  }

  async function load() {
    try { render(await API.call("api/trending")); } catch {
      render({ types: [], synthetic: true, updated: "chưa rõ", provinces: null, days: 30 });
      $("kinds-note").textContent = "Không tải được kho cảnh báo. Phần hướng dẫn bên dưới vẫn đọc được.";
    }
  }

  const ask = () => { const q = $("check-q").value.trim(); if (q) window.FraudWaveChat.ask(q); else $("check-q").focus(); };
  $("check-form").onsubmit = (e) => { e.preventDefault(); ask(); };
  $("check-ask").onclick = () => ($("check-q").value.trim() ? ask() : window.FraudWaveChat.open());
  load();
})();
