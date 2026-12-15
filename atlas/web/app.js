/* FraudWave Atlas console. Vanilla JS + force-graph (2D canvas) / 3d-force-graph (WebGL, lazy). */
(() => {
  "use strict";
  const API = window.AtlasAPI;

  // ---------------------------------------------------------------- constants
  const TYPE = {
    account: { c: "#fb7185", vi: "Tài khoản", r: 4.2 },
    phone: { c: "#fbbf24", vi: "Số điện thoại", r: 3.6 },
    domain: { c: "#38bdf8", vi: "Tên miền", r: 4.4 },
    url: { c: "#2dd4bf", vi: "Kênh / đường link", r: 4.4 },
    org: { c: "#a78bfa", vi: "Tổ chức bị giả danh", r: 9 },
    group: { c: "#34d399", vi: "Nhóm cộng đồng", r: 6.5 },
    case: { c: "#e2e8f0", vi: "Chuyên án / cảnh báo", r: 7.5 },
    script: { c: "#d8b4fe", vi: "Kịch bản (Scam DNA)", r: 5 },
  };
  const REL = {
    co_occurs: { c: "148,163,184", a: 0.28, vi: "cùng xuất hiện" },
    claims: { c: "167,139,250", a: 0.16, vi: "tự xưng là" },
    official_account: { c: "34,197,94", a: 0.6, vi: "TK chính thức" },
    seen_in: { c: "52,211,153", a: 0.07, vi: "xuất hiện tại" },
    warned_by: { c: "226,232,240", a: 0.45, vi: "bị cảnh báo bởi" },
    uses_script: { c: "245,158,11", a: 0.5, vi: "cùng kịch bản" },
  };
  const TIER = {
    critical: { c: "#ef4444", vi: "NGHIÊM TRỌNG" },
    high: { c: "#f97316", vi: "CAO" },
    medium: { c: "#f59e0b", vi: "TRUNG BÌNH" },
    low: { c: "#64748b", vi: "THẤP" },
  };
  const STATUS_VI = {
    verified: ["ĐÃ XÁC MINH", "ok"], flagged: ["BỊ GẮN CỜ", "red"], reported: ["BỊ BÁO CÁO", "amber"],
    observed: ["QUAN SÁT", "grey"], official: ["CHÍNH THỨC", "green"], conflict: ["XUNG ĐỘT", "violet"],
  };
  const RING_COLORS = ["#22d3ee", "#f472b6", "#a3e635", "#fb923c", "#818cf8", "#2dd4bf", "#facc15", "#e879f9", "#60a5fa", "#f87171", "#4ade80", "#c084fc"];
  const KIND = {
    screening: { src: "GUARDIANS", c: "#38bdf8" },
    transfer_check: { src: "SAFETRANSFER", c: "#a78bfa" },
    user_report: { src: "REPORT", c: "#f59e0b" },
    mod_confirm: { src: "MOD ✓", c: "#e2e8f0" },
    public_warning: { src: "CƠ QUAN CN", c: "#ef4444" },
    official_account: { src: "REGISTRY", c: "#22c55e" },
  };
  const VERDICT = { red: ["ĐỎ", "#ef4444"], amber: ["VÀNG", "#f59e0b"], grey: ["XÁM", "#94a3b8"], green: ["XANH", "#22c55e"] };
  const SCAM_VI = {
    impersonation_org: "Giả danh tổ chức", impersonation_role: "Giả danh vai trò", fake_fundraising: "Quyên góp giả",
    investment: "Đầu tư lừa đảo", job_task: "Việc nhẹ lương cao", phishing_link: "Link giả mạo", loan: "Vay tiền", other: "Khác",
  };

  const $ = (s) => document.querySelector(s);
  const esc = (s) => String(s ?? "").replace(/[&<>"']/g, (c) => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" })[c]);
  const defang = (s) => String(s).replace(/\./g, "[.]");
  const tierOf = (r) => (r >= 0.8 ? "critical" : r >= 0.55 ? "high" : r >= 0.3 ? "medium" : "low");
  const ringColor = (id) => (id ? RING_COLORS[(parseInt(id.slice(2), 10) - 1) % RING_COLORS.length] : "#475569");
  const pad = (x) => String(x).padStart(2, "0");
  const fmtTime = (ms) => { const d = new Date(ms); return `${pad(d.getDate())}/${pad(d.getMonth() + 1)} ${pad(d.getHours())}:${pad(d.getMinutes())}`; };
  const ago = (ms) => {
    const s = Math.max(0, (Date.now() - ms) / 1000);
    if (s < 60) return `${Math.floor(s)}s`;
    if (s < 3600) return `${Math.floor(s / 60)} phút`;
    if (s < 86400) return `${Math.floor(s / 3600)} giờ`;
    return `${Math.floor(s / 86400)} ngày`;
  };
  const labelOf = (n) => (n.type === "domain" || n.type === "url" ? defang(n.label) : n.type === "account" && n.bank ? `${n.bank} ${n.label}` : n.label);
  const linkKey = (a, b) => (a < b ? `${a}|${b}` : `${b}|${a}`);
  const IND = { account: 1, phone: 1, domain: 1, url: 1 };
  const CHECK = "#f59e0b"; // association only: "needs checking", never red
  const riskColor = (n) => (n.status === "official" ? "#22c55e" : n.assoc ? CHECK : n.tier ? TIER[n.tier].c : "#94a3b8");
  const riskLabel = (n) => (n.status === "official" ? "CHÍNH THỨC" : n.assoc && n.risk >= 0.3 ? "CẦN XÁC MINH" : n.tier ? TIER[n.tier].vi : "");
  const sid = (x) => (typeof x === "object" ? x.id : x);

  // ---------------------------------------------------------------- state
  const S = {
    nodes: new Map(), links: new Map(), rings: [], stats: {}, waves: [], events: [],
    mode: "2d", colorBy: "type", selected: null, hover: null, focusRing: null,
    hl: new Set(), hlLinks: new Set(), pathMode: false, pathNodes: new Set(), pathLinks: new Set(),
    timeCursor: null, minTs: Date.now(), live: true, showGroups: false, showScripts: false, focus: null, extra: { nodes: [], links: [] }, frozen: null, sim: { running: true, speed: 1 },
    evTimes: [], seenWaves: new Set(), graph: null, detail: null, showHulls: true, fitted: false,
  };

  // ---------------------------------------------------------------- graph
  function visibleData() {
    const t = S.timeCursor;
    // group membership edges swamp the picture, so groups stay hidden until asked for
    const nodes = [...S.nodes.values(), ...S.extra.nodes].filter((n) => (t == null || n.first_seen <= t) && (S.showGroups || n.type !== "group") && (S.showScripts || S.focus || n.type !== "script"));
    const ids = new Set(nodes.map((n) => n.id));
    const links = [...S.links.values(), ...S.extra.links].filter((l) => (t == null || l.first_seen <= t) && ids.has(sid(l.source)) && ids.has(sid(l.target)));
    return { nodes, links };
  }

  function nodeColor(n) {
    if (S.colorBy === "ring") return n.ring ? ringColor(n.ring) : n.type in { org: 1, group: 1, case: 1 } ? TYPE[n.type].c : "#334155";
    if (S.colorBy === "risk") return n.tier || n.status === "official" ? riskColor(n) : TYPE[n.type].c;
    if (n.status === "official") return "#22c55e";
    return TYPE[n.type].c;
  }
  const nodeRadius = (n) => TYPE[n.type].r + Math.min(Math.sqrt(n.hits || 1) * 0.55, 6);
  const dimmed = (n) => {
    if (S.focus) return !S.focus.has(n.id);
    if (S.pathNodes.size) return !S.pathNodes.has(n.id);
    if (S.focusRing) return n.ring !== S.focusRing && !S.hl.has(n.id);
    if (S.hl.size) return !S.hl.has(n.id);
    return false;
  };

  function shape(ctx, type, x, y, r) {
    ctx.beginPath();
    if (type === "org") {
      for (let i = 0; i < 6; i++) { const a = (Math.PI / 3) * i - Math.PI / 6; ctx[i ? "lineTo" : "moveTo"](x + r * Math.cos(a), y + r * Math.sin(a)); }
      ctx.closePath();
    } else if (type === "case") {
      ctx.moveTo(x, y - r); ctx.lineTo(x + r, y); ctx.lineTo(x, y + r); ctx.lineTo(x - r, y); ctx.closePath();
    } else if (type === "script") {
      for (let i = 0; i < 8; i++) { const a = (Math.PI / 4) * i, q = i % 2 ? r * 0.55 : r * 1.25; ctx[i ? "lineTo" : "moveTo"](x + q * Math.cos(a), y + q * Math.sin(a)); }
      ctx.closePath();
    } else if (type === "group") {
      const s = r * 0.85; ctx.roundRect ? ctx.roundRect(x - s, y - s, 2 * s, 2 * s, s * 0.35) : ctx.rect(x - s, y - s, 2 * s, 2 * s);
    } else if (type === "domain") {
      ctx.moveTo(x, y - r * 1.1); ctx.lineTo(x + r, y + r * 0.75); ctx.lineTo(x - r, y + r * 0.75); ctx.closePath();
    } else {
      ctx.arc(x, y, r, 0, 2 * Math.PI);
    }
  }

  function drawNode(n, ctx, k) {
    if (!Number.isFinite(n.x) || !Number.isFinite(n.y)) return; // not laid out yet
    const now = performance.now();
    const r = nodeRadius(n);
    const col = nodeColor(n);
    const dim = dimmed(n);
    ctx.globalAlpha = dim ? 0.12 : 1;

    // risk halo (critical pulses)
    if (!dim && !n.assoc && n.tier && (n.tier === "critical" || n.tier === "high")) {
      const p = n.tier === "critical" ? 0.5 + 0.5 * Math.sin(now / 280 + n.x) : 0.4;
      const g = ctx.createRadialGradient(n.x, n.y, r * 0.6, n.x, n.y, r * (2.6 + p));
      g.addColorStop(0, n.tier === "critical" ? `rgba(239,68,68,${0.35 + 0.25 * p})` : "rgba(249,115,22,.22)");
      g.addColorStop(1, "rgba(239,68,68,0)");
      ctx.fillStyle = g;
      ctx.beginPath(); ctx.arc(n.x, n.y, r * (2.6 + p), 0, 2 * Math.PI); ctx.fill();
    }
    if (!dim && n.assoc && n.risk >= 0.3) {
      ctx.strokeStyle = CHECK; ctx.lineWidth = 1.2; ctx.setLineDash([2, 2.5]);
      ctx.beginPath(); ctx.arc(n.x, n.y, r + 3.5, 0, 2 * Math.PI); ctx.stroke(); ctx.setLineDash([]);
    }
    // flash on fresh activity
    if (n._flash) {
      const age = (now - n._flash) / 1800;
      if (age < 1) {
        ctx.strokeStyle = `rgba(34,211,238,${1 - age})`; ctx.lineWidth = 2 / k + 1;
        ctx.beginPath(); ctx.arc(n.x, n.y, r + 4 + age * 22, 0, 2 * Math.PI); ctx.stroke();
      }
    }
    // body
    ctx.shadowColor = col; ctx.shadowBlur = dim ? 0 : 14;
    ctx.fillStyle = col;
    shape(ctx, n.type, n.x, n.y, r);
    ctx.fill();
    ctx.shadowBlur = 0;
    // inner core for indicators
    if (n.type === "account" || n.type === "phone") {
      ctx.fillStyle = "rgba(5,6,10,.55)"; ctx.beginPath(); ctx.arc(n.x, n.y, r * 0.42, 0, 2 * Math.PI); ctx.fill();
    }
    // status rings
    if (n.status === "verified") { ctx.strokeStyle = "#f8fafc"; ctx.lineWidth = 1.6; shape(ctx, n.type, n.x, n.y, r + 2.4); ctx.stroke(); }
    if (n.status === "official") { ctx.strokeStyle = "#86efac"; ctx.lineWidth = 1.4; ctx.setLineDash([2, 2]); ctx.beginPath(); ctx.arc(n.x, n.y, r + 3, 0, 2 * Math.PI); ctx.stroke(); ctx.setLineDash([]); }
    if (n.bridge) {
      ctx.strokeStyle = "#f0abfc"; ctx.lineWidth = 1.5; ctx.setLineDash([3, 2.5]);
      ctx.lineDashOffset = -now / 60; ctx.beginPath(); ctx.arc(n.x, n.y, r + 5, 0, 2 * Math.PI); ctx.stroke(); ctx.setLineDash([]); ctx.lineDashOffset = 0;
    }
    if (S.selected === n.id) {
      ctx.strokeStyle = "#22d3ee"; ctx.lineWidth = 2.2; ctx.beginPath(); ctx.arc(n.x, n.y, r + 8 + Math.sin(now / 200) * 1.5, 0, 2 * Math.PI); ctx.stroke();
    }
    // label
    const showLabel = !dim && (n.type in { org: 1, group: 1, case: 1 } ? k > 0.9 : k > 2.4 || n.tier === "critical" && k > 1.3 || (S.focus && S.focus.has(n.id)) || S.hl.has(n.id) || S.pathNodes.has(n.id) || S.hover === n.id);
    if (showLabel) {
      const fs = Math.max(10 / k, 2.2);
      ctx.font = `${n.type in { org: 1, case: 1 } ? 600 : 500} ${fs}px ${n.type in { org: 1, group: 1, case: 1 } ? "Segoe UI, system-ui" : "Cascadia Code, Consolas, monospace"}`;
      ctx.textAlign = "center"; ctx.textBaseline = "top";
      const txt = labelOf(n);
      ctx.fillStyle = "rgba(5,6,10,.7)";
      const w = ctx.measureText(txt).width;
      ctx.fillRect(n.x - w / 2 - 2 / k, n.y + r + 3 / k, w + 4 / k, fs + 2 / k);
      ctx.fillStyle = n.type === "org" ? "#ddd6fe" : "#e5e7eb";
      ctx.fillText(txt, n.x, n.y + r + 4 / k);
    }
    ctx.globalAlpha = 1;
  }

  function linkColor(l) {
    const key = linkKey(sid(l.source), sid(l.target));
    const R = REL[l.rel] || REL.co_occurs;
    if (S.pathLinks.has(key)) return "rgba(34,211,238,.95)";
    const s = typeof l.source === "object" ? l.source : S.nodes.get(l.source);
    const t = typeof l.target === "object" ? l.target : S.nodes.get(l.target);
    if (S.pathNodes.size) return `rgba(${R.c},0.03)`;
    if (S.hlLinks.has(key)) return `rgba(${R.c},${Math.min(R.a * 3, 0.9)})`;
    if ((s && dimmed(s)) || (t && dimmed(t))) return `rgba(${R.c},0.025)`;
    const fresh = Date.now() - l.last_seen < 8000 ? 0.35 : 0;
    return `rgba(${R.c},${Math.min(R.a + fresh, 0.9)})`;
  }
  const linkWidth = (l) => {
    const key = linkKey(sid(l.source), sid(l.target));
    if (S.pathLinks.has(key)) return 3;
    return (l.rel === "co_occurs" ? 0.6 : 0.4) + Math.log2(1 + (l.weight || 1)) * 0.45 + (S.hlLinks.has(key) ? 0.8 : 0);
  };

  // convex hulls = ring "territories"
  function hull(pts) {
    if (pts.length < 3) return pts;
    pts = pts.slice().sort((a, b) => a[0] - b[0] || a[1] - b[1]);
    const cross = (o, a, b) => (a[0] - o[0]) * (b[1] - o[1]) - (a[1] - o[1]) * (b[0] - o[0]);
    const lo = [], up = [];
    for (const p of pts) { while (lo.length >= 2 && cross(lo[lo.length - 2], lo[lo.length - 1], p) <= 0) lo.pop(); lo.push(p); }
    for (let i = pts.length - 1; i >= 0; i--) { const p = pts[i]; while (up.length >= 2 && cross(up[up.length - 2], up[up.length - 1], p) <= 0) up.pop(); up.push(p); }
    return lo.slice(0, -1).concat(up.slice(0, -1));
  }
  function drawHulls(ctx, k) {
    const groups = new Map();
    for (const n of S.graph.graphData().nodes) {
      if (!n.ring || n.x == null) continue;
      if (!groups.has(n.ring)) groups.set(n.ring, []);
      groups.get(n.ring).push([n.x, n.y]);
    }
    for (const [rid, pts] of groups) {
      if (pts.length < 2) continue;
      const focus = S.focusRing === rid;
      if (S.focusRing && !focus) continue;
      if (S.colorBy !== "ring" && !focus && !S.showHulls) continue;
      const h = hull(pts);
      const c = ringColor(rid);
      ctx.save();
      ctx.lineJoin = "round"; ctx.lineCap = "round";
      ctx.beginPath(); h.forEach((p, i) => ctx[i ? "lineTo" : "moveTo"](p[0], p[1])); ctx.closePath();
      ctx.globalAlpha = focus ? 0.16 : 0.08; ctx.strokeStyle = c; ctx.lineWidth = 34; ctx.stroke(); ctx.fillStyle = c; ctx.fill();
      ctx.globalAlpha = focus ? 0.7 : 0.35; ctx.lineWidth = 1 / k; ctx.setLineDash([4 / k, 4 / k]);
      ctx.beginPath(); h.forEach((p, i) => ctx[i ? "lineTo" : "moveTo"](p[0], p[1])); ctx.closePath(); ctx.stroke(); ctx.setLineDash([]);
      // ring tag
      const top = h.reduce((a, b) => (b[1] < a[1] ? b : a));
      ctx.globalAlpha = 0.9; ctx.font = `700 ${Math.max(11 / k, 3)}px Cascadia Code, Consolas, monospace`;
      ctx.fillStyle = c; ctx.textAlign = "center"; ctx.textBaseline = "bottom";
      ctx.fillText(rid, top[0], top[1] - 22);
      ctx.restore();
    }
  }

  // soft pull toward the centre so isolated hubs don't drift off-screen
  function gravity(k) {
    let nodes = [];
    const f = (alpha) => { for (const n of nodes) { n.vx -= (n.x || 0) * k * alpha; n.vy -= (n.y || 0) * k * alpha; if (n.z != null) n.vz -= n.z * k * alpha; } };
    f.initialize = (ns) => (nodes = ns);
    return f;
  }

  function initGraph2D() {
    const el = $("#graph");
    const g = ForceGraph()(el)
      .backgroundColor("rgba(0,0,0,0)")
      .nodeId("id")
      .nodeCanvasObject(drawNode)
      .nodePointerAreaPaint((n, color, ctx) => { ctx.fillStyle = color; ctx.beginPath(); ctx.arc(n.x, n.y, nodeRadius(n) + 3, 0, 2 * Math.PI); ctx.fill(); })
      .linkColor(linkColor)
      .linkLineDash((l) => (l.rel === "uses_script" ? [4, 3] : null))
      .linkWidth(linkWidth)
      .linkDirectionalParticleWidth((l) => (S.pathLinks.has(linkKey(sid(l.source), sid(l.target))) ? 4 : 2.6))
      .linkDirectionalParticleColor((l) => (S.pathLinks.has(linkKey(sid(l.source), sid(l.target))) ? "#67e8f9" : "#a5f3fc"))
      .linkDirectionalParticleSpeed(0.012)
      .onRenderFramePre(drawHulls)
      .onEngineStop(() => { if (!S.fitted) { S.fitted = true; fitAll(); } })
      .autoPauseRedraw(false)
      .cooldownTime(6000)
      .d3VelocityDecay(0.32)
      .onNodeClick((n) => onNodeClick(n))
      .onNodeHover((n) => onHover(n))
      .onBackgroundClick(() => { if (!S.pathMode) select(null); });
    g.d3Force("charge").strength((n) => (n.type === "org" ? -180 : n.type === "group" ? -70 : -38)).distanceMax(260);
    g.d3Force("link").distance((l) => ({ co_occurs: 18, warned_by: 26, official_account: 30, claims: 70, seen_in: 85 })[l.rel] || 40)
      .strength((l) => ({ co_occurs: 0.9, warned_by: 0.6, official_account: 0.7, claims: 0.12, seen_in: 0.05 })[l.rel] ?? 0.3);
    g.d3Force("gravity", gravity(0.045));
    return g;
  }

  let ForceGraph3DLoaded = null;
  function load3D() {
    if (ForceGraph3DLoaded) return ForceGraph3DLoaded;
    ForceGraph3DLoaded = new Promise((res, rej) => {
      const s = document.createElement("script"); s.src = "vendor/3d-force-graph.min.js"; s.onload = res; s.onerror = rej; document.body.appendChild(s);
    });
    return ForceGraph3DLoaded;
  }
  function initGraph3D() {
    const el = $("#graph");
    const g = ForceGraph3D()(el)
      .backgroundColor("rgba(0,0,0,0)")
      .showNavInfo(false)
      .nodeId("id")
      .nodeColor((n) => (dimmed(n) ? "#1e293b" : nodeColor(n)))
      .nodeRelSize(2.2)
      .nodeVal((n) => nodeRadius(n) * (n.tier === "critical" ? 0.9 : 0.6))
      .nodeOpacity(0.92)
      .nodeResolution(14)
      .nodeLabel((n) => `<div class="tooltip glass" style="position:static"><div class="l">${esc(labelOf(n))}</div><div class="s">${esc(TYPE[n.type].vi)} · rủi ro ${Math.round((n.risk || 0) * 100)}%${n.ring ? " · " + n.ring : ""}</div></div>`)
      .linkColor((l) => (S.pathLinks.has(linkKey(sid(l.source), sid(l.target))) ? "#22d3ee" : `rgb(${(REL[l.rel] || REL.co_occurs).c})`))
      .linkOpacity(0.28)
      .linkWidth((l) => (S.pathLinks.has(linkKey(sid(l.source), sid(l.target))) ? 2.5 : 0))
      .linkDirectionalParticleWidth(2.2)
      .linkDirectionalParticleColor(() => "#a5f3fc")
      .linkDirectionalParticleSpeed(0.012)
      .onNodeClick((n) => onNodeClick(n))
      .onBackgroundClick(() => { if (!S.pathMode) select(null); });
    g.d3Force("charge").strength((n) => (n.type === "org" ? -160 : -35));
    g.d3Force("gravity", gravity(0.04));
    g.d3Force("link").distance((l) => ({ co_occurs: 20, warned_by: 28, official_account: 30, claims: 80, seen_in: 100 })[l.rel] || 40);
    let ang = 0;
    S._orbit = setInterval(() => {
      if (S.mode !== "3d" || S.selected) return;
      ang += 0.0022; const d = 620;
      g.cameraPosition({ x: d * Math.sin(ang), z: d * Math.cos(ang) });
    }, 30);
    return g;
  }

  async function setMode(mode) {
    if (mode === S.mode && S.graph) return;
    S.mode = mode;
    clearInterval(S._orbit);
    if (S.graph) { S.graph._destructor && S.graph._destructor(); $("#graph").innerHTML = ""; }
    if (mode === "3d") { await load3D(); S.graph = initGraph3D(); }
    else S.graph = initGraph2D();
    S.graph.graphData(visibleData());
    for (const b of document.querySelectorAll("#seg-mode button")) b.classList.toggle("on", b.dataset.v === mode);
  }

  // fit inside the free area between the side panels
  function fitAll(ms = 900) {
    if (!S.graph || S.mode !== "2d") return;
    S.graph.zoomToFit(ms, 40, (n) => !S.focusRing || n.ring === S.focusRing);
    setTimeout(() => { const c = S.graph.centerAt(); const k = S.graph.zoom() * 0.82; S.graph.zoom(k, 400); S.graph.centerAt(c.x - 110 / k, c.y + 20 / k, 400); }, ms + 20);
  }

  function refreshGraph() {
    if (!S.graph) return;
    S.graph.graphData(visibleData());
  }
  function repaint3D() {
    if (S.mode === "3d" && S.graph) { S.graph.nodeColor(S.graph.nodeColor()); S.graph.linkColor(S.graph.linkColor()); S.graph.linkWidth(S.graph.linkWidth()); }
  }

  // ---------------------------------------------------------------- data merge
  function upsertNode(n, flash) {
    const ex = S.nodes.get(n.id);
    if (ex) { Object.assign(ex, n); if (flash) ex._flash = performance.now(); return false; }
    n._flash = flash ? performance.now() : 0;
    S.nodes.set(n.id, n);
    S.minTs = Math.min(S.minTs, n.first_seen);
    return true;
  }
  function upsertLink(l) {
    const key = linkKey(l.source, l.target);
    const ex = S.links.get(key);
    if (ex) { ex.weight = l.weight; ex.last_seen = l.last_seen; return [false, ex]; }
    S.links.set(key, l);
    return [true, l];
  }

  function applyUpdate(m) {
    let added = false;
    const fresh = [];
    for (const id of m.removed || []) { // script clusters that merged into one
      added = S.nodes.delete(id) || added;
      for (const [key, l] of S.links) if (sid(l.source) === id || sid(l.target) === id) S.links.delete(key);
    }
    for (const n of m.nodes) if (upsertNode(n, true)) { added = true; fresh.push(n); }
    const touched = [];
    for (const l of m.links) { const [a, obj] = upsertLink(l); added = added || a; touched.push(obj); }
    // place newcomers next to an existing neighbour instead of flying in from the centre
    for (const n of fresh) {
      const l = m.links.find((x) => x.source === n.id || x.target === n.id);
      const other = l && S.nodes.get(l.source === n.id ? l.target : l.source);
      if (other && other.x != null) { n.x = other.x + (Math.random() - 0.5) * 30; n.y = other.y + (Math.random() - 0.5) * 30; if (other.z != null) n.z = other.z; }
    }
    for (const [id, [risk, ring, bridge, assoc, status]] of Object.entries(m.scores)) {
      const n = S.nodes.get(id);
      if (!n) continue;
      n.risk = risk; n.ring = ring; n.bridge = bridge; n.status = status;
      if (n.type in IND) { n.tier = tierOf(risk); n.assoc = assoc; }
    }
    S.rings = m.rings; S.stats = m.stats; S.waves = m.waves;
    S.events.unshift(m.event); S.events.length = Math.min(S.events.length, 40);
    S.evTimes.push(Date.now());

    if (S.timeCursor == null) {
      if (added) refreshGraph();
      if (S.graph && S.graph.emitParticle) {
        setTimeout(() => touched.forEach((l) => { try { S.graph.emitParticle(l); S.graph.emitParticle(l); } catch (_) {} }), added ? 60 : 0);
      }
    }
    renderKpis(); renderRings(); renderWaves(); pushFeed(m.event); repaint3D();
    if (m.new_wave && !S.seenWaves.has(m.new_wave.org)) {
      S.seenWaves.add(m.new_wave.org);
      const w = m.new_wave;
      toast("red", w.kind === "new" ? `⚡ CHIẾN DỊCH MỚI: ${w.org}` : `⚡ ĐỢT SÓNG: ${w.org}`, `${w.ratio ? `Tỷ trọng tăng ×${w.ratio} so với nền` : "Chưa từng thấy trước đây"} · ${w.count} tin / 60s · ${w.groups} nhóm · ${w.indicators} chỉ dấu`);
      $("#wave-flash").classList.add("on"); setTimeout(() => $("#wave-flash").classList.remove("on"), 1600);
    }
    for (const w of S.seenWaves) if (!S.waves.find((x) => x.org === w)) S.seenWaves.delete(w);
    // brand-new account pulled into a known ring before any report = the money shot
    for (const n of fresh) {
      if (n.type === "account" && n.assoc && n.risk >= 0.3 && n.status === "observed") {
        toast("cyan", "◎ Phát hiện sớm", `${labelOf(n)} chưa từng bị báo cáo, nhưng dùng chung hạ tầng với ${n.ring || "đường dây đã biết"} → cần xác minh`, n.id);
      }
    }
    if (S.selected && m.nodes.some((n) => n.id === S.selected)) loadDetail(S.selected, true);
  }

  // ---------------------------------------------------------------- UI: KPIs, rings, waves, feed
  function renderKpis() {
    const s = S.stats, t = s.tiers || {}, st = s.statuses || {};
    const items = [
      ["Thực thể", s.entities, "#22d3ee"],
      ["Sớm hơn cảnh báo (trung vị)", s.median_lead_hours == null ? "—" : `${(s.median_lead_hours / 24).toFixed(1)}<span style="color:var(--dim);font-size:13px"> ngày</span>`, "#818cf8"],
      ["Đường dây", `${s.active_rings ?? 0}<span style="color:var(--dim);font-size:13px">/${s.rings ?? 0}</span>`, "#f472b6"],
      ["Rủi ro cao+", (t.critical || 0) + (t.high || 0), "#ef4444"],
      ["Đã xác minh", st.verified || 0, "#e2e8f0"],
      ["Phát hiện trước báo cáo", s.pre_emptive || 0, "#a3e635"],
    ];
    const el = $("#kpis");
    const prev = S._kpiPrev || [];
    el.innerHTML = items.map(([l, v, c], i) => `<div class="kpi${prev[i] !== undefined && prev[i] !== String(v) ? " bump" : ""}" style="--c:${c}"><div class="v">${v ?? 0}</div><div class="l">${l}</div></div>`).join("");
    S._kpiPrev = items.map((x) => String(x[1]));
  }

  function renderRings() {
    $("#rings").innerHTML = S.rings.map((r) => {
      const c = ringColor(r.id);
      const tierc = TIER[tierOf(r.risk_max)].c;
      return `<div class="ring${S.focusRing === r.id ? " on" : ""}" data-ring="${r.id}" style="--rc:${c}">
        <div class="row1"><span class="rid">${r.id}</span><span class="rname">${esc(r.name)}</span><span class="rsz">${r.size} thực thể</span></div>
        <div class="bar"><i style="width:${Math.round(r.risk_max * 100)}%;background:linear-gradient(90deg,${c},${tierc})"></i></div>
        <div class="chips">
          ${r.active ? '<span class="chip live">ĐANG HOẠT ĐỘNG</span>' : `<span class="chip">im ${ago(r.last_seen)}</span>`}
          ${r.verified ? `<span class="chip ok">✓ ${r.verified} xác minh</span>` : '<span class="chip amber">chưa xác minh</span>'}
          ${r.bridges ? `<span class="chip mule">⇄ ${r.bridges} cầu nối</span>` : ""}
          ${r.lead_hours ? `<span class="chip cyan">thấy sớm ${(r.lead_hours / 24).toFixed(1)} ngày</span>` : ""}
          <span class="chip">${r.groups} nhóm</span>
          ${r.authorities.length ? `<span class="chip red">🚨 ${esc(r.authorities[0])}</span>` : ""}
        </div></div>`;
    }).join("");
  }

  function renderWaves() {
    const el = $("#waves");
    if (!S.waves.length) { el.innerHTML = '<div class="empty">Chưa phát hiện đợt sóng bất thường · nhấn <b>⚡ Đợt sóng</b> để mô phỏng</div>'; return; }
    el.innerHTML = S.waves.map((w) => `<div class="wave-card" data-org="${esc(w.org)}">
      <div class="top"><span>⚡</span><span>${esc(w.org)}</span><span class="ratio">${w.ratio ? "×" + w.ratio : "MỚI"}</span></div>
      <div class="meta">${w.count} tin/60s · ${w.groups} nhóm · ${w.indicators} chỉ dấu · tỷ trọng ${Math.round(w.share_now * 100)}% (nền ${Math.round(w.share_hist * 100)}%)</div>
    </div>`).join("");
  }

  function feedHtml(e) {
    const k = KIND[e.kind] || { src: e.kind, c: "#94a3b8" };
    let what = "";
    if (e.kind === "screening") what = `Cấp <b>${e.tier}</b> · ${esc(e.lure || SCAM_VI[e.scam_type] || "")}`;
    else if (e.kind === "transfer_check") { const v = VERDICT[e.verdict] || ["?", "#999"]; what = `<b style="color:${v[1]}">${v[0]}</b> ${esc((e.reasons || []).join(" "))}`; }
    else if (e.kind === "public_warning") what = `<b>${esc(e.authority)}</b>`;
    else if (e.kind === "mod_confirm") what = "<b>Moderator xác nhận</b>";
    else if (e.kind === "user_report") what = "Báo cáo của thành viên";
    const who = e.org ? ` · tự xưng <b>${esc(e.org)}</b>` : "";
    const ind = (e.indicators || []).slice(0, 2).map((x) => (x.includes(".") && !x.startsWith("*") ? defang(x) : x)).join(", ");
    return `<div class="fe" data-ind="${esc((e.indicators || [])[0] || "")}"><span class="src" style="color:${k.c};background:${k.c}1f">${k.src}</span><span class="txt">${what}${who} · <span style="font-family:var(--mono)">${esc(ind)}</span></span><span class="t">${new Date(e.ts).toLocaleTimeString("vi-VN")}</span></div>`;
  }
  function pushFeed(e) {
    const el = $("#feed");
    el.insertAdjacentHTML("afterbegin", feedHtml(e));
    while (el.children.length > 14) el.lastElementChild.remove();
  }

  function updateEpm() {
    const cut = Date.now() - 60000;
    S.evTimes = S.evTimes.filter((t) => t > cut);
    $("#epm").textContent = S.evTimes.length;
    const pill = $("#live-pill");
    pill.classList.toggle("paused", !S.sim.running && S.timeCursor == null);
    pill.classList.toggle("past", S.timeCursor != null);
    $("#live-label").textContent = S.timeCursor != null ? "REPLAY" : S.sim.running ? "LIVE" : "PAUSED";
    if (S.timeCursor == null) renderRingsAgeOnly();
  }
  function renderRingsAgeOnly() { /* rings re-render on updates; cheap enough to skip here */ }

  // ---------------------------------------------------------------- legend
  function renderLegend() {
    const sh = (t, c) => {
      const p = { org: '<path d="M6 0.8l4.6 2.6v5.2L6 11.2 1.4 8.6V3.4z"/>', case: '<path d="M6 .5l5.5 5.5L6 11.5.5 6z"/>', group: '<rect x="1" y="1" width="10" height="10" rx="3"/>', domain: '<path d="M6 .6l5.4 10H.6z"/>' }[t] || '<circle cx="6" cy="6" r="5"/>';
      return `<svg viewBox="0 0 12 12" fill="${c}">${p}</svg>`;
    };
    let html = Object.entries(TYPE).map(([t, v]) => `<span class="it">${sh(t, v.c)}${v.vi}</span>`).join("");
    html += `<span class="it"><svg viewBox="0 0 12 12"><circle cx="6" cy="6" r="4.5" fill="none" stroke="#86efac" stroke-dasharray="2 2"/></svg>TK chính thức</span>`;
    html += `<span class="it"><svg viewBox="0 0 12 12"><circle cx="6" cy="6" r="4.5" fill="none" stroke="#f8fafc" stroke-width="1.6"/></svg>Đã xác minh</span>`;
    html += `<span class="it"><svg viewBox="0 0 12 12"><circle cx="6" cy="6" r="4.5" fill="none" stroke="#f0abfc" stroke-dasharray="3 2"/></svg>Cầu nối (mule)</span>`;
    html += `<span class="it"><svg viewBox="0 0 12 12"><circle cx="6" cy="6" r="5" fill="rgba(239,68,68,.45)"/></svg>Halo = rủi ro cao</span>`;
    html += `<span class="it"><svg viewBox="0 0 12 12"><circle cx="6" cy="6" r="4.5" fill="none" stroke="#f59e0b" stroke-dasharray="2 2.5"/></svg>Cần xác minh (chỉ liên đới)</span>`;
    $("#legend").innerHTML = html;
  }

  // ---------------------------------------------------------------- selection & inspector
  function neighbourhood(id) {
    S.hl = new Set([id]); S.hlLinks = new Set();
    for (const [key, l] of S.links) {
      const a = sid(l.source), b = sid(l.target);
      if (a === id || b === id) { S.hl.add(a); S.hl.add(b); S.hlLinks.add(key); }
    }
  }

  async function onNodeClick(n) {
    if (S.pathMode && S.selected && n.id !== S.selected) return tracePath(S.selected, n.id);
    select(n.id, true);
  }

  function select(id, zoom) {
    S.selected = id;
    S.pathNodes = new Set(); S.pathLinks = new Set();
    if (!id) { S.hl = new Set(); S.hlLinks = new Set(); $("#inspector").classList.add("hidden"); repaint3D(); return; }
    neighbourhood(id);
    const n = S.nodes.get(id);
    if (zoom && n && S.graph) {
      if (S.mode === "2d") { S.graph.centerAt(n.x, n.y, 700); S.graph.zoom(Math.max(S.graph.zoom(), 3), 700); }
      else { const d = 160, r = Math.hypot(n.x, n.y, n.z) || 1; S.graph.cameraPosition({ x: n.x * (1 + d / r), y: n.y * (1 + d / r), z: n.z * (1 + d / r) }, n, 1200); }
    }
    repaint3D();
    loadDetail(id);
  }

  let detailTimer = null;
  function loadDetail(id, soft) {
    clearTimeout(detailTimer);
    detailTimer = setTimeout(async () => {
      const detail = await API.call(`api/node/${encodeURIComponent(id)}`).catch(() => null);
      if (!detail || S.selected !== id) return;
      S.detail = detail;
      renderInspector(S.detail, soft);
    }, soft ? 400 : 0);
  }

  function gaugeSvg(risk, color) {
    const a = Math.PI * Math.min(Math.max(risk, 0), 1);
    const x = 48 - 40 * Math.cos(a), y = 52 - 40 * Math.sin(a);
    return `<svg class="gauge" viewBox="0 0 96 60">
      <path d="M8 52 A40 40 0 0 1 88 52" fill="none" stroke="rgba(255,255,255,.08)" stroke-width="8" stroke-linecap="round"/>
      <path d="M8 52 A40 40 0 0 1 ${x.toFixed(2)} ${y.toFixed(2)}" fill="none" stroke="${color}" stroke-width="8" stroke-linecap="round" style="filter:drop-shadow(0 0 6px ${color})"/>
      <circle cx="${x.toFixed(2)}" cy="${y.toFixed(2)}" r="3.5" fill="#fff"/></svg>`;
  }

  function nodeDot(n) { return `<span class="dotc" style="color:${nodeColor(n)};background:${nodeColor(n)}"></span>`; }

  function renderInspector(d, soft) {
    const el = $("#inspector");
    const scroll = el.scrollTop;
    el.classList.remove("hidden");
    const isInd = d.type in IND;
        const st = STATUS_VI[d.status];
    const v = d.verdicts || {};
    const vt = (v.red || 0) + (v.amber || 0) + (v.grey || 0) + (v.green || 0);
    const chain = d.explain_path.length > 1 ? `<div class="sec"><h4>Chuỗi lan truyền bằng chứng</h4><div class="chain">${d.explain_path.map((p, i) => `${i ? '<span class="arr">→</span>' : ""}<span class="n" data-id="${esc(p.id)}" style="border-color:${nodeColor(p)}55">${esc(labelOf(p))} <span style="color:var(--dim)">${Math.round(p.risk * 100)}%</span></span>`).join("")}</div></div>` : "";
    const neighGroups = {};
    for (const nb of d.neighbours) (neighGroups[nb.rel] = neighGroups[nb.rel] || []).push(nb);
    const neigh = Object.entries(neighGroups).map(([rel, arr]) => `<div style="margin-top:6px"><div class="rel" style="font:10px var(--mono);color:var(--dim);margin:2px 7px">${esc((REL[rel] || {}).vi || rel)} · ${arr.length}</div>${arr.slice(0, 10).map((nb) => `<div class="li" data-id="${esc(nb.id)}">${nodeDot(nb)}<span class="lbl">${esc(labelOf(nb))}</span>${nb.tier ? `<span class="rel" style="color:${riskColor(nb)}">${Math.round(nb.risk * 100)}%</span>` : `<span class="rel">×${nb.w}</span>`}</div>`).join("")}</div>`).join("");
    const tl = d.timeline.slice(0, 12).map((e) => {
      const k = KIND[e.kind] || {};
      const vv = e.verdict ? ` · <b style="color:${VERDICT[e.verdict][1]}">${VERDICT[e.verdict][0]}</b>` : e.tier != null ? ` · cấp ${e.tier}` : "";
      return `<div class="ev" style="--c:${k.c}"><div><b style="color:${k.c};font:700 10px var(--mono)">${k.src}</b>${vv}${e.org ? ` · ${esc(e.org)}` : ""}${e.group ? ` <span style="color:var(--dim)">@ ${esc(e.group)}</span>` : ""}</div><div class="t">${fmtTime(e.ts)} · ${ago(e.ts)} trước</div></div>`;
    }).join("");
    el.innerHTML = `
      <div class="insp-head">
        <span class="chip" style="color:${TYPE[d.type].c};border-color:${TYPE[d.type].c}66">${TYPE[d.type].vi.toUpperCase()}</span>
        ${st ? `<span class="chip ${st[1]}">${st[0]}</span>` : ""}
        ${d.ring ? `<span class="chip" style="color:${ringColor(d.ring)};border-color:${ringColor(d.ring)}66">${d.ring}</span>` : ""}
        ${d.bridge ? '<span class="chip mule">⇄ MULE</span>' : ""}
        ${d.abused ? '<span class="chip amber">CHÍNH CHỦ, BỊ LỢI DỤNG</span>' : ""}
        ${d.synthetic ? '<span class="chip">mô phỏng</span>' : '<span class="chip red">dữ liệu công bố thật</span>'}
        <button class="x" id="insp-close">×</button>
      </div>
      <div class="insp-label">${esc(labelOf(d))}</div>
      <div class="insp-sub">${d.type === "account" ? "STK đã che · khoá HMAC recipient_key" : d.type === "domain" ? "Tên miền (defanged)" : d.type === "url" ? "Kênh / đường link (defanged)" : d.type === "phone" ? "SĐT đã che · khoá băm" : esc(TYPE[d.type].vi)}${d.official_of ? ` · chính thức của <b>${esc(d.official_of)}</b>` : ""}</div>
      ${isInd ? `<div class="gauge-row">${gaugeSvg(d.risk, riskColor(d))}
        <div class="gauge-txt"><div class="big" style="color:${riskColor(d)}">${Math.round(d.risk * 100)}<span style="font-size:14px">%</span></div>
        <div class="tier" style="color:${riskColor(d)}">${riskLabel(d)}</div>
        <div class="small">bằng chứng riêng ${Math.round(d.base_risk * 100)}% · PageRank ${(d.centrality * 100).toFixed(2)}</div></div></div>` : ""}
      ${d.why.length ? `<div class="sec"><h4>Vì sao?</h4><ul class="why">${d.why.map((w) => `<li>${esc(w)}</li>`).join("")}</ul></div>` : ""}
      ${chain}
      <div class="sec"><h4>Dữ kiện</h4><div class="facts">
        <div class="fact"><div class="k">Lần đầu thấy</div><div class="v">${fmtTime(d.first_seen)}</div></div>
        <div class="fact"><div class="k">Gần nhất</div><div class="v">${ago(d.last_seen)} trước</div></div>
        <div class="fact"><div class="k">Lượt xuất hiện</div><div class="v">${d.hits}</div></div>
        <div class="fact"><div class="k">${isInd ? "Nhóm bị ảnh hưởng" : "Liên kết"}</div><div class="v">${isInd ? d.groups.length : d.degree}</div></div>
        ${Object.keys(d.scam_types).length ? `<div class="fact" style="grid-column:span 2"><div class="k">Thủ đoạn</div><div class="v">${Object.entries(d.scam_types).map(([k, c]) => `${esc(k)} ×${c}`).join(" · ")}</div></div>` : ""}
      </div></div>
      ${vt ? `<div class="sec"><h4>Verdict SafeTransfer (${vt})</h4><div class="vbar">${["red", "amber", "grey", "green"].map((k) => (v[k] ? `<i style="width:${(v[k] / vt) * 100}%;background:${VERDICT[k][1]}"></i>` : "")).join("")}</div>
        <div class="vlegend">${["red", "amber", "grey", "green"].map((k) => (v[k] ? `<span style="color:${VERDICT[k][1]}">${VERDICT[k][0]} ${v[k]}</span>` : "")).join("")}</div></div>` : ""}
      ${d.authorities.length || d.source_urls.length ? `<div class="sec"><h4>Nguồn gốc bằng chứng</h4>${d.authorities.map((a) => `<div class="chip red" style="margin:0 4px 4px 0;display:inline-block">🚨 ${esc(a)}</div>`).join("")}${d.source_urls.map((u) => `<div style="font:11px var(--mono);margin-top:3px"><a href="${esc(u)}" target="_blank" rel="noopener">${esc(u)}</a></div>`).join("")}</div>` : ""}
      ${tl ? `<div class="sec"><h4>Dòng thời gian</h4><div class="tl">${tl}</div></div>` : ""}
      <div class="sec"><h4>Liên kết (${d.neighbours.length})</h4><div class="list">${neigh}</div></div>
      <div class="actions">
        <button class="btn primary sm" id="act-path">⤳ Truy vết</button>
        <button class="btn sm" id="act-ring" ${d.ring ? "" : "disabled"}>◎ Đường dây</button>
        <button class="btn sm" id="act-dossier">⎙ Hồ sơ</button>
      </div>`;
    if (soft) el.scrollTop = scroll;
    $("#insp-close").onclick = () => select(null);
    $("#act-path").onclick = () => startPath();
    $("#act-ring").onclick = () => d.ring && focusRing(d.ring);
    $("#act-dossier").onclick = () => openDossier(d.id);
    el.querySelectorAll("[data-id]").forEach((x) => (x.onclick = () => select(x.dataset.id, true)));
  }

  // ---------------------------------------------------------------- path tracing
  function startPath() {
    S.pathMode = true;
    $("#pathbar").classList.remove("hidden");
    $("#pathbar-text").textContent = `Từ ${labelOf(S.nodes.get(S.selected))} → chọn node đích để truy vết…`;
  }
  function endPath() { S.pathMode = false; $("#pathbar").classList.add("hidden"); }
  async function tracePath(a, b) {
    endPath();
    const r = await API.call(`api/path?src=${encodeURIComponent(a)}&dst=${encodeURIComponent(b)}`).catch((e) => ({ path: [], links: [], error: e.message }));
    if (!r.path.length) { toast("", "Không có đường nối", r.error || "Hai thực thể không dùng chung hạ tầng nào (không tính tổ chức và nhóm)."); return; }
    S.pathNodes = new Set(r.path.map((p) => p.id));
    S.pathLinks = new Set(r.links.map((l) => linkKey(l.source, l.target)));
    repaint3D();
    const hops = r.path.map((p) => labelOf(p)).join(" → ");
    toast("cyan", `⤳ Đường truy vết · ${r.path.length - 1} bước`, hops);
    if (S.mode === "2d") S.graph.zoomToFit(800, 80, (n) => S.pathNodes.has(n.id));
    let i = 0;
    const tick = setInterval(() => {
      if (!S.pathLinks.size || i++ > 30) return clearInterval(tick);
      for (const l of S.graph.graphData().links) if (S.pathLinks.has(linkKey(sid(l.source), sid(l.target)))) S.graph.emitParticle(l);
    }, 450);
  }

  // ---------------------------------------------------------------- ring focus
  function focusRing(id) {
    if (S.focusRing === id) id = null;
    S.focusRing = id;
    S.pathNodes = new Set(); S.pathLinks = new Set();
    $("#focusbar").classList.toggle("hidden", !id);
    if (id) {
      const r = S.rings.find((x) => x.id === id);
      $("#focus-text").innerHTML = `<b style="color:${ringColor(id)}">${id}</b> · ${esc(r ? r.name : "")} · ${r ? r.size : 0} thực thể`;
      if (S.mode === "2d") S.graph.zoomToFit(900, 120, (n) => n.ring === id);
    }
    renderRings(); repaint3D();
  }

  // ---------------------------------------------------------------- dossier
  async function openDossier(id) {
    const d = await API.call(`api/dossier/${encodeURIComponent(id)}`).catch((e) => { toast("", "Không mở được hồ sơ", e.message); return null; });
    if (!d) return;
    const s = d.subject;
    const tc = s.tier ? riskColor(s) : "#94a3b8";
    const origin = { synthetic: "DỮ LIỆU MÔ PHỎNG", mixed: "CÓ DỮ LIỆU MÔ PHỎNG", public_warning: "DỮ LIỆU CẢNH BÁO CÔNG KHAI" }[d.data_origin];
    $("#dossier").innerHTML = `
      <div class="m-head"><div><div class="stamp">HỒ SƠ TRUY VẾT · ${origin}</div><h2 style="margin-top:10px">${esc(d.title)}</h2>
        <div class="sub">Sinh lúc ${new Date(d.generated_at).toLocaleString("vi-VN")} · FraudWave Atlas · Zero-PII</div></div>
        <div class="acts"><button class="btn sm" id="dl-json">⭳ JSON</button>${d.ring ? '<button class="btn sm" id="dl-stix">⭳ STIX 2.1</button>' : ""}<button class="btn primary sm" id="dl-print">⎙ In / PDF</button><button class="btn ghost sm" id="dl-close">Đóng</button></div></div>
      <div class="doc-grid">
        <div class="doc-box"><h4>Đối tượng</h4>
          <div style="font:600 20px var(--mono)">${esc(s.label)}</div>
          <div style="color:var(--muted);margin:4px 0 10px">${esc(TYPE[s.type].vi)}${s.bank ? " · " + esc(s.bank) : ""} · <span style="color:${tc}">rủi ro ${Math.round(s.risk * 100)}% ${s.tier ? riskLabel(s) : ""}</span></div>
          <ul class="why">${d.why.map((w) => `<li>${esc(w)}</li>`).join("") || "<li>Không có tín hiệu rủi ro</li>"}</ul>
          ${d.explain_path.length > 1 ? `<h4 style="margin-top:12px">Chuỗi bằng chứng</h4><div class="chain">${d.explain_path.map((p, i) => `${i ? '<span class="arr">→</span>' : ""}<span class="n">${esc(p)}</span>`).join("")}</div>` : ""}
        </div>
        <div class="doc-box"><h4>Đường dây ${d.ring ? esc(d.ring.id) : ""}</h4>
          ${d.ring ? `<div style="font-weight:700;font-size:15px">${esc(d.ring.name)}</div>
          <div class="facts" style="margin-top:8px">
            <div class="fact"><div class="k">Thực thể</div><div class="v">${d.ring.size}</div></div>
            <div class="fact"><div class="k">Nhóm bị ảnh hưởng</div><div class="v">${d.ring.groups}</div></div>
            <div class="fact"><div class="k">Đã xác minh</div><div class="v">${d.ring.verified}</div></div>
            <div class="fact"><div class="k">Hoạt động</div><div class="v">${fmtTime(d.ring.first_seen)} → ${ago(d.ring.last_seen)} trước</div></div>
          </div>
          <div style="margin-top:8px">${d.ring.orgs.map((o) => `<span class="chip violet">giả danh ${esc(o)}</span>`).join(" ")} ${d.ring.authorities.map((a) => `<span class="chip red">${esc(a)}</span>`).join(" ")}</div>` : '<div class="empty">Không thuộc đường dây nào</div>'}
          ${d.provenance.source_urls.length ? `<h4 style="margin-top:12px">Nguồn công bố</h4>${d.provenance.source_urls.map((u) => `<div style="font:11px var(--mono)">${esc(u)}</div>`).join("")}` : ""}
        </div>
      </div>
      ${d.ring_members.length ? `<div class="doc-box" style="margin-top:14px"><h4>Thành viên đường dây (${d.ring_members.length})</h4>
        <table class="t"><tr><th>Thực thể</th><th>Loại</th><th>Trạng thái</th><th>Rủi ro</th><th>Lượt</th><th>Gần nhất</th></tr>
        ${d.ring_members.map((m) => `<tr><td>${esc(labelOf(m))}</td><td>${esc(TYPE[m.type].vi)}</td><td>${esc((STATUS_VI[m.status] || [m.status])[0])}</td><td style="color:${m.tier ? TIER[m.tier].c : "inherit"}">${Math.round(m.risk * 100)}%</td><td>${m.hits}</td><td>${ago(m.last_seen)}</td></tr>`).join("")}</table></div>` : ""}
      <div class="doc-box" style="margin-top:14px"><h4>Dòng thời gian (${d.timeline.length} sự kiện gần nhất)</h4>
        <table class="t"><tr><th>Thời điểm</th><th>Nguồn</th><th>Kết quả</th><th>Tự xưng</th><th>Nhóm</th></tr>
        ${d.timeline.map((e) => `<tr><td>${fmtTime(e.ts)}</td><td>${(KIND[e.kind] || {}).src || e.kind}</td><td>${e.verdict ? VERDICT[e.verdict][0] : e.tier != null ? "Cấp " + e.tier : e.kind === "public_warning" ? esc(e.authority) : "—"}</td><td>${esc(e.org || "—")}</td><td>${esc(e.group || "—")}</td></tr>`).join("")}</table></div>
      <div class="disclaimer">${esc(d.disclaimer)}</div>`;
    $("#modal-dossier").classList.remove("hidden");
    $("#dl-close").onclick = () => $("#modal-dossier").classList.add("hidden");
    $("#dl-print").onclick = () => window.print();
    $("#dl-json").onclick = () => download(`atlas-dossier-${s.label.replace(/[^\w.-]+/g, "_")}.json`, d);
    if ($("#dl-stix")) $("#dl-stix").onclick = async () => {
      const r = await fetch(`api/stix/${d.ring.id}`).catch(() => null);
      if (!r || !r.ok) return toast("", "Không xuất được STIX", "Cần máy chủ đang chạy.");
      download(`fraudwave-${d.ring.id}.stix.json`, await r.json());
      toast("cyan", "Đã xuất STIX 2.1", `SHA-256 ${r.headers.get("x-bundle-sha256").slice(0, 32)}…`);
    };
  }

  function download(name, data) {
    const a = document.createElement("a");
    a.href = URL.createObjectURL(new Blob([JSON.stringify(data, null, 2)], { type: "application/json" }));
    a.download = name; a.click();
  }

  // ---------------------------------------------------------------- architecture modal
  function openArch() {
    const s = S.stats;
    $("#arch").innerHTML = `
      <div class="m-head"><div><h2>Kiến trúc FraudWave Atlas</h2><div class="sub">Event-sourced Fraud Knowledge Graph · từ tín hiệu cộng đồng tới hồ sơ điều tra</div></div>
        <div class="acts"><div class="seg" id="arch-tabs"><button data-t="arch" class="on">Kiến trúc</button><button data-t="measure">Đo lường</button></div><button class="btn ghost sm" id="arch-close">Đóng</button></div></div>
      <div id="tab-measure" class="hidden"></div>
      <div id="tab-arch">
      <div class="arch-flow">
        <div class="arch-node" style="--c:#5865f2"><div class="k">01 · CAPTURE</div><div class="n">Discord Bot</div><div class="d">Băm HMAC mọi ID tại bot. /report · /confirm</div></div>
        <div class="arch-node" style="--c:#38bdf8"><div class="k">02 · UNDERSTAND</div><div class="n">Guardians</div><div class="d">ViSoBERT Claim Frame V2 + luật B1–B5 → cấp 0–3 · <code>/v1/screen</code></div></div>
        <div class="arch-node" style="--c:#a78bfa"><div class="k">03 · DECIDE</div><div class="n">SafeTransfer</div><div class="d">HCSRI · claim–payee mismatch → ĐỎ/VÀNG/XÁM/XANH</div></div>
        <div class="arch-node" style="--c:#f59e0b"><div class="k">04 · LOG</div><div class="n">Event Log</div><div class="d">JSONL append-only, Zero-PII (<code>rk_</code> + STK che). <code>POST /api/ingest</code>, idempotent theo event_id</div></div>
        <div class="arch-node" style="--c:#22d3ee"><div class="k">05 · PROJECT</div><div class="n">Knowledge Graph</div><div class="d">Entity resolution theo recipient_key / SĐT băm / domain. ${s.nodes} node · ${s.links} cạnh · ${s.events} sự kiện</div></div>
        <div class="arch-node" style="--c:#ef4444"><div class="k">06 · ACT</div><div class="n">Atlas Console</div><div class="d">SSE real-time · time-travel · hồ sơ truy vết cho cơ quan chức năng</div></div>
      </div>
      <div class="algos">
        <div class="algo"><div class="h"><span>A1</span>Evidence-Decay Propagation</div><p>Rủi ro lan từ bằng chứng đã xác minh qua <b>hạ tầng</b> (STK · SĐT · domain · chuyên án), ×0.7 mỗi bước, <b>trần 70%</b>: liên đới chỉ là manh mối, chỉ bằng chứng riêng mới lên NGHIÊM TRỌNG. Mỗi điểm có chuỗi giải thích.</p></div>
        <div class="algo"><div class="h"><span>A2</span>Không lan qua tổ chức</div><p>Node tổ chức & nhóm <b>không dẫn rủi ro</b>: nếu không, TK chính thức của EVN sẽ bị nhuộm đỏ chỉ vì kẻ gian giả danh EVN. Đây là claim–payee mismatch của SafeTransfer, áp dụng lên đồ thị.</p></div>
        <div class="algo"><div class="h"><span>A3</span>Louvain + ID ổn định</div><p>Phát hiện cộng đồng (đường dây) trên đồ thị hạ tầng có trọng số; ghép Jaccard giữa các lần tính để đường dây giữ tên & màu khi lớn dần.</p></div>
        <div class="algo"><div class="h"><span>A4</span>Money-mule / cầu nối</div><p>Thực thể được dùng dưới <b>≥2 danh nghĩa giả khác nhau</b> = hạ tầng dùng chung; xếp hạng bằng betweenness. (Cách đếm theo cộng đồng Louvain chỉ đúng ~30% trên dữ liệu mô phỏng nên đã bỏ.)</p></div>
        <div class="algo"><div class="h"><span>A5</span>Wave detection</div><p>Tỷ trọng của mỗi tổ chức bị giả danh trong 60s gần nhất so với nền dài hạn (≥3×, ≥9 tin) → cảnh báo sớm chiến dịch mới, không báo động khi lưu lượng chỉ tăng chung.</p></div>
        <div class="algo"><div class="h"><span>A6</span>Anti-poisoning</div><p>Báo cáo chưa xác minh tối đa 30%. SafeTransfer chỉ nhận manh mối khi có bằng chứng <b>đã xác minh</b> cách ≤2 bước, và chỉ nâng tối đa <b>VÀNG</b>. Verdict do đồ thị gây ra không được tính ngược lại.</p></div>
      </div>
      <div class="principles">
        <div class="pr"><b>AI để hiểu · Luật để quyết định · Người để xác nhận</b>Graph đưa manh mối; verdict vẫn do HCSRI, bằng chứng vẫn cần /confirm hoặc cơ quan chức năng.</div>
        <div class="pr"><b>Zero-PII by contract</b>Event schema từ chối STK/SĐT chưa che ngay tại cửa; không có trường nội dung tin nhắn.</div>
        <div class="pr"><b>Event-sourced → Time-travel</b>Đồ thị là projection của log bất biến: tua lại, phát lại, kiểm toán được mọi kết luận.</div>
        <div class="pr"><b>Real-time</b>Ingest → recompute → đẩy delta qua Server-Sent Events.</div>
      </div></div>`;
    document.querySelectorAll("#arch-tabs button").forEach((b) => (b.onclick = () => {
      document.querySelectorAll("#arch-tabs button").forEach((x) => x.classList.toggle("on", x === b));
      $("#tab-arch").classList.toggle("hidden", b.dataset.t !== "arch");
      $("#tab-measure").classList.toggle("hidden", b.dataset.t !== "measure");
      if (b.dataset.t === "measure") window.AtlasModes.renderMetrics($("#tab-measure"));
    }));
    $("#modal-arch").classList.remove("hidden");
    $("#arch-close").onclick = () => $("#modal-arch").classList.add("hidden");
  }

  // ---------------------------------------------------------------- toasts, tooltip, search
  function toast(kind, title, body, nodeId) {
    const el = document.createElement("div");
    el.className = `toast ${kind}`;
    el.innerHTML = `<div class="tt">${esc(title)}</div><div class="tb">${esc(body)}</div>`;
    el.onclick = () => { if (nodeId) select(nodeId, true); el.remove(); };
    $("#toasts").prepend(el);
    while ($("#toasts").children.length > 4) $("#toasts").lastElementChild.remove();
    setTimeout(() => el.remove(), 7000);
  }

  function onHover(n) {
    S.hover = n ? n.id : null;
    const tt = $("#tooltip");
    document.body.style.cursor = n ? "pointer" : "";
    if (!n) { tt.classList.add("hidden"); return; }
    tt.innerHTML = `<div class="l">${esc(labelOf(n))}</div><div class="s">${esc(TYPE[n.type].vi)}${n.tier ? ` · <span style="color:${riskColor(n)}">${n.assoc && n.risk >= 0.3 ? "cần xác minh" : "rủi ro"} ${Math.round(n.risk * 100)}%</span>` : ""}${n.ring ? ` · ${n.ring}` : ""}${n.status && STATUS_VI[n.status] ? ` · ${STATUS_VI[n.status][0]}` : ""}</div>`;
    tt.classList.remove("hidden");
  }
  document.addEventListener("mousemove", (e) => { const tt = $("#tooltip"); tt.style.left = e.clientX + 14 + "px"; tt.style.top = e.clientY + 14 + "px"; });

  let searchTimer;
  $("#search").addEventListener("input", (e) => {
    clearTimeout(searchTimer);
    const q = e.target.value.trim();
    if (!q) return $("#search-results").classList.add("hidden");
    searchTimer = setTimeout(async () => {
      const res = await API.call("api/search", { q }).catch(() => []);
      const dd = $("#search-results");
      dd.innerHTML = res.length ? res.map((n, i) => `<div class="dd-item${i ? "" : " act"}" data-id="${esc(n.id)}">${nodeDot(n)}<span class="lbl">${esc(labelOf(n))}</span><span class="chip">${esc(TYPE[n.type].vi)}</span>${n.tier ? `<span class="chip" style="color:${TIER[n.tier].c}">${Math.round(n.risk * 100)}%</span>` : ""}</div>`).join("") : '<div class="empty" style="padding:8px">Không tìm thấy</div>';
      dd.classList.remove("hidden");
      dd.querySelectorAll("[data-id]").forEach((x) => (x.onclick = () => { select(x.dataset.id, true); dd.classList.add("hidden"); $("#search").blur(); }));
    }, 120);
  });
  $("#search").addEventListener("keydown", (e) => {
    if (e.key === "Enter") { const f = document.querySelector("#search-results .dd-item"); f && f.click(); }
    if (e.key === "Escape") { $("#search-results").classList.add("hidden"); e.target.blur(); }
  });
  document.addEventListener("keydown", (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === "k") { e.preventDefault(); $("#search").focus(); $("#search").select(); }
    if (e.key === "Escape" && document.activeElement !== $("#search")) {
      document.querySelectorAll(".modal").forEach((m) => m.classList.add("hidden"));
      if (S.pathMode) endPath(); else if (S.focusRing) focusRing(S.focusRing); else select(null);
    }
  });
  document.addEventListener("click", (e) => { if (!e.target.closest(".search")) $("#search-results").classList.add("hidden"); });

  // ---------------------------------------------------------------- time travel
  function setTimeCursor(t) {
    S.timeCursor = t;
    $("#btn-live").classList.toggle("on", t == null);
    $("#time-val").textContent = t == null ? "LIVE" : fmtTime(t);
    if (t == null) $("#time").value = 1000;
    refreshGraph(); updateEpm();
  }
  $("#time").addEventListener("input", (e) => {
    const v = +e.target.value;
    if (v >= 1000) return setTimeCursor(null);
    setTimeCursor(S.minTs + ((Date.now() - S.minTs) * v) / 1000);
  });
  $("#btn-live").onclick = () => { stopReplay(); setTimeCursor(null); };
  let replayTimer = null;
  function stopReplay() { clearInterval(replayTimer); replayTimer = null; $("#btn-replay").textContent = "▶ Replay"; }
  $("#btn-replay").onclick = () => {
    if (replayTimer) return stopReplay();
    let v = 0;
    $("#btn-replay").textContent = "■ Dừng";
    replayTimer = setInterval(() => {
      v += 6;
      if (v >= 1000) { stopReplay(); return setTimeCursor(null); }
      $("#time").value = v;
      setTimeCursor(S.minTs + ((Date.now() - S.minTs) * v) / 1000);
    }, 90);
  };

  // ---------------------------------------------------------------- controls
  document.querySelectorAll("#seg-mode button").forEach((b) => (b.onclick = () => setMode(b.dataset.v)));
  document.querySelectorAll("#seg-color button").forEach((b) => (b.onclick = () => {
    S.colorBy = b.dataset.v;
    document.querySelectorAll("#seg-color button").forEach((x) => x.classList.toggle("on", x === b));
    repaint3D();
  }));
  const sim = (action, extra = {}) => API.call("api/sim", { action, ...extra }).catch((e) => { toast("", "Không điều khiển được mô phỏng", e.message); return S.sim; });
  $("#btn-sim").onclick = async () => { S.sim = await sim(S.sim.running ? "stop" : "start"); syncSimBtn(); };
  $("#btn-wave").onclick = () => { sim("wave", { org: "BHXH-demo" }); toast("", "Đang mô phỏng đợt sóng…", "Một chiến dịch giả danh BHXH-demo bùng phát trên nhiều nhóm với domain mới."); };
  $("#btn-ring").onclick = () => { sim("new_ring"); toast("", "Đường dây mới đang xuất hiện…", "Quan sát cộng đồng mới hình thành trên đồ thị."); };
  $("#btn-arch").onclick = openArch;
  $("#path-cancel").onclick = endPath;
  $("#focus-clear").onclick = () => focusRing(S.focusRing);
  function syncSimBtn() { $("#btn-sim").textContent = S.sim.running ? "⏸" : "▶"; updateEpm(); }
  $("#rings").addEventListener("click", (e) => { const r = e.target.closest("[data-ring]"); if (r) focusRing(r.dataset.ring); });
  $("#waves").addEventListener("click", (e) => {
    const w = e.target.closest("[data-org]");
    if (w) { const n = [...S.nodes.values()].find((x) => x.type === "org" && x.label === w.dataset.org); n && select(n.id, true); }
  });
  $("#feed").addEventListener("click", (e) => {
    const f = e.target.closest("[data-ind]");
    if (!f) return;
    const n = [...S.nodes.values()].find((x) => x.label === f.dataset.ind);
    n && select(n.id, true);
  });
  document.querySelectorAll(".modal").forEach((m) => m.addEventListener("click", (e) => { if (e.target === m) m.classList.add("hidden"); }));

  $("#btn-scripts").onclick = () => { S.showScripts = !S.showScripts; $("#btn-scripts").classList.toggle("primary", S.showScripts); refreshGraph(); };
  $("#btn-groups").onclick = () => { S.showGroups = !S.showGroups; $("#btn-groups").classList.toggle("primary", S.showGroups); refreshGraph(); };

  // While a viewer works through Case Lab or the public page, their picture stands still.
  function onStream(m) {
    if (S.frozen) { S.frozen.push(m); if (S.frozen.length > 300) S.frozen.shift(); return; }
    if (m.type === "update") applyUpdate(m);
    else if (m.type === "sim") { S.sim = m.sim; syncSimBtn(); }
  }
  function freeze(on) {
    API.paused = on;
    if (on) S.frozen = S.frozen || [];
    else if (S.frozen) { const held = S.frozen; S.frozen = null; held.forEach(onStream); }
  }

  // ---------------------------------------------------------------- boot
  async function boot() {
    const d = await API.boot();
    d.nodes.forEach((n) => upsertNode(n, false));
    d.links.forEach((l) => upsertLink(l));
    S.rings = d.rings; S.stats = d.stats; S.waves = d.waves; S.sim = d.sim;
    renderLegend(); renderKpis(); renderRings(); renderWaves();
    d.events.slice().reverse().forEach(pushFeed);
    await setMode("2d");
    setTimeout(fitAll, 1800);
    syncSimBtn();
    $("#offline-badge").classList.toggle("hidden", !API.offline);
    API.stream(onStream);
    setInterval(updateEpm, 1000);
    setInterval(() => S.timeCursor == null && renderRings(), 15000);
    window.AtlasModes.ready();
  }
  window.Atlas = { S, $, esc, TYPE, TIER, labelOf, riskColor, riskLabel, ringColor, refreshGraph, repaint3D, select, focusRing, toast, download, freeze, fitAll };
  window.addEventListener("DOMContentLoaded", boot);
})();
