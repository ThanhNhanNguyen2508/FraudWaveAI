/* One door to the backend. Falls back to a recorded session (recording.js) when there is none:
   opened as a file, with ?replay=1, or when the server cannot be reached. */
(() => {
  "use strict";
  const forced = new URLSearchParams(location.search).has("replay") || location.protocol === "file:";
  const API = (window.AtlasAPI = { offline: forced });

  async function live(path, body) {
    const init = body ? { method: "POST", headers: { "Content-Type": "application/json" }, body: JSON.stringify(body) } : undefined;
    const r = await fetch(path, init);
    if (!r.ok) throw Object.assign(new Error(`HTTP ${r.status}`), { status: r.status });
    return r.json();
  }

  const fail = (message) => { throw Object.assign(new Error(message), { offline: true }); };

  function recorded(path, body) {
    const R = window.ATLAS_RECORDING || fail("Không có bản ghi (web/recording.js)");
    const [route] = path.split("?");
    if (route === "api/graph") return structuredClone(R.graph);
    if (route === "api/metrics") return R.metrics;
    if (route === "api/queue") return R.queue || { leads: [], record: {} };
    if (route === "api/trending") return R.trending || fail("Bản ghi chưa có kho cảnh báo");
    if (route === "api/chat/suggestions") return R.chat_suggestions || {};
    if (route === "api/chat") return (R.chat && R.chat[body.text.trim().toLowerCase()]) || fail("Bản ghi chỉ trả lời được các câu gợi ý");
    if (route === "api/lab/samples") return R.samples;
    if (route.startsWith("api/node/")) return R.nodes[decodeURIComponent(route.slice(9))] || fail("Bản ghi không có chi tiết node này");
    if (route === "api/search") {
      const q = body.q.toLowerCase();
      return R.graph.nodes.filter((n) => (n.label + " " + (n.bank || "")).toLowerCase().includes(q)).slice(0, 20);
    }
    if (route === "api/lab/analyze") {
      const found = sampleFor(R, body.text) || fail("Bản ghi chỉ chạy được các tin nhắn mẫu");
      return (found.confirmed ? found.after : found).analyze;
    }
    if (route === "api/queue/decide") {
      const found = Object.values(R.lab).find((c) => c.after && c.after.lead === body.lead_id && body.decision === "confirm") || fail("Chức năng này cần máy chủ đang chạy");
      found.confirmed = true;
      return { queue: R.queue || { leads: [], record: {} }, changed: [], dropped_leads: [] };
    }
    if (route === "api/lab/check" || route === "api/lab/handoff") {
      const cases = Object.values(R.lab).flatMap((c) => (c.after ? [c, c.after] : [c]));
      const found = cases.find((c) => c.analyze.case_id === body.case_id) || fail("Bản ghi chỉ chạy được các tin nhắn mẫu");
      return route.endsWith("check") ? found.check[body.include_claim ? "claim" : "plain"] : found.handoff;
    }
    if (route === "api/lookup") return R.lookups[body.q.trim().toLowerCase()] || fail("Bản ghi chỉ tra được các mục gợi ý");
    return fail("Chức năng này cần máy chủ đang chạy");
  }
  const sampleFor = (R, text) => {
    const s = R.samples.find((x) => x.text.trim() === text.trim());
    return s && R.lab[s.id];
  };

  API.call = async (path, body) => (API.offline ? recorded(path, body) : live(path, body));

  API.boot = async () => {
    if (!API.offline) {
      try { return await live("api/graph"); } catch (e) {
        if (!window.ATLAS_RECORDING) throw e;
        API.offline = true;
      }
    }
    return recorded("api/graph");
  };

  API.stream = (onMessage) => {
    if (!API.offline) {
      const es = new EventSource("api/stream");
      es.onmessage = (ev) => onMessage(JSON.parse(ev.data));
      return;
    }
    const updates = (window.ATLAS_RECORDING || {}).updates || [];
    let i = 0;
    setInterval(() => { if (i < updates.length && !API.paused) onMessage(structuredClone(updates[i++])); }, 1800);
  };
})();
