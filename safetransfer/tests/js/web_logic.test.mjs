// Pure logic of the SafeTransfer Check page (T-42). Run: node --test tests/js
import assert from "node:assert/strict";
import { createRequire } from "node:module";
import { test } from "node:test";

const require = createRequire(import.meta.url);
const L = require("../../web/safetransfer-check/logic.js");

// ---- normalizeAccount / manualReady --------------------------------------------------------------

test("normalizeAccount drops spaces, dots and dashes like the server", () => {
  assert.equal(L.normalizeAccount("0123 456-789.0"), "01234567890");
  assert.equal(L.normalizeAccount("  123456  "), "123456");
  assert.equal(L.normalizeAccount("0000123456"), "0000123456"); // leading zeros kept
});

test("normalizeAccount accepts only 6 to 19 ASCII digits", () => {
  for (const bad of ["12345", "1".repeat(20), "12ab56", "", null, undefined, "١٢٣٤٥٦", "12 3x"]) {
    assert.equal(L.normalizeAccount(bad), "", String(bad));
  }
  assert.equal(L.normalizeAccount("1".repeat(19)), "1".repeat(19));
  assert.equal(L.normalizeAccount("123456"), "123456");
});

test("manualReady needs a bank and a well-formed account", () => {
  assert.equal(L.manualReady("VCB", "0123456789"), true);
  assert.equal(L.manualReady("", "0123456789"), false);
  assert.equal(L.manualReady("VCB", "12345"), false);
  assert.equal(L.manualReady("VCB", "12345x"), false);
  assert.equal(L.manualReady(null, null), false);
});

// ---- requestKey ------------------------------------------------------------------------------------

test("requestKey is stable under key order and sees every field", () => {
  const a = { recipient: { bank: "VCB", account_no: "1" }, amount_band: "lt_1m" };
  const b = { amount_band: "lt_1m", recipient: { account_no: "1", bank: "VCB" } };
  assert.equal(L.requestKey(a), L.requestKey(b));
  assert.notEqual(L.requestKey(a), L.requestKey({ ...a, amount_band: "1m_10m" }));
  assert.notEqual(L.requestKey(a), L.requestKey({ ...a, claimed_role: "police" }));
  assert.equal(L.requestKey({ x: undefined, y: 1 }), L.requestKey({ y: 1 }));
});

// ---- check gate: dedup, single flight, stale answers -----------------------------------------------

test("the gate refuses the same content twice, finished or in flight", () => {
  const gate = L.createCheckGate();
  const first = gate.begin("k1", false);
  assert.notEqual(first, null);
  assert.equal(gate.begin("k1", false), null); // in flight
  assert.equal(gate.isCurrent(first), true);
  assert.notEqual(gate.begin("k2", false), null); // different content runs
  assert.equal(gate.isCurrent(first), false); // and the first answer is now stale
});

test("a forced run (the button) may repeat the same content", () => {
  const gate = L.createCheckGate();
  gate.begin("k1", false);
  assert.notEqual(gate.begin("k1", true), null);
});

test("an input change drops the answer in flight and forgets the key", () => {
  const gate = L.createCheckGate();
  const token = gate.begin("k1", false);
  gate.invalidate();
  assert.equal(gate.isCurrent(token), false); // a stale answer is dropped
  assert.equal(gate.hasKey("k1"), false);
  assert.notEqual(gate.begin("k1", false), null); // typing then reverting checks again
});

test("a failed check is not sent again by a blur, only by a changed input or the button", () => {
  const gate = L.createCheckGate();
  const t1 = gate.begin("k1", false);
  gate.fail(t1);
  // blur / Enter / select on the same content: the dedup still holds
  assert.equal(L.shouldAutoRun("blur", FULL_MANUAL, "k1", gate.lastKey), false);
  assert.equal(gate.begin("k1", false), null);
  // the explicit button forces a retry
  assert.notEqual(gate.begin("k1", true), null);
  // a changed input is a normal new request
  gate.fail(gate.begin("k1", true));
  assert.equal(L.shouldAutoRun("blur", FULL_MANUAL, "k2", gate.lastKey), true);
  const t2 = gate.begin("k2", false);
  gate.fail(t1); // an old failure must not touch the newer state
  assert.equal(gate.hasKey("k2"), true);
  assert.equal(gate.isCurrent(t2), true);
});

test("editing away from a failed content and back is a real change and may be sent", () => {
  const gate = L.createCheckGate();
  gate.fail(gate.begin("k1", false));
  gate.invalidate(); // the page does this on a changed input
  assert.equal(L.shouldAutoRun("blur", FULL_MANUAL, "k1", gate.lastKey), true);
});

test("a dropped link id re-keys the shown answer so it stays bound and is not resent", () => {
  const gate = L.createCheckGate();
  const shown = { key: "with-sid", issuedAt: 0 };
  gate.begin("with-sid", false);
  gate.rekey("without-sid");
  const rebound = { ...shown, key: "without-sid" };
  assert.equal(L.shownResultState(rebound, "without-sid", 1000), "fresh");
  assert.equal(L.shouldAutoRun("blur", FULL_MANUAL, "without-sid", gate.lastKey), false);
  gate.invalidate();
  gate.rekey("x"); // nothing in flight or shown: no key is invented
  assert.equal(gate.lastKey, null);
});

// ---- scanner state machine -------------------------------------------------------------------------

function scanning() {
  const scanner = L.createScanner();
  assert.equal(scanner.start(), true);
  assert.equal(scanner.started(), true);
  return scanner;
}

test("the scanner walks idle -> starting -> scanning -> sending -> done", () => {
  const scanner = L.createScanner();
  assert.equal(scanner.state, "idle");
  scanner.start();
  assert.equal(scanner.state, "starting");
  scanner.started();
  assert.equal(scanner.state, "scanning");
  assert.equal(scanner.detect("raw-1", 0), true);
  assert.equal(scanner.state, "sending");
  assert.equal(scanner.succeeded("raw-1"), true);
  assert.equal(scanner.state, "done");
});

test("illegal transitions are refused", () => {
  const scanner = L.createScanner();
  assert.equal(scanner.started(), false); // idle -> scanning
  assert.equal(scanner.succeeded("x"), false); // idle -> done
  assert.equal(scanner.stop(), false); // idle -> stopped
  scanner.start();
  assert.equal(scanner.start(), false); // already starting
  assert.equal(scanner.detect("x", 0), false); // detections need `scanning`
  assert.equal(scanner.state, "starting");
});

test("at most one request is in flight: a second detection while sending is ignored", () => {
  const scanner = scanning();
  assert.equal(scanner.detect("a", 0), true);
  assert.equal(scanner.detect("b", 1), false);
  assert.equal(scanner.state, "sending");
});

test("detections outside scanning are ignored (stopped, done, error)", () => {
  const stopped = scanning();
  stopped.stop();
  assert.equal(stopped.detect("a", 0), false);
  const done = scanning();
  done.detect("a", 0);
  done.succeeded("a");
  assert.equal(done.detect("b", 0), false);
  const failed = scanning();
  failed.fail();
  assert.equal(failed.state, "error");
  assert.equal(failed.detect("a", 0), false);
});

test("the last successful value is never sent again, even after a restart", () => {
  const scanner = scanning();
  scanner.detect("same", 0);
  scanner.succeeded("same");
  scanner.start();
  scanner.started();
  assert.equal(scanner.detect("same", 10), false);
  assert.equal(scanner.detect("other", 10), true);
});

test("a manual capture has no value to compare and is allowed", () => {
  const scanner = scanning();
  assert.equal(scanner.detect(null, 0), true);
});

test("stop works from starting, scanning and sending", () => {
  const advances = [
    () => {},
    (s) => s.started(),
    (s) => {
      s.started();
      s.detect("a", 0);
    },
  ];
  for (const advance of advances) {
    const scanner = L.createScanner();
    scanner.start();
    advance(scanner);
    assert.equal(scanner.stop(), true);
    assert.equal(scanner.state, "stopped");
  }
});

// ---- cooldown and retry policy ---------------------------------------------------------------------

test("a frame the server could not read cools down for 1.5 s and detections wait", () => {
  const scanner = scanning();
  scanner.detect("a", 1000);
  const decision = scanner.rejected(422, "invalid_qr", null, 1000);
  assert.deepEqual([decision.action, decision.delayMs], ["cooldown", 1500]);
  assert.equal(scanner.state, "scanning");
  assert.equal(scanner.canDetect(2499), false);
  assert.equal(scanner.canDetect(2500), true);
});

test("after five bad frames the scanner stops and suggests upload or typing", () => {
  const scanner = scanning();
  let last;
  for (let i = 0; i < L.MAX_FAILED_DECODES; i += 1) {
    assert.equal(scanner.detect(`v${i}`, i * 10000), true);
    last = scanner.rejected(422, "invalid_qr", null, i * 10000);
  }
  assert.equal(last.action, "fallback");
  assert.equal(scanner.state, "stopped");
  assert.equal(scanner.suggestFallback, true);
  assert.equal(scanner.failedDecodes, 5);
});

test("429 waits for Retry-After and is not counted as a bad frame", () => {
  const scanner = scanning();
  scanner.detect("a", 0);
  const decision = scanner.rejected(429, "rate_limited", 7, 0);
  assert.deepEqual([decision.action, decision.delayMs, decision.countsAsFailure], ["wait", 7000, false]);
  assert.equal(scanner.failedDecodes, 0);
  assert.equal(scanner.canDetect(6999), false);
  assert.equal(scanner.canDetect(7000), true);
});

test("429 without a usable Retry-After waits 3 s", () => {
  assert.equal(L.decodeFailurePolicy(429, "x", 0, null).delayMs, 3000);
  assert.equal(L.decodeFailurePolicy(429, "x", 0, 0).delayMs, 3000);
});

test("any other refusal stops the camera with an error", () => {
  const scanner = scanning();
  scanner.detect("a", 0);
  const decision = scanner.rejected(503, "internal_error", null, 0);
  assert.equal(decision.action, "error");
  assert.equal(scanner.state, "error");
});

test("a new start after stopped or error resets the counters", () => {
  const scanner = scanning();
  scanner.detect("a", 0);
  scanner.rejected(422, "invalid_qr", null, 0);
  scanner.stop();
  scanner.start();
  assert.equal(scanner.failedDecodes, 0);
  assert.equal(scanner.suggestFallback, false);
  assert.equal(scanner.canDetect(0), false); // still `starting`
});

// ---- small pure helpers ----------------------------------------------------------------------------

test("scaleToFit shrinks the long side and never enlarges", () => {
  assert.deepEqual(L.scaleToFit(1280, 720, 640), { width: 640, height: 360 });
  assert.deepEqual(L.scaleToFit(720, 1280, 640), { width: 360, height: 640 });
  assert.deepEqual(L.scaleToFit(300, 200, 640), { width: 300, height: 200 });
  assert.deepEqual(L.scaleToFit(4000, 3000, L.MAX_FRAME_SIDE), { width: 1500, height: 1125 });
  assert.deepEqual(L.scaleToFit(0, 0, 640), { width: 0, height: 0 });
});

test("formatDateVi gives dd/mm/yyyy in Vietnam time", () => {
  assert.equal(L.formatDateVi("2026-11-20T17:30:00Z"), "21/11/2026"); // already the next day in UTC+7
  assert.equal(L.formatDateVi("2026-12-02T03:00:00+00:00"), "02/12/2026");
  assert.equal(L.formatDateVi("not a date"), "");
});

test("safeHttpsUrl lets only https links through", () => {
  assert.equal(L.safeHttpsUrl("https://example.gov.vn/x"), "https://example.gov.vn/x");
  const bad = ["http://example.gov.vn", "javascript:alert(1)", "data:text/html,x", "//evil", "", null, undefined, 5];
  for (const value of bad) {
    assert.equal(L.safeHttpsUrl(value), null, String(value));
  }
});

test("the timing constants match the specification", () => {
  assert.equal(L.RESULT_TTL_MS, 5 * 60 * 1000);
  assert.equal(L.DEBOUNCE_MS, undefined); // no per-keystroke timer any more
  assert.equal(L.COOLDOWN_MS, 1500);
  assert.equal(L.MAX_FAILED_DECODES, 5);
  assert.equal(L.SCAN_INTERVAL_MS, 200);
  assert.equal(L.MAX_DETECT_SIDE, 640);
  assert.equal(L.MAX_FRAME_SIDE, 1500);
});

// ---- camera session: overtaken opens, stale loops, single-flight upload -----------------------------

function fakeStream(name) {
  return { name, stopped: false };
}

test("a current stream is kept and only one stream is ever held", () => {
  const session = L.createCameraSession();
  const token = session.begin();
  assert.equal(session.offer(token, fakeStream("a")), "keep");
  assert.equal(session.offer(token, fakeStream("b")), "stop"); // a second stream for the same attempt
  assert.equal(session.stream.name, "a");
});

test("S1 race: close then reopen while the first prompt is pending leaves exactly one live stream", () => {
  const session = L.createCameraSession();
  const live = [];
  const settle = (token, stream) => {
    if (session.offer(token, stream) === "stop") stream.stopped = true; // the caller stops its tracks
    live.push(stream);
  };

  const first = session.begin(); // open #1, permission prompt up
  const held = session.release(); // user closes: nothing held yet
  assert.equal(held, null);
  const second = session.begin(); // user opens again
  const s1 = fakeStream("one");
  const s2 = fakeStream("two");
  settle(first, s1); // the first prompt resolves late
  settle(second, s2);

  assert.equal(s1.stopped, true); // the overtaken stream is stopped
  assert.equal(s2.stopped, false);
  assert.equal(session.stream, s2);
  assert.equal(live.filter((s) => !s.stopped).length, 1);
});

test("S1 race, other order: the second resolves first, the first then arrives late", () => {
  const session = L.createCameraSession();
  const first = session.begin();
  session.release();
  const second = session.begin();
  const s1 = fakeStream("one");
  const s2 = fakeStream("two");
  assert.equal(session.offer(second, s2), "keep");
  assert.equal(session.offer(first, s1), "stop");
  assert.equal(session.stream, s2);
});

test("a stream that arrives after the camera was closed is refused", () => {
  const session = L.createCameraSession();
  const token = session.begin();
  session.release();
  assert.equal(session.offer(token, fakeStream("late")), "stop");
  assert.equal(session.stream, null);
});

test("release returns the held stream once and makes every older token stale", () => {
  const session = L.createCameraSession();
  const token = session.begin();
  const stream = fakeStream("a");
  session.offer(token, stream);
  assert.equal(session.loopCurrent(token), true);
  assert.equal(session.release(), stream);
  assert.equal(session.release(), null);
  assert.equal(session.isCurrent(token), false);
  assert.equal(session.loopCurrent(token), false);
});

test("an old scan loop is not current after a reopen, even though a stream is held", () => {
  const session = L.createCameraSession();
  const first = session.begin();
  session.offer(first, fakeStream("a"));
  session.release();
  const second = session.begin();
  session.offer(second, fakeStream("b"));
  assert.equal(session.loopCurrent(first), false);
  assert.equal(session.loopCurrent(second), true);
});

test("only one frame upload at a time, and only for the current attempt with a stream", () => {
  const session = L.createCameraSession();
  const token = session.begin();
  assert.equal(session.beginSend(token), false); // no stream yet
  session.offer(token, fakeStream("a"));
  assert.equal(session.beginSend(token), true);
  assert.equal(session.beginSend(token), false); // single flight
  session.endSend(token);
  assert.equal(session.beginSend(token), true);
});

test("a finished old upload cannot free the slot of a newer one", () => {
  const session = L.createCameraSession();
  const first = session.begin();
  session.offer(first, fakeStream("a"));
  assert.equal(session.beginSend(first), true);
  session.release();
  const second = session.begin();
  session.offer(second, fakeStream("b"));
  assert.equal(session.beginSend(second), true);
  session.endSend(first); // the old upload ends late
  assert.equal(session.beginSend(second), false); // the new one is still in flight
  assert.equal(session.beginSend(first), false); // and a stale attempt may not start
});

test("a stale upload result is dropped: the token no longer matches after a close", () => {
  const session = L.createCameraSession();
  const token = session.begin();
  session.offer(token, fakeStream("a"));
  session.beginSend(token);
  session.release();
  assert.equal(session.isCurrent(token), false); // the page checks this after the await
});

// ---- when a check starts by itself (D-116.3) and how long a result stays valid -------------------------

const FULL_MANUAL = { tab: "manual", bank: "VCB", account: "0123456789", amount: "1m_10m", hasQr: false };

test("a keystroke never starts a check, however complete the input is", () => {
  assert.equal(L.shouldAutoRun("keystroke", FULL_MANUAL, "k1", null), false);
  assert.equal(L.shouldAutoRun("input", FULL_MANUAL, "k1", null), false);
  assert.equal(L.shouldAutoRun(undefined, FULL_MANUAL, "k1", null), false);
});

test("leaving a field, Enter, a select change and a decode start a check when complete", () => {
  for (const trigger of ["change", "blur", "enter", "select"]) {
    assert.equal(L.shouldAutoRun(trigger, FULL_MANUAL, "k1", null), true, trigger);
  }
  const scan = { tab: "qr", bank: "", account: "", amount: "lt_1m", hasQr: true };
  assert.equal(L.shouldAutoRun("decode", scan, "k1", null), true);
});

test("an incomplete input waits: no bank, short account, no amount, no decoded QR", () => {
  const cases = [
    { ...FULL_MANUAL, bank: "" },
    { ...FULL_MANUAL, account: "12345" },
    { ...FULL_MANUAL, account: "12ab5678" },
    { ...FULL_MANUAL, amount: "" },
  ];
  for (const fields of cases) assert.equal(L.shouldAutoRun("change", fields, "k1", null), false);
  assert.equal(L.shouldAutoRun("decode", { tab: "qr", amount: "lt_1m", hasQr: false }, "k1", null), false);
});

test("a decoded QR without an amount waits, then runs on the amount select", () => {
  const waiting = { tab: "qr", bank: "", account: "", amount: "", hasQr: true };
  assert.equal(L.shouldAutoRun("decode", waiting, "k1", null), false);
  assert.equal(L.shouldAutoRun("select", { ...waiting, amount: "10m_50m" }, "k1", null), true);
});

test("the same content is not sent again, a changed one is", () => {
  assert.equal(L.shouldAutoRun("change", FULL_MANUAL, "k1", "k1"), false);
  assert.equal(L.shouldAutoRun("blur", FULL_MANUAL, "k2", "k1"), true);
});

test("a manual form ignores a stale decoded QR and the other way round", () => {
  assert.equal(L.inputComplete({ ...FULL_MANUAL, hasQr: true, account: "" }), false);
  assert.equal(L.inputComplete({ tab: "qr", bank: "VCB", account: "0123456789", amount: "lt_1m", hasQr: false }), false);
  assert.equal(L.inputComplete(null), false);
});

test("a result is fresh for under five minutes and stale from then on", () => {
  const issued = 1_000_000;
  assert.equal(L.resultIsFresh(issued, issued), true);
  assert.equal(L.resultIsFresh(issued, issued + L.RESULT_TTL_MS - 1), true);
  assert.equal(L.resultIsFresh(issued, issued + L.RESULT_TTL_MS), false);
  assert.equal(L.resultIsFresh(issued, issued - 1), false); // a clock that went back is not trusted
});

test("a shown result is bound to its request: changed input invalidates, age expires it", () => {
  const shown = { key: "k1", issuedAt: 0 };
  assert.equal(L.shownResultState(null, "k1", 0), "none");
  assert.equal(L.shownResultState(shown, "k1", 1000), "fresh");
  assert.equal(L.shownResultState(shown, "k2", 1000), "changed");
  assert.equal(L.shownResultState(shown, null, 1000), "changed"); // input no longer buildable
  assert.equal(L.shownResultState(shown, "k1", L.RESULT_TTL_MS), "stale");
  assert.equal(L.shownResultState(shown, "k2", L.RESULT_TTL_MS + 1), "changed"); // a change wins
});

test("the gate exposes the last key so the page can compare without a second copy", () => {
  const gate = L.createCheckGate();
  assert.equal(gate.lastKey, null);
  gate.begin("k1", false);
  assert.equal(gate.lastKey, "k1");
  gate.invalidate();
  assert.equal(gate.lastKey, null);
});

// ---- a stale answer is checked again by the next ordinary action, never by the idle timer ----------

test("stale + focus, visible, Enter, blur, change or select re-checks", () => {
  for (const trigger of ["focus", "visible", "enter", "blur", "change", "select"]) {
    assert.equal(L.shouldRecheck("stale", trigger, FULL_MANUAL), true, trigger);
  }
});

test("stale + the idle timer or a keystroke sends nothing", () => {
  assert.equal(L.shouldRecheck("stale", "timer", FULL_MANUAL), false);
  assert.equal(L.shouldRecheck("stale", "keystroke", FULL_MANUAL), false);
  assert.equal(L.shouldRecheck("stale", undefined, FULL_MANUAL), false);
});

test("a fresh, changed or missing answer is not re-checked (the normal path decides)", () => {
  for (const state of ["fresh", "changed", "none"]) {
    assert.equal(L.shouldRecheck(state, "focus", FULL_MANUAL), false, state);
  }
});

test("a stale answer with an incomplete input sends nothing", () => {
  assert.equal(L.shouldRecheck("stale", "focus", { ...FULL_MANUAL, amount: "" }), false);
  assert.equal(L.shouldRecheck("stale", "enter", { ...FULL_MANUAL, account: "12" }), false);
  assert.equal(L.shouldRecheck("stale", "focus", { tab: "qr", amount: "lt_1m", hasQr: false }), false);
});

test("a stale scan re-checks when the decoded QR and the amount are still there", () => {
  const scan = { tab: "qr", bank: "", account: "", amount: "lt_1m", hasQr: true };
  assert.equal(L.shouldRecheck("stale", "visible", scan), true);
});
