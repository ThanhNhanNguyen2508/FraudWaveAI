/* SafeTransfer Check: the page's pure logic (T-42). No DOM, no network, no timers: app.js wires it up
 * and `tests/js/web_logic.test.mjs` tests it with `node --test`. Loaded before app.js; exported as
 * `module.exports` under Node and as `window.FWLogic` in the browser.
 */
(function (root, factory) {
  "use strict";
  const api = factory();
  if (typeof module === "object" && module.exports) module.exports = api;
  else root.FWLogic = api;
})(typeof self !== "undefined" ? self : this, function () {
  "use strict";

  const RESULT_TTL_MS = 5 * 60 * 1000; // a shown answer older than this must be checked again
  const FRESHNESS_POLL_MS = 15000; // how often the page looks at the age of the shown answer
  const COOLDOWN_MS = 1500; // after a frame the server could not read as VietQR
  const MAX_FAILED_DECODES = 5; // then suggest upload or typing instead
  const SCAN_INTERVAL_MS = 200; // at most one detection attempt per interval
  const MAX_DETECT_SIDE = 640; // the frame handed to the in-browser detector
  const MAX_FRAME_SIDE = 1500; // the one frame sent to the server
  const DEFAULT_RETRY_AFTER_S = 3;

  const ACCOUNT_RE = /^[0-9]{6,19}$/;

  // Same rule as the server (`normalize_account_number`): drop whitespace, "." and "-", then 6-19
  // ASCII digits. Returns the digits, or "" when the text is not (yet) an account number.
  function normalizeAccount(text) {
    const cleaned = String(text === null || text === undefined ? "" : text).replace(/[\s.-]/g, "");
    return ACCOUNT_RE.test(cleaned) ? cleaned : "";
  }

  function manualReady(bank, account) {
    return Boolean(bank) && normalizeAccount(account) !== "";
  }

  // Is everything a check needs present? `fields`: { tab, bank, account, amount, hasQr }.
  // Manual entry needs bank + a well-formed account + an amount; a scan or upload needs the decoded
  // recipient + an amount.
  function inputComplete(fields) {
    if (!fields || !fields.amount) return false;
    return fields.tab === "qr" ? Boolean(fields.hasQr) : manualReady(fields.bank, fields.account);
  }

  // Triggers that mean "the user finished an input": leaving a text field ("change", "blur"), Enter
  // ("enter"), choosing in a select ("select"), a successful QR decode ("decode"). A keystroke
  // ("keystroke", or anything unknown) never starts a check.
  const COMPLETION_TRIGGERS = ["change", "blur", "enter", "select", "decode"];

  // Should the page start a check by itself? Only on a completion trigger, with a complete input,
  // and never for content already shown or in flight (`lastKey`).
  function shouldAutoRun(trigger, fields, key, lastKey) {
    if (!COMPLETION_TRIGGERS.includes(trigger)) return false;
    if (!inputComplete(fields)) return false;
    return key !== lastKey;
  }

  // A shown answer is bound to the request that produced it (`shown`: { key, issuedAt }) and expires.
  function resultIsFresh(issuedAt, now) {
    const age = now - issuedAt;
    return age >= 0 && age < RESULT_TTL_MS;
  }

  // Ordinary user actions that may bring a stale answer back to life. The idle timer is not one:
  // a check nobody asked for would only spend quota.
  const RECHECK_TRIGGERS = ["focus", "visible", ...COMPLETION_TRIGGERS];

  // Should a stale answer be replaced by a new check now? Only after a user action, only while the
  // same input is still complete. `shownState` comes from shownResultState (or "stale" when the
  // note of a stale answer is on screen). A changed or incomplete input takes the normal path.
  function shouldRecheck(shownState, trigger, fields) {
    if (shownState !== "stale") return false;
    return RECHECK_TRIGGERS.includes(trigger) && inputComplete(fields);
  }

  // "none": nothing shown; "changed": the input is no longer the one that was checked;
  // "stale": same input but too old; "fresh": still good.
  function shownResultState(shown, currentKey, now) {
    if (!shown) return "none";
    if (shown.key !== currentKey) return "changed";
    return resultIsFresh(shown.issuedAt, now) ? "fresh" : "stale";
  }

  // JSON with object keys sorted at every level: equal content gives an equal key.
  function stableStringify(value) {
    if (Array.isArray(value)) return `[${value.map(stableStringify).join(",")}]`;
    if (value !== null && typeof value === "object") {
      const parts = Object.keys(value)
        .filter((key) => value[key] !== undefined)
        .sort()
        .map((key) => `${JSON.stringify(key)}:${stableStringify(value[key])}`);
      return `{${parts.join(",")}}`;
    }
    return JSON.stringify(value === undefined ? null : value);
  }

  function requestKey(body) {
    return stableStringify(body);
  }

  // Dedup and stale-answer guard for checks. `begin` returns a token, or null when the same
  // content is already shown or in flight; every later `isCurrent(token)` says whether the answer
  // still matches the input. Any input change calls `invalidate`, which also forgets the key (the
  // shown answer is removed), so typing and reverting runs a new check.
  function createCheckGate() {
    let seq = 0;
    let lastKey = null;
    return {
      begin(key, force) {
        if (!force && key === lastKey) return null;
        seq += 1;
        lastKey = key;
        return seq;
      },
      invalidate() {
        seq += 1;
        lastKey = null;
      },
      isCurrent(token) {
        return token === seq;
      },
      // A failed check keeps its key as "last attempted": only a changed input or the explicit
      // button (force) sends it again, so a blur after the error card never retries by itself.
      fail(token) {
        return token === seq;
      },
      // The server rejected the link id, so the answer now rests on a body without it: the answer
      // on screen and the dedup key follow that body and nothing is sent again.
      rekey(newKey) {
        if (lastKey !== null) lastKey = newKey;
      },
      hasKey(key) {
        return key === lastKey;
      },
      get lastKey() {
        return lastKey;
      },
    };
  }

  // Camera scanner state machine: idle -> starting -> scanning -> sending -> done | error | stopped.
  // At most one `sending` at a time, a detection outside `scanning` (or during a cooldown) is
  // ignored, and a value that already succeeded is never sent again.
  const TRANSITIONS = {
    idle: ["starting"],
    starting: ["scanning", "error", "stopped"],
    scanning: ["sending", "error", "stopped"],
    sending: ["done", "scanning", "error", "stopped"],
    done: ["starting"],
    error: ["starting"],
    stopped: ["starting"],
  };

  function createScanner() {
    let state = "idle";
    let lastSuccess = null;
    let cooldownUntil = 0;
    let failedDecodes = 0;
    let suggestFallback = false;

    function move(next) {
      if (!TRANSITIONS[state].includes(next)) return false;
      state = next;
      return true;
    }

    function canDetect(now) {
      return state === "scanning" && now >= cooldownUntil;
    }

    return {
      get state() {
        return state;
      },
      get failedDecodes() {
        return failedDecodes;
      },
      get suggestFallback() {
        return suggestFallback;
      },
      start() {
        if (!move("starting")) return false;
        failedDecodes = 0;
        suggestFallback = false;
        cooldownUntil = 0;
        return true;
      },
      started() {
        return move("scanning");
      },
      canDetect,
      // `rawValue` is what the detector read; null for a manual "capture the current frame".
      detect(rawValue, now) {
        if (!canDetect(now)) return false;
        if (rawValue !== null && rawValue !== undefined && rawValue === lastSuccess) return false;
        return move("sending");
      },
      succeeded(rawValue) {
        if (!move("done")) return false;
        lastSuccess = rawValue === undefined ? null : rawValue;
        return true;
      },
      // The server answered but could not use the frame. Returns the policy decision.
      rejected(status, code, retryAfterSeconds, now) {
        const decision = decodeFailurePolicy(status, code, failedDecodes, retryAfterSeconds);
        if (decision.countsAsFailure) failedDecodes += 1;
        if (decision.action === "cooldown" || decision.action === "wait") {
          if (!move("scanning")) return decision;
          cooldownUntil = now + decision.delayMs;
        } else {
          suggestFallback = decision.action === "fallback";
          move(decision.action === "fallback" ? "stopped" : "error");
        }
        return decision;
      },
      fail() {
        return move("error");
      },
      stop() {
        return move("stopped");
      },
      reset() {
        state = "idle";
        lastSuccess = null;
        cooldownUntil = 0;
        failedDecodes = 0;
        suggestFallback = false;
      },
    };
  }

  // Bookkeeping of one camera session, so an open that is overtaken (closed, or closed and opened
  // again while the permission prompt was still up) can never leave a stream running.
  // - every open takes a token (`begin`); `cancel` (any close) makes all older tokens stale;
  // - a stream that arrives is `offer`ed: "keep" only for the current token and only if no other
  //   stream is held, else "stop" (the caller stops its tracks);
  // - a scan loop and a frame upload carry the token and drop out when it is stale;
  // - at most one frame upload at a time.
  function createCameraSession() {
    let attempt = 0;
    let stream = null;
    let sendingToken = null;
    return {
      get token() {
        return attempt;
      },
      get stream() {
        return stream;
      },
      begin() {
        attempt += 1;
        return attempt;
      },
      isCurrent(token) {
        return token === attempt;
      },
      offer(token, candidate) {
        if (token !== attempt || stream !== null) return "stop";
        stream = candidate;
        return "keep";
      },
      loopCurrent(token) {
        return token === attempt && stream !== null;
      },
      beginSend(token) {
        if (token !== attempt || stream === null || sendingToken !== null) return false;
        sendingToken = token;
        return true;
      },
      endSend(token) {
        if (sendingToken === token) sendingToken = null;
      },
      // Closes the session: older tokens become stale; returns the held stream (or null) to stop.
      release() {
        attempt += 1;
        sendingToken = null;
        const held = stream;
        stream = null;
        return held;
      },
    };
  }

  // What to do after /web/api/qr refused a camera frame.
  // - 429: wait for Retry-After, not counted as a bad frame.
  // - 422 invalid_qr: cool down 1.5 s, and after 5 bad frames suggest upload or typing.
  // - anything else: stop (the camera is closed and the page says so).
  function decodeFailurePolicy(status, code, failedSoFar, retryAfterSeconds) {
    if (status === 429) {
      const seconds = Number(retryAfterSeconds) > 0 ? Number(retryAfterSeconds) : DEFAULT_RETRY_AFTER_S;
      return { action: "wait", delayMs: seconds * 1000, countsAsFailure: false };
    }
    if (status === 422 && code === "invalid_qr") {
      if (failedSoFar + 1 >= MAX_FAILED_DECODES) {
        return { action: "fallback", delayMs: 0, countsAsFailure: true };
      }
      return { action: "cooldown", delayMs: COOLDOWN_MS, countsAsFailure: true };
    }
    return { action: "error", delayMs: 0, countsAsFailure: false };
  }

  // Shrink (never enlarge) so the longer side is at most `maxSide`; whole pixels.
  function scaleToFit(width, height, maxSide) {
    const longest = Math.max(width, height);
    if (!(longest > 0)) return { width: 0, height: 0 };
    if (longest <= maxSide) return { width, height };
    const ratio = maxSide / longest;
    return { width: Math.max(1, Math.round(width * ratio)), height: Math.max(1, Math.round(height * ratio)) };
  }

  // dd/mm/yyyy in Vietnam time (UTC+7, no daylight saving) from an ISO date-time; "" if unreadable.
  function formatDateVi(iso) {
    const time = Date.parse(iso);
    if (Number.isNaN(time)) return "";
    const local = new Date(time + 7 * 3600 * 1000);
    const two = (n) => String(n).padStart(2, "0");
    return `${two(local.getUTCDate())}/${two(local.getUTCMonth() + 1)}/${local.getUTCFullYear()}`;
  }

  // A link is shown only when it is https (never javascript:, data: or plain http).
  function safeHttpsUrl(url) {
    return typeof url === "string" && url.startsWith("https://") ? url : null;
  }

  return {
    RESULT_TTL_MS,
    FRESHNESS_POLL_MS,
    COOLDOWN_MS,
    MAX_FAILED_DECODES,
    SCAN_INTERVAL_MS,
    MAX_DETECT_SIDE,
    MAX_FRAME_SIDE,
    normalizeAccount,
    manualReady,
    inputComplete,
    shouldAutoRun,
    resultIsFresh,
    shownResultState,
    shouldRecheck,
    requestKey,
    createCheckGate,
    createScanner,
    createCameraSession,
    decodeFailurePolicy,
    scaleToFit,
    formatDateVi,
    safeHttpsUrl,
  };
});
