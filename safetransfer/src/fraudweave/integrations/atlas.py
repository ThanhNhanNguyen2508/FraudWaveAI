"""FraudWave Atlas (fraud knowledge graph): ask it for a lead, and mirror signals to it.

Off unless `FW_ATLAS_URL` is set. Two independent directions:

- `AtlasNetwork.lead()` asks whether a payee is closely linked to verified evidence. The answer is
  a boolean that the policy may turn into AMBER and nothing else. Any failure is "no lead", which
  leaves the verdict exactly what it would be without Atlas (never an upgrade to green).
- The `*_event` builders mirror what the API already returns into the graph, fire-and-forget on one
  daemon thread with a bounded queue: a slow or dead Atlas can never delay, fail or change a check.

Sent: recipient_key, masked account, verdict, reason codes, registry org name, guild hash, keyed
phone hash, link host, amount band and, with `FW_ATLAS_SCRIPT_SIG=1`, a keyed MinHash of the
message (not reversible to text). Never: raw account or phone number, message text, memo, QR
payload, exact amount or any Discord ID. Checks marked with the sandbox header (Atlas Case Lab
what-ifs) are not mirrored.
"""

import hashlib
import hmac
import json
import logging
import queue
import re
import threading
import urllib.request
import uuid
from typing import Any
from urllib.parse import quote, urlencode, urlsplit

from fraudweave.common import scam_dna
from fraudweave.config import NetworkSettings

log = logging.getLogger("fraudweave.atlas")
SANDBOX_HEADER = "x-fraudwave-sandbox"
LEAD_HEADER = "x-network-lead"
_CASE_ID = re.compile(r"[A-Za-z0-9_-]{1,64}")
_queue: "queue.Queue[tuple[NetworkSettings, dict[str, Any]]]" = queue.Queue(maxsize=500)
_lock = threading.Lock()
_worker: threading.Thread | None = None


def _request(
    network: NetworkSettings, path: str, payload: dict | None = None
) -> urllib.request.Request:
    headers = {"Content-Type": "application/json"}
    if network.key:
        headers["X-API-Key"] = network.key
    data = None if payload is None else json.dumps(payload).encode()
    return urllib.request.Request(network.url + path, data=data, headers=headers)


class AtlasNetwork:
    """The graph lead for one payee."""

    def __init__(self, network: NetworkSettings) -> None:
        self._network = network

    def lead(self, recipient_key: str, *, mode: str, case: str | None = None) -> bool:
        params = {"mode": mode}
        if case and _CASE_ID.fullmatch(case):
            params["case"] = case
        path = f"/api/watch/{quote(recipient_key, safe='')}?{urlencode(params)}"
        try:
            # the URL comes from our own environment, never from a request
            with urllib.request.urlopen(  # noqa: S310
                _request(self._network, path), timeout=self._network.timeout_ms / 1000
            ) as response:
                return json.load(response).get("lead") is True
        except Exception as error:  # noqa: BLE001  (the graph must never break a check)
            log.warning("atlas lead unavailable: %s", type(error).__name__)
            return False


# --- mirroring ---------------------------------------------------------------------------------


def _run() -> None:
    while True:
        network, event = _queue.get()
        try:
            urllib.request.urlopen(  # noqa: S310
                _request(network, "/api/ingest", event), timeout=2
            ).close()
        except Exception as error:  # noqa: BLE001  (never let the mirror affect the API)
            log.debug("atlas mirror failed: %s", type(error).__name__)


def send(network: NetworkSettings, event: dict[str, Any] | None) -> None:
    """Queue one event; does nothing when Atlas is not configured, drops when the queue is full."""
    global _worker
    if not network.url or event is None:
        return
    with _lock:
        if _worker is None or not _worker.is_alive():
            _worker = threading.Thread(target=_run, name="atlas-mirror", daemon=True)
            _worker.start()
    try:
        _queue.put_nowait((network, event))
    except queue.Full:
        log.debug("atlas mirror queue full, event dropped")


def _account(bank_short: str, masked: str, key: str) -> dict[str, str]:
    return {"type": "account", "key": key, "display": masked, "bank": bank_short}


def _phone(value: str, hmac_key: bytes) -> dict[str, str] | None:
    """Keyed hash and mask: a phone number never leaves this process in the clear."""
    digits = re.sub(r"\D", "", value)
    if digits.startswith("84") and len(digits) == 11:
        digits = "0" + digits[2:]
    if len(digits) < 8:
        return None
    digest = hmac.new(hmac_key, f"phone:{digits}".encode(), hashlib.sha256).hexdigest()[:32]
    masked = digits[:2] + "*" * (len(digits) - 4) + digits[-2:]
    return {"type": "phone", "key": f"ph_{digest}", "display": masked}


def _link(value: str) -> dict[str, str] | None:
    """Host (and channel path for links); the query string and fragment are dropped."""
    text = value.strip().replace("[.]", ".")
    parts = urlsplit(text if "://" in text else f"//{text}")
    host = (parts.hostname or "").removeprefix("www.")
    if not host:
        return None
    channel = parts.path.strip("/").split("/")[0]
    if channel and not re.search(r"\d{8}", channel):
        return {"type": "url", "key": f"{host}/{channel}", "display": f"{host}/{channel}"}
    return {"type": "domain", "key": host, "display": host}


def _event(kind: str, source: str, indicators: list[dict], **fields: Any) -> dict[str, Any] | None:
    if not indicators:
        return None
    event = {"event_id": f"fw.{uuid.uuid4().hex}", "kind": kind, "source": source}
    event["indicators"] = indicators
    event.update({k: v for k, v in fields.items() if v is not None})
    return event


def _synthetic_account(recipient: Any) -> bool:
    """True for the synthetic range, so demo accounts can never pass as real data in the graph."""
    from fraudweave.evidence.ingestion import _recipient_is_synthetic

    return _recipient_is_synthetic(recipient)


def transfer_event(body: Any, result: Any) -> dict[str, Any] | None:
    """`POST /v1/transfer-risk`: what the response already told the client."""
    payee = result.recipient
    claim = body.claim_context
    org = result.official_alternative.org_name if result.official_alternative else None
    summary = result.evidence_summary
    codes = [*result.reason_codes, *(c.code for c in result.contradictions)]
    return _event(
        "transfer_check",
        "safetransfer",
        [_account(payee.bank_short, payee.account_masked, payee.recipient_key)],
        join_key=body.screening_id,
        claimed_org=org,
        claimed_role=claim.claimed_role if claim else None,
        group=claim.guild_hash if claim else None,
        verdict=result.verdict,
        amount_band=body.amount_band,
        reason_codes=codes,
        scam_type=summary.scam_types[0] if summary and summary.scam_types else None,
        is_synthetic=bool(result.demo_data_used or body.mode == "demo")
        or _synthetic_account(body.recipient),
    )


def evidence_event(body: Any, response: Any, hmac_key: bytes) -> dict[str, Any] | None:
    """`POST /v1/evidence` for an account: the status the server decided picks the kind."""
    from fraudweave.safetransfer.service import normalize_recipient

    recipient = body.indicator_input.recipient
    if recipient is None:
        return None
    payee = normalize_recipient(recipient, hmac_key)
    fields: dict[str, Any] = {
        "scam_type": body.scam_type,
        # the server's own origin rule (D-088): a 999000 account is synthetic whoever confirms it
        "is_synthetic": body.source == "simulation" or _synthetic_account(recipient),
    }
    if response.status == "unverified":
        kind, source = "user_report", "discord_mod"
    elif response.status in ("verified", "simulation"):
        if body.source == "public_warning" and body.source_url:
            kind, source = "public_warning", "authority"
            fields["source_url"] = body.source_url
            fields["authority"] = urlsplit(body.source_url).hostname
        else:
            kind, source = "mod_confirm", "discord_mod"
    else:
        return None
    account = _account(payee.bank_short, payee.account_masked, payee.recipient_key)
    return _event(kind, source, [account], **fields)


def screening_event(
    body: Any, result: Any, hmac_key: bytes, *, demo: bool, script: bool = False
) -> dict[str, Any] | None:
    """Guardians `POST /v1/screen`; tier 0 is never mirrored."""
    if result.tier < 1:
        return None
    indicators = []
    for item in result.indicators:
        if item.type == "account":
            bank, _, masked = item.display.rpartition(" ")
            indicators.append(_account(bank, masked, item.key))
        elif item.type == "phone":
            indicators.append(_phone(item.key, hmac_key))
        else:
            indicators.append(_link(item.key))
    context = result.claim_context
    return _event(
        "screening",
        "guardians",
        [i for i in indicators if i],
        join_key=result.screening_id,
        claimed_org=context.claimed_org_id if context else None,
        claimed_role=context.claimed_role if context else None,
        group=body.guild_hash,
        tier=result.tier,
        reason_codes=[c.code for c in result.contradictions],
        scam_type=result.scam_type,
        script_sig=scam_dna.signature(body.message.text, hmac_key) if script else None,
        is_synthetic=demo,
    )


def transfer_checked(network: NetworkSettings, body: Any, result: Any, headers: Any) -> None:
    if network.url and SANDBOX_HEADER not in headers:
        _mirror(network, transfer_event, body, result)


def evidence_recorded(network: NetworkSettings, body: Any, response: Any, hmac_key: bytes) -> None:
    if network.url:
        _mirror(network, evidence_event, body, response, hmac_key)


def screened(
    network: NetworkSettings, body: Any, result: Any, hmac_key: bytes, headers: Any, *, demo: bool
) -> None:
    if network.url and SANDBOX_HEADER not in headers:
        _mirror(
            network,
            screening_event,
            body,
            result,
            hmac_key,
            demo=demo,
            script=network.script_sig,
        )


def _mirror(network: NetworkSettings, build: Any, *args: Any, **kwargs: Any) -> None:
    try:
        send(network, build(*args, **kwargs))
    except Exception as error:  # noqa: BLE001  (building the mirror must never fail a request)
        log.warning("atlas event not built: %s", type(error).__name__)
