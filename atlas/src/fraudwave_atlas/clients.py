"""Calls to the running SafeTransfer and Guardians services (blocking: call from a thread).

A failure is reported as a failure. Nothing here ever turns an error or a timeout into a verdict.
"""

import json
import logging
import urllib.error
import urllib.request
from dataclasses import dataclass

log = logging.getLogger("atlas.clients")
SANDBOX_HEADER = "X-FraudWave-Sandbox"  # this check is a what-if: do not mirror it into the graph
LEAD_HEADER = "X-Network-Lead"  # "off" asks SafeTransfer to decide without the graph


class ServiceError(RuntimeError):
    """The service could not be reached or did not answer 2xx."""


@dataclass(frozen=True)
class Service:
    url: str = ""
    key: str = ""
    timeout: float = 8.0

    @property
    def configured(self) -> bool:
        return self.url.startswith(("http://", "https://"))

    def post(self, path: str, payload: dict, headers: dict[str, str] | None = None) -> dict:
        if not self.configured:
            raise ServiceError("not configured")
        head = {"Content-Type": "application/json", **(headers or {})}
        if self.key:
            head["X-API-Key"] = self.key
        request = urllib.request.Request(
            self.url.rstrip("/") + path, data=json.dumps(payload).encode(), headers=head, method="POST"
        )
        try:
            # the URL comes from our own environment, never from a request
            with urllib.request.urlopen(request, timeout=self.timeout) as response:  # noqa: S310
                return json.load(response)
        except urllib.error.HTTPError as exc:
            raise ServiceError(f"HTTP {exc.code}") from exc
        except (OSError, ValueError) as exc:
            raise ServiceError(type(exc).__name__) from exc


def screen_message(guardians: Service, text: str, case_id: str) -> dict:
    """Guardians `/v1/screen` for a Case Lab message, in the synthetic (demo) data scope."""
    body = {
        "guild_hash": "g_caselab",
        "channel_hash": "c_caselab",
        "message": {"text": text},
        "sender": {"sender_hash": "s_caselab"},
        "mode": "demo",
    }
    return guardians.post("/v1/screen", body, {SANDBOX_HEADER: case_id})


def transfer_check(
    st: Service, bank: str, number: str, claim: str | None, case_id: str, network: bool, demo: bool = True
) -> dict:
    """One real `/v1/transfer-risk` call, with or without the graph behind it."""
    recipient = {"bank": bank, "account_no": number}
    body: dict = {"recipient": recipient, "amount_band": "1m_10m", "mode": "demo" if demo else "live"}
    if claim:
        body["claim_context"] = {"claimed_org_raw": claim, "source": "user_declared"}
    headers = {SANDBOX_HEADER: case_id}
    if not network:
        headers[LEAD_HEADER] = "off"
    return st.post("/v1/transfer-risk", body, headers)
