"""POST /v1/qr/decode through REAL worker processes, over HTTP (T-12, D-054).

Slow (each test starts workers), so only the behaviour a stand-in cannot prove lives here:
a valid image end to end, an adversarial image cut off at the time budget with the next request
still served, and `transfer-risk` staying fast while both decode workers are busy.
"""

import asyncio
import time
from collections.abc import Callable
from typing import Any

import httpx2
import psutil
import pytest
from fastapi.testclient import TestClient

from fraudweave.api.main import create_app
from fraudweave.api.qr_decoder import ProcessQrDecoder
from fraudweave.api.rate_limit import RateLimiter
from fraudweave.common.contracts import NormalizedRecipient, TransferRiskResponse
from fraudweave.common.vietqr.encode import encode_vietqr
from fraudweave.config import Settings
from fraudweave.safetransfer.policy import POLICY_VERSION

KEY = "test-only-web-key-0123456789"
OTHER_KEY = "test-only-simulator-key-9876543210"
PAYLOAD = encode_vietqr("970436", "9990000000001")
QrImage = Callable[..., bytes]


def _settings() -> Settings:
    return Settings(
        database_url="postgresql://u:p@localhost:1/none",
        hmac_key=b"x" * 40,
        api_keys={"web": KEY, "simulator": OTHER_KEY},
    )


def _children() -> set[int]:
    return {child.pid for child in psutil.Process().children(recursive=True)}


@pytest.fixture(autouse=True)
def no_workers_left_behind() -> Any:
    before = _children()
    yield
    deadline = time.monotonic() + 3
    while _children() - before and time.monotonic() < deadline:
        time.sleep(0.1)
    assert not _children() - before, "a decode worker process outlived its test"


def test_a_valid_image_is_decoded_end_to_end_by_a_worker_process(qr_image: QrImage) -> None:
    app = create_app(settings=_settings(), qr_decoder=ProcessQrDecoder())
    with TestClient(app) as client:  # one event loop, so the worker is reused
        response = client.post(
            "/v1/qr/decode",
            files={"image": ("qr.png", qr_image(PAYLOAD), "image/png")},
            headers={"X-API-Key": KEY},
        )

    assert response.status_code == 200
    assert response.json()["vietqr_payload"] == PAYLOAD
    assert response.json()["recipient"]["bank_short"] == "VCB"


def test_an_adversarial_image_is_cut_off_and_the_next_request_is_served(
    qr_image: QrImage, adversarial_png: bytes
) -> None:
    decoder = ProcessQrDecoder(run_timeout=2.5)
    app = create_app(settings=_settings(), qr_decoder=decoder, qr_rate_limiter=RateLimiter(10))
    headers = {"X-API-Key": KEY}
    with TestClient(app) as client:
        started = time.monotonic()
        slow = client.post(
            "/v1/qr/decode",
            files={"image": ("bomb.png", adversarial_png, "image/png")},
            headers=headers,
        )
        elapsed = time.monotonic() - started
        after = client.post(
            "/v1/qr/decode",
            files={"image": ("qr.png", qr_image(PAYLOAD), "image/png")},
            headers=headers,
        )

    assert slow.status_code == 503  # a timeout is not a verdict on the image
    assert slow.json()["error"]["code"] == "engine_unavailable"
    assert "in time" in slow.json()["error"]["message"]
    assert elapsed < 4.5, f"the request took {elapsed:.1f}s for a 2.5 s budget"
    assert after.status_code == 200
    assert after.json()["vietqr_payload"] == PAYLOAD


class _FastService:
    def assess(self, request: Any, request_id: str) -> TransferRiskResponse:
        return TransferRiskResponse(
            verdict="grey",
            recommended_action="verify_by_call",
            recipient=NormalizedRecipient(
                bank_bin="970436",
                bank_short="VCB",
                account_masked="*********0001",
                recipient_key="rk_" + "0" * 32,
                kind="account",
                source="manual",
            ),
            reason_codes=["no_data"],
            policy_version=POLICY_VERSION,
            latency_ms=1,
        )


def test_transfer_risk_stays_fast_while_both_decode_workers_are_busy(
    adversarial_png: bytes,
) -> None:
    app = create_app(
        settings=_settings(),
        service=_FastService(),  # type: ignore[arg-type]
        qr_decoder=ProcessQrDecoder(workers=2, run_timeout=4),
        qr_rate_limiter=RateLimiter(10),
        rate_limiter=RateLimiter(1000),
    )
    body = {"recipient": {"bank": "VCB", "account_no": "9990000000001"}, "amount_band": "1m_10m"}

    async def main() -> tuple[list[int], list[float]]:
        transport = httpx2.ASGITransport(app=app)
        async with httpx2.AsyncClient(transport=transport, base_url="http://test") as http:
            decodes = [
                asyncio.create_task(
                    http.post(
                        "/v1/qr/decode",
                        files={"image": ("bomb.png", adversarial_png, "image/png")},
                        headers={"X-API-Key": key},
                    )
                )
                for key in (KEY, OTHER_KEY)  # one decode per client: two clients fill 2 workers
            ]
            await asyncio.sleep(2.0)  # past the ~1 s worker start: both are decoding the bomb
            latencies = []
            for _ in range(20):
                started = time.perf_counter()
                reply = await http.post("/v1/transfer-risk", json=body, headers={"X-API-Key": KEY})
                latencies.append(time.perf_counter() - started)
                assert reply.status_code == 200
            # The measurements above only mean something if the decodes were still running.
            assert not any(task.done() for task in decodes), "the decodes ended before the check"
            statuses = [r.status_code for r in await asyncio.gather(*decodes)]
            return statuses, latencies

    statuses, latencies = asyncio.run(main())

    assert statuses == [503, 503]  # both adversarial decodes ended at the time budget
    assert max(latencies) < 0.5, f"transfer-risk slowed to {max(latencies):.2f}s while decoding"
