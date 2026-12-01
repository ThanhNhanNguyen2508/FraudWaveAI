"""POST /v1/qr/decode: resource exhaustion and failure classification (T-12, D-054).

Stand-in decoders and raw ASGI calls are used where the HTTP test client cannot express the
attack (a body longer than its Content-Length, a client that vanishes mid-upload).
"""

import asyncio
import json
import logging
from collections.abc import Callable
from typing import Any

import pytest
import starlette.formparsers as formparsers
from fastapi import FastAPI
from fastapi.testclient import TestClient

from fraudweave.api.main import create_app
from fraudweave.api.qr_decoder import (
    QrDecoderOverloaded,
    QrDecoderUnavailable,
    QrDecodeTimeout,
)
from fraudweave.api.routers.qr import MAX_REQUEST_BYTES
from fraudweave.common.vietqr.decode_image import MAX_UPLOAD_BYTES, InvalidImageError
from fraudweave.common.vietqr.encode import encode_vietqr
from fraudweave.config import Settings

KEY = "test-only-web-key-0123456789"
ACCOUNT = "9990000000001"
PAYLOAD = encode_vietqr("970436", ACCOUNT)
QrImage = Callable[..., bytes]
BOUNDARY = "testboundary"
MULTIPART = f"multipart/form-data; boundary={BOUNDARY}"
# The start of a valid upload: the boundary line plus the headers of the `image` file part.
_PART_START = (
    f"--{BOUNDARY}\r\n"
    'Content-Disposition: form-data; name="image"; filename="a.png"\r\n'
    "Content-Type: image/png\r\n\r\n"
).encode()


def _settings() -> Settings:
    return Settings(
        database_url="postgresql://u:p@localhost:1/none",
        hmac_key=b"x" * 40,
        api_keys={"web": KEY},
    )


class _Failing:
    def __init__(self, error: Exception) -> None:
        self.error = error
        self.calls = 0

    async def decode(self, data: bytes) -> str:
        self.calls += 1
        raise self.error


def _post(app: FastAPI, image: bytes):
    return TestClient(app).post(
        "/v1/qr/decode",
        files={"image": ("qr.png", image, "image/png")},
        headers={"X-API-Key": KEY},
    )


# --- image problems and infrastructure problems are different answers ----------------------


def test_a_bad_image_is_422_invalid_qr(qr_image: QrImage) -> None:
    error = InvalidImageError("No readable QR code was found in the image")
    app = create_app(settings=_settings(), qr_decoder=_Failing(error))

    response = _post(app, qr_image(PAYLOAD))

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_qr"
    assert "No readable" in response.json()["error"]["message"]


def test_a_decode_timeout_is_503_not_a_verdict_on_the_image(qr_image: QrImage) -> None:
    # A timeout does not prove the image is bad (CPU contention, a heavy honest photo), so the
    # client must not show "invalid QR" (D-054, contract s7: timeout is a 5xx).
    app = create_app(settings=_settings(), qr_decoder=_Failing(QrDecodeTimeout()))

    response = _post(app, qr_image(PAYLOAD))

    assert response.status_code == 503
    assert response.json()["error"]["code"] == "engine_unavailable"
    assert "invalid" not in response.json()["error"]["message"].lower()
    assert set(response.json()) == {"error"}


def test_an_overloaded_decoder_is_503_engine_unavailable_with_retry_after(
    qr_image: QrImage,
) -> None:
    app = create_app(settings=_settings(), qr_decoder=_Failing(QrDecoderOverloaded()))

    response = _post(app, qr_image(PAYLOAD))

    assert response.status_code == 503
    assert response.json()["error"]["code"] == "engine_unavailable"
    assert response.headers["Retry-After"] == "2"
    assert set(response.json()) == {"error"}  # never a recipient, never a verdict


def test_a_dead_worker_is_503_engine_unavailable_not_the_images_fault(qr_image: QrImage) -> None:
    app = create_app(settings=_settings(), qr_decoder=_Failing(QrDecoderUnavailable()))

    response = _post(app, qr_image(PAYLOAD))

    assert response.status_code == 503
    assert response.json()["error"]["code"] == "engine_unavailable"
    assert "Retry-After" not in response.headers


def test_infrastructure_failures_are_never_reported_as_an_invalid_qr(qr_image: QrImage) -> None:
    for error in (QrDecoderOverloaded(), QrDecoderUnavailable(), QrDecodeTimeout()):
        app = create_app(settings=_settings(), qr_decoder=_Failing(error))

        assert _post(app, qr_image(PAYLOAD)).json()["error"]["code"] != "invalid_qr"


def test_an_unexpected_error_in_the_decoder_fails_closed_as_a_500(qr_image: QrImage) -> None:
    app = create_app(settings=_settings(), qr_decoder=_Failing(RuntimeError("boom " + ACCOUNT)))

    response = TestClient(app, raise_server_exceptions=False).post(
        "/v1/qr/decode",
        files={"image": ("qr.png", qr_image(PAYLOAD), "image/png")},
        headers={"X-API-Key": KEY},
    )

    assert response.status_code == 500
    assert response.json()["error"]["code"] == "internal_error"
    assert ACCOUNT not in response.text  # the exception text is never echoed


def test_a_rejected_request_never_reaches_the_decoder(qr_image: QrImage) -> None:
    decoder = _Failing(InvalidImageError("x"))
    app = create_app(settings=_settings(), qr_decoder=decoder)
    client = TestClient(app)

    client.post("/v1/qr/decode", files={"image": ("a.png", b"x", "image/png")})  # no key
    client.post("/v1/qr/decode", json={"image": "x"}, headers={"X-API-Key": KEY})  # not multipart
    client.post(
        "/v1/qr/decode",
        files={"file": ("a.png", b"x", "image/png")},  # wrong field
        headers={"X-API-Key": KEY},
    )

    assert decoder.calls == 0


# --- the body is bounded by the bytes that arrive, not by what the header says -------------


async def _asgi_post(
    app: FastAPI,
    headers: dict[str, str],
    chunks: list[bytes],
    *,
    then_disconnect: bool = False,
    then_stall: bool = False,
) -> tuple[int, Any, int]:
    """Call the app directly. Returns (status, json body, bytes the app actually read)."""
    pending = list(chunks)
    consumed = 0
    sent: list[dict[str, Any]] = []

    async def receive() -> dict[str, Any]:
        nonlocal consumed
        if pending:
            chunk = pending.pop(0)
            consumed += len(chunk)
            more = bool(pending) or then_disconnect
            return {"type": "http.request", "body": chunk, "more_body": more or then_stall}
        if then_stall:
            await asyncio.sleep(30)  # a client that stops sending but keeps the connection open
        return {"type": "http.disconnect"}

    async def send(message: dict[str, Any]) -> None:
        sent.append(message)

    scope = {
        "type": "http",
        "asgi": {"version": "3.0"},
        "http_version": "1.1",
        "method": "POST",
        "scheme": "http",
        "path": "/v1/qr/decode",
        "raw_path": b"/v1/qr/decode",
        "root_path": "",
        "query_string": b"",
        "headers": [(k.lower().encode(), v.encode()) for k, v in headers.items()],
        "client": ("test", 1),
        "server": ("test", 80),
    }
    await app(scope, receive, send)
    status = next(m["status"] for m in sent if m["type"] == "http.response.start")
    body = b"".join(m.get("body", b"") for m in sent if m["type"] == "http.response.body")
    return status, json.loads(body), consumed


def _run(coro):
    return asyncio.run(coro)


def test_a_body_longer_than_its_content_length_is_cut_off_at_the_limit() -> None:
    decoder = _Failing(InvalidImageError("never reached"))
    app = create_app(settings=_settings(), qr_decoder=decoder)
    mebibyte = 1024 * 1024
    chunks = [_PART_START] + [bytes(mebibyte)] * 9  # 9 MiB behind "100"
    headers = {"content-type": MULTIPART, "content-length": "100", "x-api-key": KEY}

    status, body, consumed = _run(_asgi_post(app, headers, chunks))

    assert status == 422
    assert body["error"]["code"] == "invalid_qr"
    assert "too large" in body["error"]["message"]
    # Reading stopped one chunk past the limit instead of taking all 9 MiB.
    assert consumed <= MAX_REQUEST_BYTES + mebibyte
    assert decoder.calls == 0


def test_a_client_that_disconnects_mid_upload_gets_a_clean_400_not_a_500(
    caplog: pytest.LogCaptureFixture,
) -> None:
    app = create_app(settings=_settings(), qr_decoder=_Failing(InvalidImageError("x")))
    start = _PART_START
    headers = {"content-type": MULTIPART, "content-length": "5000", "x-api-key": KEY}

    status, body, _ = _run(_asgi_post(app, headers, [start, b"\x89PNG"], then_disconnect=True))

    assert status == 400
    assert body["error"]["code"] == "bad_request"
    assert "interrupted" in body["error"]["message"]
    assert "unhandled" not in caplog.text


def test_a_large_upload_is_held_in_memory_and_never_written_to_disk(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    created: list[Any] = []
    original = formparsers.SpooledTemporaryFile

    def spy(max_size: int = 0) -> Any:
        spooled = original(max_size=max_size)
        created.append(spooled)
        return spooled

    monkeypatch.setattr(formparsers, "SpooledTemporaryFile", spy)
    app = create_app(settings=_settings(), qr_decoder=_Failing(InvalidImageError("x")))
    big = b"\x89PNG\r\n\x1a\n" + bytes(3 * 1024 * 1024)  # past Starlette's default 1 MB spool

    response = _post(app, big)

    assert response.status_code == 422
    assert created, "the upload did not go through the multipart parser"
    assert not any(f._rolled for f in created), "an upload was spooled to a temporary file"


def test_a_file_part_with_an_empty_filename_is_refused_at_the_wire_level() -> None:
    # httpx drops an empty filename, so only a raw body can send `filename=""`; Starlette still
    # treats that part as a file, and D-054 says a file part must carry a name.
    decoder = _Failing(InvalidImageError("never reached"))
    app = create_app(settings=_settings(), qr_decoder=decoder)
    body = (
        (
            f"--{BOUNDARY}\r\n"
            'Content-Disposition: form-data; name="image"; filename=""\r\n'
            "Content-Type: image/png\r\n\r\n"
        ).encode()
        + b"\x89PNG\r\n\x1a\n"
        + f"\r\n--{BOUNDARY}--\r\n".encode()
    )
    headers = {"content-type": MULTIPART, "content-length": str(len(body)), "x-api-key": KEY}

    status, payload, _ = _run(_asgi_post(app, headers, [body]))

    assert status == 400
    assert payload["error"]["code"] == "bad_request"
    assert decoder.calls == 0


def test_an_upload_that_stalls_is_cut_off_after_the_read_deadline(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    import time

    from fraudweave.api.routers import qr as qr_router

    monkeypatch.setattr(qr_router, "READ_TIMEOUT_S", 0.3)
    app = create_app(settings=_settings(), qr_decoder=_Failing(InvalidImageError("x")))
    headers = {"content-type": MULTIPART, "content-length": "5000", "x-api-key": KEY}
    started = time.monotonic()

    status, payload, _ = _run(_asgi_post(app, headers, [_PART_START, b"\x89PNG"], then_stall=True))

    assert status == 400
    assert "took too long" in payload["error"]["message"]
    assert time.monotonic() - started < 2.0


def test_a_content_length_with_absurdly_many_digits_is_too_large_not_a_500() -> None:
    app = create_app(settings=_settings(), qr_decoder=_Failing(InvalidImageError("x")))
    headers = {"content-type": MULTIPART, "content-length": "9" * 5000, "x-api-key": KEY}

    status, payload, _ = _run(_asgi_post(app, headers, []))

    assert status == 422
    assert "too large" in payload["error"]["message"]


@pytest.mark.parametrize(
    "data",
    [b"junk", b"GIF89a" + bytes(40), b"\x89PNG\r\n\x1a\n" + bytes(MAX_UPLOAD_BYTES)],
    ids=["text", "gif", "over-5MiB-but-under-request-limit"],
)
def test_junk_is_refused_before_it_takes_a_decoder_slot(data: bytes) -> None:
    decoder = _Failing(InvalidImageError("never reached"))
    app = create_app(settings=_settings(), qr_decoder=decoder)

    response = _post(app, data)

    assert response.status_code == 422
    assert decoder.calls == 0


def test_a_malformed_body_does_not_put_its_bytes_in_the_logs(
    caplog: pytest.LogCaptureFixture,
) -> None:
    app = create_app(settings=_settings(), qr_decoder=_Failing(InvalidImageError("x")))
    body = b"zz-distinctive-garbage-" + b"9990000000001"
    headers = {"content-type": MULTIPART, "content-length": str(len(body)), "x-api-key": KEY}

    with caplog.at_level(logging.DEBUG):
        status, _, _ = _run(_asgi_post(app, headers, [body]))

    assert status == 400
    assert "boundary character" not in caplog.text
    assert "9990000000001" not in caplog.text


# --- one decode per client at a time (D-054) -----------------------------------------------


async def _wait_until(condition: Callable[[], bool], timeout: float = 3.0) -> None:
    """Wait for a condition instead of sleeping a guessed time; fails if it never comes true."""
    deadline = asyncio.get_running_loop().time() + timeout
    while not condition():
        assert asyncio.get_running_loop().time() < deadline, "condition not reached in time"
        await asyncio.sleep(0.01)


class _Gated:
    """A decoder that holds every call open until released, and counts how many run together."""

    def __init__(self, error: Exception | None = None) -> None:
        self.release = asyncio.Event()
        self.running = 0
        self.peak = 0
        self.calls = 0
        self.error = error

    async def decode(self, data: bytes) -> str:
        self.calls += 1
        self.running += 1
        self.peak = max(self.peak, self.running)
        try:
            await self.release.wait()
            if self.error:
                raise self.error
            return PAYLOAD
        finally:
            self.running -= 1


def _app_with(decoder: Any, *, keys: dict[str, str] | None = None) -> FastAPI:
    settings = Settings(
        database_url="postgresql://u:p@localhost:1/none",
        hmac_key=b"x" * 40,
        api_keys=keys or {"web": KEY},
    )
    return create_app(settings=settings, qr_decoder=decoder)


async def _call(app: FastAPI, key: str, image: bytes):
    import httpx2

    transport = httpx2.ASGITransport(app=app)
    async with httpx2.AsyncClient(transport=transport, base_url="http://test") as http:
        return await http.post(
            "/v1/qr/decode",
            files={"image": ("q.png", image, "image/png")},
            headers={"X-API-Key": key},
        )


def test_the_same_client_cannot_hold_two_decodes_or_the_queue(qr_image: QrImage) -> None:
    gated = _Gated()
    app = _app_with(gated)
    image = qr_image(PAYLOAD)

    async def main() -> list[Any]:
        first = asyncio.create_task(_call(app, KEY, image))
        await _wait_until(lambda: gated.running == 1)  # the first decode is running
        # The same client keeps trying. A wait_for makes a broken gate fail fast, not hang.
        others = [await asyncio.wait_for(_call(app, KEY, image), 2) for _ in range(5)]
        gated.release.set()
        return [await first, *others]

    first, *others = asyncio.run(main())

    assert first.status_code == 200
    assert [r.status_code for r in others] == [429] * 5
    assert all(r.json()["error"]["code"] == "rate_limited" for r in others)
    assert all(r.headers["Retry-After"] == "3" for r in others)
    assert gated.calls == 1  # the others never reached the decoder, so never took a queue place
    assert gated.peak == 1


def test_two_different_clients_can_decode_at_the_same_time(qr_image: QrImage) -> None:
    gated = _Gated()
    app = _app_with(gated, keys={"web": KEY, "simulator": "another-test-only-key-9876543210"})
    image = qr_image(PAYLOAD)

    async def main() -> list[int]:
        a = asyncio.create_task(_call(app, KEY, image))
        b = asyncio.create_task(_call(app, "another-test-only-key-9876543210", image))
        await _wait_until(lambda: gated.running == 2)
        together = gated.peak
        gated.release.set()
        return [together, (await a).status_code, (await b).status_code]

    together, status_a, status_b = asyncio.run(main())

    assert together == 2
    assert (status_a, status_b) == (200, 200)


@pytest.mark.parametrize(
    ("error", "expected_status"),
    [
        (None, 200),
        (InvalidImageError("No readable QR code was found in the image"), 422),
        (QrDecodeTimeout(), 503),
        (QrDecoderOverloaded(), 503),
        (RuntimeError("boom"), 500),
    ],
    ids=["success", "invalid-image", "timeout", "overloaded", "unexpected-error"],
)
def test_the_place_is_freed_after_success_error_and_timeout(
    qr_image: QrImage, error: Exception | None, expected_status: int
) -> None:
    gated = _Gated(error)
    gated.release.set()
    app = _app_with(gated)
    image = qr_image(PAYLOAD)

    async def main() -> tuple[int, int, int]:
        import httpx2

        transport = httpx2.ASGITransport(app=app, raise_app_exceptions=False)
        async with httpx2.AsyncClient(transport=transport, base_url="http://test") as http:
            files = {"image": ("q.png", image, "image/png")}
            first = await http.post("/v1/qr/decode", files=files, headers={"X-API-Key": KEY})
            second = await http.post("/v1/qr/decode", files=files, headers={"X-API-Key": KEY})
        return first.status_code, second.status_code, app.state.qr_gate.active("web")

    first, second, still_held = asyncio.run(main())

    assert first == second == expected_status  # the second one was not refused as "busy"
    assert still_held == 0


def test_the_place_is_freed_when_the_request_is_rejected_before_decoding() -> None:
    app = _app_with(_Gated())

    async def main() -> tuple[int, int]:
        import httpx2

        transport = httpx2.ASGITransport(app=app)
        async with httpx2.AsyncClient(transport=transport, base_url="http://test") as http:
            bad = await http.post("/v1/qr/decode", json={}, headers={"X-API-Key": KEY})
            again = await http.post("/v1/qr/decode", json={}, headers={"X-API-Key": KEY})
        return bad.status_code, again.status_code

    assert asyncio.run(main()) == (400, 400)  # never 429: the place was released
    assert app.state.qr_gate.active("web") == 0


def test_the_place_is_freed_when_a_request_is_cancelled_mid_decode(qr_image: QrImage) -> None:
    gated = _Gated()
    app = _app_with(gated)
    image = qr_image(PAYLOAD)

    async def main() -> int:
        task = asyncio.create_task(_call(app, KEY, image))
        await _wait_until(lambda: app.state.qr_gate.active("web") == 1)
        task.cancel()
        with pytest.raises(asyncio.CancelledError):
            await task
        await asyncio.sleep(0.1)
        return app.state.qr_gate.active("web")

    assert asyncio.run(main()) == 0


def test_the_gate_never_holds_or_shows_the_api_key(qr_image: QrImage) -> None:
    gated = _Gated()
    app = _app_with(gated)

    async def main() -> str:
        task = asyncio.create_task(_call(app, KEY, qr_image(PAYLOAD)))
        await _wait_until(lambda: gated.running == 1)
        held = repr(app.state.qr_gate.__dict__)
        gated.release.set()
        await task
        return held

    held = asyncio.run(main())

    assert "web" in held  # the configured client name
    assert KEY not in held


def test_the_place_is_held_from_acceptance_so_a_slow_upload_blocks_the_same_client(
    monkeypatch: pytest.MonkeyPatch, qr_image: QrImage
) -> None:
    from fraudweave.api.routers import qr as qr_router

    monkeypatch.setattr(qr_router, "READ_TIMEOUT_S", 0.8)
    app = _app_with(_Failing(InvalidImageError("never reached")))
    headers = {"content-type": MULTIPART, "content-length": "5000", "x-api-key": KEY}
    image = qr_image(PAYLOAD)

    async def main() -> tuple[int, int, int, int]:
        slow = asyncio.create_task(
            _asgi_post(app, headers, [_PART_START, b"\x89PNG"], then_stall=True)
        )
        await _wait_until(lambda: app.state.qr_gate.active("web") == 1)  # still uploading
        second = await _call(app, KEY, image)  # the same client, a second upload
        status, _, _ = await slow  # ends with the read deadline
        return second.status_code, status, app.state.qr_gate.active("web"), second.status_code

    second_status, slow_status, still_held, _ = asyncio.run(main())

    assert second_status == 429  # refused while the first upload is still arriving
    assert slow_status == 400  # the slow upload hit the read deadline
    assert still_held == 0  # and its place was freed
