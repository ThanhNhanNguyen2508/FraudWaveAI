"""POST /v1/qr/decode (T-12, K02 DRAFT-TV3, D-053): upload format, limits, errors, privacy.

Upload format: multipart/form-data, one file field `image`, no other fields. Limits and the
error mapping are D-054 (approved with conditions); the tests pin them. Every image is generated
from synthetic payloads, so no real account number appears anywhere.

The decoder is replaced by `InlineQrDecoder` here (same decoding rules, no worker process), which
keeps these tests fast. The worker-process behaviour (timeout kill, bounded queue, crash) is
tested with real processes in tests/unit/test_qr_decoder.py and test_qr_endpoint_pool.py.
"""

import json
import logging
from collections.abc import Callable, Iterator
from pathlib import Path

import pytest
from fastapi.testclient import TestClient

from fraudweave.api.main import create_app
from fraudweave.api.qr_decoder import (
    QrDecoder,
)
from fraudweave.api.rate_limit import RateLimiter
from fraudweave.api.routers.qr import MAX_REQUEST_BYTES
from fraudweave.common.contracts import (
    NormalizedRecipient,
    TransferRiskRequest,
    TransferRiskResponse,
)
from fraudweave.common.hashing import recipient_key
from fraudweave.common.vietqr.decode_image import (
    MAX_UPLOAD_BYTES,
    decode_qr_image,
)
from fraudweave.common.vietqr.encode import encode_vietqr
from fraudweave.config import Settings
from fraudweave.safetransfer.policy import POLICY_VERSION

KEY = "test-only-web-key-0123456789"
OTHER_KEY = "test-only-simulator-key-9876543210"
HMAC_KEY = b"x" * 40
QR_FIXTURES = Path(__file__).resolve().parents[2] / "contracts" / "fixtures" / "qr"
ACCOUNT = "9990000000001"
PAYLOAD = encode_vietqr("970436", ACCOUNT)
QrImage = Callable[..., bytes]


def _settings() -> Settings:
    return Settings(
        database_url="postgresql://u:p@localhost:1/none",
        hmac_key=HMAC_KEY,
        api_keys={"web": KEY, "simulator": OTHER_KEY},
    )


class InlineQrDecoder:
    """Decodes in the calling thread: the decoding rules without a worker process."""

    async def decode(self, data: bytes) -> str:
        return decode_qr_image(data)


def _client(
    rate_limiter: RateLimiter | None = None,
    qr_rate_limiter: RateLimiter | None = None,
    qr_decoder: QrDecoder | None = None,
) -> TestClient:
    app = create_app(
        settings=_settings(),
        rate_limiter=rate_limiter,
        qr_rate_limiter=qr_rate_limiter,
        qr_decoder=qr_decoder or InlineQrDecoder(),
    )
    return TestClient(app)


@pytest.fixture
def client() -> TestClient:
    return _client()


def _post(
    client: TestClient,
    data: bytes,
    *,
    key: str | None = KEY,
    field: str = "image",
    filename: str = "qr.png",
    content_type: str = "image/png",
    headers: dict[str, str] | None = None,
):
    sent = dict(headers or {})
    if key is not None:
        sent["X-API-Key"] = key
    return client.post("/v1/qr/decode", files={field: (filename, data, content_type)}, headers=sent)


# --- success ------------------------------------------------------------------------------


@pytest.mark.parametrize(("fmt", "mime"), [("PNG", "image/png"), ("JPEG", "image/jpeg")])
def test_a_vietqr_image_returns_the_payload_and_the_recipient(
    client: TestClient, qr_image: QrImage, fmt: str, mime: str
) -> None:
    response = _post(client, qr_image(PAYLOAD, fmt=fmt), content_type=mime)

    assert response.status_code == 200
    body = response.json()
    assert set(body) == {"vietqr_payload", "recipient"}
    assert body["vietqr_payload"] == PAYLOAD
    recipient = body["recipient"]
    assert recipient["bank_bin"] == "970436"
    assert recipient["bank_short"] == "VCB"
    assert recipient["account_masked"] == "*********0001"
    assert recipient["recipient_key"] == recipient_key("970436", ACCOUNT, HMAC_KEY)
    assert recipient["kind"] == "account"
    assert recipient["source"] == "vietqr"
    assert recipient["qr_amount"] is None
    assert recipient["qr_memo"] is None
    assert ACCOUNT not in json.dumps(recipient)  # only the payload carries the raw account


def test_amount_and_memo_are_returned_when_the_code_has_them(
    client: TestClient, qr_image: QrImage
) -> None:
    payload = encode_vietqr("970422", "9990000000002", amount=200000, memo="Quy lop 5A")

    recipient = _post(client, qr_image(payload)).json()["recipient"]

    assert recipient["bank_short"] == "MB"
    assert recipient["qr_amount"] == 200000
    assert recipient["qr_memo"] == "Quy lop 5A"


def test_the_response_must_not_be_cached_and_carries_a_request_id(
    client: TestClient, qr_image: QrImage
) -> None:
    response = _post(client, qr_image(PAYLOAD), headers={"X-Request-Id": "req_decode1"})

    assert response.headers["Cache-Control"] == "no-store"
    assert response.headers["X-Request-Id"] == "req_decode1"


class _RecordingService:
    """Stands in for the verdict service: remembers what transfer-risk received."""

    def __init__(self) -> None:
        self.requests: list[TransferRiskRequest] = []

    def assess(self, request: TransferRiskRequest, request_id: str) -> TransferRiskResponse:
        self.requests.append(request)
        return TransferRiskResponse(
            verdict="grey",
            recommended_action="verify_by_call",
            recipient=NormalizedRecipient(
                bank_bin="970436",
                bank_short="VCB",
                account_masked="*********0001",
                recipient_key="rk_" + "0" * 32,
                kind="account",
                source="vietqr",
            ),
            reason_codes=["no_data"],
            policy_version=POLICY_VERSION,
            latency_ms=1,
        )


def test_the_decoded_payload_is_accepted_by_transfer_risk_unchanged(qr_image: QrImage) -> None:
    # The reason the payload is returned: the caller sends it back as recipient.vietqr_payload.
    service = _RecordingService()
    app = create_app(
        settings=_settings(),
        service=service,  # type: ignore[arg-type]
        qr_decoder=InlineQrDecoder(),
    )
    client = TestClient(app)
    payload = _post(client, qr_image(PAYLOAD)).json()["vietqr_payload"]

    response = client.post(
        "/v1/transfer-risk",
        json={"recipient": {"vietqr_payload": payload}, "amount_band": "1m_10m"},
        headers={"X-API-Key": KEY},
    )

    assert response.status_code == 200
    assert [r.recipient.vietqr_payload for r in service.requests] == [PAYLOAD]


@pytest.mark.parametrize(
    "filename", ["../../etc/passwd", "C:\\Windows\\x.png", "t\u00e8n \u1ea3nh.png", "a" * 300]
)
def test_the_file_name_is_ignored_and_never_echoed(
    client: TestClient, qr_image: QrImage, filename: str
) -> None:
    response = _post(client, qr_image(PAYLOAD), filename=filename)

    assert response.status_code == 200
    assert filename not in response.text


def test_a_file_part_must_have_a_file_name(client: TestClient, qr_image: QrImage) -> None:
    # httpx omits an empty filename, so this part reaches the server as a text field and is
    # refused by max_fields=0. The wire-level `filename=""` case is in test_qr_endpoint_resources.
    response = _post(client, qr_image(PAYLOAD), filename="")

    assert response.status_code == 400
    assert response.json()["error"]["code"] == "bad_request"


def test_the_declared_content_type_of_the_file_part_is_not_trusted(
    client: TestClient, qr_image: QrImage
) -> None:
    # The format is decided from the file signature, so a wrong label neither helps nor hurts.
    assert _post(client, qr_image(PAYLOAD), content_type="text/plain").status_code == 200
    assert _post(client, b"GIF89a" + bytes(50), content_type="image/png").status_code == 422


# --- authentication and rate limit --------------------------------------------------------


@pytest.mark.parametrize("key", [None, "wrong", ""])
def test_a_missing_or_wrong_api_key_is_401_even_with_a_valid_image(
    client: TestClient, qr_image: QrImage, key: str | None
) -> None:
    response = _post(client, qr_image(PAYLOAD), key=key)

    assert response.status_code == 401
    assert response.json()["error"]["code"] == "invalid_api_key"
    assert ACCOUNT not in response.text


def test_authentication_comes_before_reading_the_upload(client: TestClient) -> None:
    # Wrong key and a body that would otherwise be a 400/422: the answer is 401, nothing else.
    response = client.post("/v1/qr/decode", content=b"not multipart", headers={"X-API-Key": "x"})

    assert response.status_code == 401


def test_over_the_limit_is_429_with_retry_after_and_no_data(qr_image: QrImage) -> None:
    clock_limiter = RateLimiter(limit=1)
    client = _client(qr_rate_limiter=clock_limiter)
    image = qr_image(PAYLOAD)
    assert _post(client, image).status_code == 200

    response = _post(client, image)

    assert response.status_code == 429
    assert int(response.headers["Retry-After"]) >= 1
    assert response.json()["error"]["code"] == "rate_limited"
    assert set(response.json()) == {"error"}
    assert ACCOUNT not in response.text


def test_wrong_keys_and_invalid_uploads_are_counted_correctly(qr_image: QrImage) -> None:
    client = _client(qr_rate_limiter=RateLimiter(limit=2))

    for _ in range(5):  # unauthenticated traffic is never counted
        assert _post(client, qr_image(PAYLOAD), key="wrong").status_code == 401
    assert _post(client, b"junk").status_code == 422  # an invalid upload costs a request
    assert _post(client, qr_image(PAYLOAD)).status_code == 200
    assert _post(client, qr_image(PAYLOAD)).status_code == 429


def test_decoding_has_its_own_budget_separate_from_transfer_risk(qr_image: QrImage) -> None:
    transfer_bucket, qr_bucket = RateLimiter(limit=1), RateLimiter(limit=1)
    client = _client(rate_limiter=transfer_bucket, qr_rate_limiter=qr_bucket)

    assert _post(client, qr_image(PAYLOAD)).status_code == 200

    assert transfer_bucket.acquire("web") is None  # decoding did not use the transfer budget
    assert qr_bucket.acquire("web") is not None  # and it did use its own


def test_each_client_has_its_own_decode_budget(qr_image: QrImage) -> None:
    client = _client(qr_rate_limiter=RateLimiter(limit=1))
    image = qr_image(PAYLOAD)
    assert _post(client, image).status_code == 200

    assert _post(client, image).status_code == 429
    assert _post(client, image, key=OTHER_KEY).status_code == 200


# --- malformed requests (400: the caller is wrong) ----------------------------------------


def test_a_request_without_a_body_is_400(client: TestClient) -> None:
    response = client.post("/v1/qr/decode", headers={"X-API-Key": KEY})

    assert response.status_code == 400
    assert response.json()["error"]["code"] == "bad_request"


def test_a_json_body_is_400(client: TestClient) -> None:
    response = client.post("/v1/qr/decode", json={"image": "abc"}, headers={"X-API-Key": KEY})

    assert response.status_code == 400
    assert response.json()["error"]["code"] == "bad_request"


def test_a_file_in_the_wrong_field_is_400(client: TestClient, qr_image: QrImage) -> None:
    response = _post(client, qr_image(PAYLOAD), field="file")

    assert response.status_code == 400
    assert response.json()["error"]["code"] == "bad_request"


def test_the_image_sent_as_a_plain_text_field_is_400(client: TestClient) -> None:
    response = client.post(
        "/v1/qr/decode", data={"image": "not a file"}, headers={"X-API-Key": KEY}
    )

    assert response.status_code == 400


def test_an_extra_form_field_is_400(client: TestClient, qr_image: QrImage) -> None:
    response = client.post(
        "/v1/qr/decode",
        data={"note": "hello"},
        files={"image": ("qr.png", qr_image(PAYLOAD), "image/png")},
        headers={"X-API-Key": KEY},
    )

    assert response.status_code == 400


def test_two_files_are_400(client: TestClient, qr_image: QrImage) -> None:
    image = qr_image(PAYLOAD)
    response = client.post(
        "/v1/qr/decode",
        files=[("image", ("a.png", image, "image/png")), ("image", ("b.png", image, "image/png"))],
        headers={"X-API-Key": KEY},
    )

    assert response.status_code == 400


def test_an_upload_without_a_declared_length_is_400(client: TestClient, qr_image: QrImage) -> None:
    def chunks() -> Iterator[bytes]:
        yield b"--b\r\n"

    response = client.post(
        "/v1/qr/decode",
        content=chunks(),
        headers={"X-API-Key": KEY, "Content-Type": "multipart/form-data; boundary=b"},
    )

    assert response.status_code == 400
    assert "Chunked" in response.json()["error"]["message"]


def test_transfer_encoding_is_refused_even_with_a_small_content_length(
    client: TestClient, qr_image: QrImage
) -> None:
    # Servers let Transfer-Encoding override Content-Length, so a small declared length would not
    # bound what is read (seen on uvicorn/h11: 30 MB reached disk behind "Content-Length: 100").
    response = client.post(
        "/v1/qr/decode",
        files={"image": ("qr.png", qr_image(PAYLOAD), "image/png")},
        headers={"X-API-Key": KEY, "Transfer-Encoding": "chunked", "Content-Length": "100"},
    )

    assert response.status_code == 400
    assert "Chunked" in response.json()["error"]["message"]


# --- size limits --------------------------------------------------------------------------


def test_the_request_limit_leaves_room_for_multipart_overhead() -> None:
    assert MAX_UPLOAD_BYTES < MAX_REQUEST_BYTES <= MAX_UPLOAD_BYTES + 128 * 1024


def test_a_request_declared_far_over_the_limit_is_refused_without_being_parsed(
    client: TestClient,
) -> None:
    response = _post(client, bytes(MAX_REQUEST_BYTES + 1))

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_qr"
    assert "too large" in response.json()["error"]["message"]


def test_a_file_one_byte_over_the_limit_is_refused_by_the_decoder(client: TestClient) -> None:
    # Small enough to pass the request-size check, so the file-size check must catch it.
    data = b"\x89PNG\r\n\x1a\n" + bytes(MAX_UPLOAD_BYTES - 7)

    response = _post(client, data)

    assert len(data) == MAX_UPLOAD_BYTES + 1
    assert response.status_code == 422
    assert "too large" in response.json()["error"]["message"]


def test_an_image_with_too_many_pixels_is_422(client: TestClient) -> None:
    import struct
    import zlib

    def chunk(kind: bytes, body: bytes) -> bytes:
        crc = zlib.crc32(kind + body)
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", crc)

    header = struct.pack(">IIBBBBB", 5000, 5000, 8, 0, 0, 0, 0)  # claims 25 million pixels
    signature = bytes([0x89]) + b"PNG" + bytes([13, 10, 26, 10])
    png = signature + chunk(b"IHDR", header) + chunk(b"IDAT", zlib.compress(b"\x00"))

    response = _post(client, png)

    assert response.status_code == 422
    assert "too many pixels" in response.json()["error"]["message"]


# --- images that are not a usable VietQR (422) --------------------------------------------


@pytest.mark.parametrize(
    "data",
    [
        pytest.param(b"", id="empty"),
        pytest.param(b"hello", id="text"),
        pytest.param(b"GIF89a" + bytes(80), id="gif"),
        pytest.param(b"\x89PNG\r\n\x1a\n" + b"junk" * 30, id="png-garbage"),
        pytest.param(b"\xff\xd8\xff\xe0" + b"junk" * 30, id="jpeg-garbage"),
    ],
)
def test_unreadable_uploads_are_422_invalid_qr(client: TestClient, data: bytes) -> None:
    response = _post(client, data)

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_qr"


def test_a_truncated_image_is_422(client: TestClient, qr_image: QrImage) -> None:
    response = _post(client, qr_image(PAYLOAD)[:120])

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_qr"


def test_an_image_without_a_qr_code_is_422(client: TestClient) -> None:
    import io

    from PIL import Image

    buffer = io.BytesIO()
    Image.new("RGB", (400, 400), "white").save(buffer, "PNG")

    response = _post(client, buffer.getvalue())

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_qr"
    assert "No readable QR" in response.json()["error"]["message"]


def test_a_qr_code_that_is_not_vietqr_is_422(client: TestClient, qr_image: QrImage) -> None:
    response = _post(client, qr_image("https://example.invalid/pay?to=someone"))

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_qr"
    assert "example.invalid" not in response.text  # the decoded text is never echoed


@pytest.mark.parametrize("optimize", [0, 20])
def test_an_image_with_two_different_codes_is_422(
    client: TestClient, two_codes_image: QrImage, optimize: int
) -> None:
    other = encode_vietqr("970436", "9990000000003", amount=5000)

    response = _post(client, two_codes_image(PAYLOAD, other, optimize=optimize))

    assert response.status_code == 422
    assert "more than one" in response.json()["error"]["message"]


def _fixture_cases(prefix: tuple[str, ...]) -> list:
    cases = []
    for path in sorted(QR_FIXTURES.glob("q*.json")):
        case = json.loads(path.read_text(encoding="utf-8"))
        if case["expected"]["outcome"] == "error" and case["id"].lower().startswith(prefix):
            cases.append(
                pytest.param(case["payload"], case["expected"]["error_code"], id=case["id"])
            )
    return cases


@pytest.mark.parametrize(
    ("payload", "error_code"), _fixture_cases(("q1", "q2")), ids=lambda v: str(v)[:12]
)
def test_each_invalid_vietqr_fixture_gets_the_same_error_code_as_transfer_risk(
    client: TestClient, qr_image: QrImage, payload: str, error_code: str
) -> None:
    # Q10 bad CRC, Q11 no tag 38, Q20 unknown bank, Q21 invalid account, ...: scanning a code
    # must fail exactly the way sending its payload to transfer-risk fails (D-054).
    response = _post(client, qr_image(payload))

    assert response.status_code == 422
    assert response.json()["error"]["code"] == error_code


def test_a_code_with_a_wrong_crc_is_invalid_qr(client: TestClient, qr_image: QrImage) -> None:
    broken = PAYLOAD[:-1] + ("0" if PAYLOAD[-1] != "0" else "1")

    response = _post(client, qr_image(broken))

    assert response.status_code == 422
    assert response.json()["error"]["code"] == "invalid_qr"


# --- privacy ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "data",
    [b"", b"junk", b"\x89PNG\r\n\x1a\n" + b"x" * 40],
)
def test_error_bodies_never_contain_content(client: TestClient, data: bytes) -> None:
    response = _post(client, data, filename="secret-name-123.png")

    assert response.status_code == 422
    assert "secret-name-123" not in response.text
    assert set(response.json()["error"]) == {"code", "message", "request_id"}


def test_nothing_about_the_upload_reaches_the_logs(
    client: TestClient, qr_image: QrImage, caplog: pytest.LogCaptureFixture
) -> None:
    with caplog.at_level(logging.DEBUG):
        _post(client, qr_image(PAYLOAD), filename="secret-name-123.png")
        _post(client, qr_image("not vietqr"), filename="secret-name-123.png")
        _post(client, b"junk", filename="secret-name-123.png")

    assert ACCOUNT not in caplog.text
    assert PAYLOAD not in caplog.text
    assert "secret-name-123" not in caplog.text


def test_a_missing_configuration_fails_closed_not_open(
    qr_image: QrImage, no_config_env: None
) -> None:
    # No settings and no environment: the request is a 500, never a decoded result.
    # `no_config_env` clears the developer's terminal (API_KEYS there gave a 401 instead).
    app = create_app()
    response = TestClient(app, raise_server_exceptions=False).post(
        "/v1/qr/decode",
        files={"image": ("qr.png", qr_image(PAYLOAD), "image/png")},
        headers={"X-API-Key": KEY},
    )

    assert response.status_code == 500
    assert response.json()["error"]["code"] == "internal_error"
    assert ACCOUNT not in response.text


# --- OpenAPI ------------------------------------------------------------------------------


def test_openapi_describes_the_multipart_upload_and_every_error() -> None:
    operation = create_app().openapi()["paths"]["/v1/qr/decode"]["post"]

    schema = operation["requestBody"]["content"]["multipart/form-data"]["schema"]
    assert schema["properties"]["image"]["format"] == "binary"
    assert schema["required"] == ["image"]
    assert schema["additionalProperties"] is False
    assert set(operation["responses"]) == {"200", "400", "401", "422", "429", "500", "503"}
    ok_ref = operation["responses"]["200"]["content"]["application/json"]["schema"]["$ref"]
    assert ok_ref.endswith("/QrDecodeResponse")
    for code in ("400", "401", "422", "429", "500", "503"):
        ref = operation["responses"][code]["content"]["application/json"]["schema"]["$ref"]
        assert ref.endswith("/ErrorResponse"), code
    assert "Retry-After" in operation["responses"]["429"]["headers"]
    assert "Retry-After" in operation["responses"]["503"]["headers"]
