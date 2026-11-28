"""QR image -> payload text (T-12, K02). Images come from the T-11 encoder, so every case is
synthetic. Limits are D-054 (approved by TV3); the tests pin the current values so that changing
one is a deliberate edit."""

import io
import logging
import os
import struct
import time
import zlib
from collections.abc import Callable

import cv2
import numpy as np
import pytest
from PIL import Image

from fraudweave.common.vietqr.decode_image import (
    MAX_IMAGE_PIXELS,
    MAX_LONG_SIDE,
    MAX_UPLOAD_BYTES,
    OPENCV_THREADS,
    WORKER_SECRET_ENV_VARS,
    InvalidImageError,
    _limit_size,
    check_upload,
    decode_qr_image,
    warm_up,
)
from fraudweave.common.vietqr.encode import encode_vietqr

QrImage = Callable[..., bytes]
PAYLOAD = encode_vietqr("970436", "9990000000001")
FORBIDDEN_IN_MESSAGES = ("9990000000001", PAYLOAD[:20], "0002010102")


def _blank_png(width: int, height: int) -> bytes:
    buffer = io.BytesIO()
    Image.new("L", (width, height), 255).save(buffer, "PNG")
    return buffer.getvalue()


def _png_claiming_size(width: int, height: int) -> bytes:
    """A few dozen bytes of PNG whose header claims a huge canvas, without allocating it."""

    def chunk(kind: bytes, body: bytes) -> bytes:
        crc = zlib.crc32(kind + body)
        return struct.pack(">I", len(body)) + kind + body + struct.pack(">I", crc)

    header = struct.pack(">IIBBBBB", width, height, 8, 0, 0, 0, 0)  # 8-bit greyscale
    signature = bytes([0x89]) + b"PNG" + bytes([13, 10, 26, 10])
    return (
        signature
        + chunk(b"IHDR", header)
        + chunk(b"IDAT", zlib.compress(b"\x00"))
        + chunk(b"IEND", b"")
    )


# --- reading codes ------------------------------------------------------------------------


def test_the_limits_are_the_proposed_values() -> None:
    assert MAX_UPLOAD_BYTES == 5 * 1024 * 1024
    assert MAX_IMAGE_PIXELS == 16_000_000


@pytest.mark.parametrize("fmt", ["PNG", "JPEG"])
def test_a_vietqr_image_decodes_to_the_exact_payload(qr_image: QrImage, fmt: str) -> None:
    assert decode_qr_image(qr_image(PAYLOAD, fmt=fmt)) == PAYLOAD


@pytest.mark.parametrize(
    ("bank_bin", "account_no", "amount", "memo"),
    [
        ("970436", "9990000000001", None, None),
        ("970422", "9990000000002", 200000, "Quy lop 5A"),
        ("970415", "9990000000003", 1, None),
        ("970418", "9990000000004", 9_999_999_999_999, "Chuyển khoản học phí"),
    ],
)
def test_demo_codes_round_trip_through_an_image(
    qr_image: QrImage, bank_bin: str, account_no: str, amount: int | None, memo: str | None
) -> None:
    payload = encode_vietqr(bank_bin, account_no, amount=amount, memo=memo)

    assert decode_qr_image(qr_image(payload)) == payload


def test_a_larger_code_that_only_the_single_reader_can_read_still_decodes(
    qr_image: QrImage,
) -> None:
    # 132 characters, mixed-mode image, box size 8: detectAndDecodeMulti alone returns nothing
    # (OpenCV 5.1.0.95), so this fails if the single reader is dropped.
    payload = encode_vietqr("970418", "9990000000004", amount=100000, memo="Chuyen khoan hoc phi")

    assert decode_qr_image(qr_image(payload, optimize=20)) == payload


def test_a_small_code_still_decodes(qr_image: QrImage) -> None:
    assert decode_qr_image(qr_image(PAYLOAD, box_size=3)) == PAYLOAD


def test_text_that_is_not_vietqr_is_returned_as_is(qr_image: QrImage) -> None:
    # Image reading and VietQR validation are separate steps; the second one rejects this text.
    assert decode_qr_image(qr_image("hello world")) == "hello world"


def test_the_same_code_shown_twice_is_one_code(
    two_codes_image: Callable[..., bytes],
) -> None:
    assert decode_qr_image(two_codes_image(PAYLOAD, PAYLOAD)) == PAYLOAD


# --- scaling down and OpenCV robustness ---------------------------------------------------


@pytest.mark.parametrize(
    ("width", "height", "expected"),
    [
        (4000, 3000, (1500, 1125)),  # landscape: longer side to 1500, ratio kept
        (3000, 4000, (1125, 1500)),  # portrait
        (4000, 4000, (1500, 1500)),
        (1500, 900, (1500, 900)),  # exactly at the limit: unchanged
        (800, 600, (800, 600)),  # smaller: never scaled up
        (16000, 1000, (1500, 94)),  # extreme aspect ratio stays at least 1 px
        (20000, 100, (1500, 8)),
    ],
)
def test_images_are_scaled_down_to_the_longer_side_limit_keeping_the_aspect_ratio(
    width: int, height: int, expected: tuple[int, int]
) -> None:
    image = np.zeros((height, width, 3), dtype=np.uint8)

    scaled = _limit_size(image)

    assert (scaled.shape[1], scaled.shape[0]) == expected
    assert MAX_LONG_SIDE == 1500


def test_a_code_that_fills_a_large_photo_still_reads_after_scaling(qr_image: QrImage) -> None:
    # 450 px code on a 3000 x 2000 canvas: 15% of the longer side, scaled to 225 px.
    code = Image.open(io.BytesIO(qr_image(PAYLOAD, box_size=10))).convert("RGB")
    canvas = Image.new("RGB", (3000, 2000), "white")
    canvas.paste(code, (1200, 700))
    buffer = io.BytesIO()
    canvas.save(buffer, "PNG")

    assert decode_qr_image(buffer.getvalue()) == PAYLOAD


def test_scaling_makes_a_large_noisy_photo_cheap(qr_image: QrImage) -> None:
    # A 9 MP noisy JPEG took ~6.5 s unscaled (OpenCV 5.1.0.95); scaled, it stays well under 4 s.
    rng = np.random.default_rng(1)
    noise = rng.normal(128, 40, (3000, 3000)).clip(0, 255).astype(np.uint8)
    code = np.array(Image.open(io.BytesIO(qr_image(PAYLOAD, box_size=8))).convert("L"))
    noise[1000 : 1000 + code.shape[0], 1000 : 1000 + code.shape[1]] = code
    buffer = io.BytesIO()
    Image.fromarray(noise).save(buffer, "JPEG", quality=50)  # keeps the file under the size limit
    assert len(buffer.getvalue()) < MAX_UPLOAD_BYTES

    started = time.perf_counter()
    decode_qr_image(buffer.getvalue())

    assert time.perf_counter() - started < 4.0


def test_the_module_limits_opencv_to_the_configured_threads() -> None:
    # Every worker imports this module, which runs cv2.setNumThreads at import time.
    assert OPENCV_THREADS == 1
    assert cv2.getNumThreads() == OPENCV_THREADS


class _OneReaderBroken:
    """A QRCodeDetector stand-in where one of the two readers raises cv2.error."""

    def __init__(self, broken: str, answer: str) -> None:
        self.broken, self.answer = broken, answer

    def detectAndDecodeMulti(self, image):  # noqa: N802  (OpenCV's name)
        if self.broken == "multi":
            raise cv2.error("assertion failed")
        return True, (self.answer,), None, None

    def detectAndDecode(self, image):  # noqa: N802
        if self.broken == "single":
            raise cv2.error("assertion failed")
        return self.answer, None, None


@pytest.mark.parametrize("broken", ["multi", "single"])
def test_one_failing_reader_does_not_throw_away_the_other_ones_answer(
    qr_image: QrImage, monkeypatch: pytest.MonkeyPatch, broken: str
) -> None:
    monkeypatch.setattr(cv2, "QRCodeDetector", lambda: _OneReaderBroken(broken, PAYLOAD))

    assert decode_qr_image(qr_image(PAYLOAD)) == PAYLOAD


def test_both_readers_failing_is_an_unreadable_image(
    qr_image: QrImage, monkeypatch: pytest.MonkeyPatch
) -> None:
    class Broken:
        def detectAndDecodeMulti(self, image):  # noqa: N802
            raise cv2.error("assertion failed")

        def detectAndDecode(self, image):  # noqa: N802
            raise cv2.error("assertion failed")

    monkeypatch.setattr(cv2, "QRCodeDetector", Broken)

    with pytest.raises(InvalidImageError, match="could not be scanned"):
        decode_qr_image(qr_image(PAYLOAD))


# --- transparency -------------------------------------------------------------------------


def _transparent_png(payload: str, mode: str, qr_image: QrImage) -> bytes:
    """A QR whose white background is fully transparent and stored as black (RGB 0)."""
    pixels = np.array(Image.open(io.BytesIO(qr_image(payload))).convert("RGBA"))
    transparent_black = np.zeros_like(pixels)
    transparent_black[pixels[:, :, 0] < 128] = (0, 0, 0, 255)  # keep the dark modules opaque
    image = Image.fromarray(transparent_black, "RGBA")
    if mode == "LA":  # grey + alpha, PNG colour type 4
        image = image.convert("LA")
    buffer = io.BytesIO()
    image.save(buffer, "PNG")
    return buffer.getvalue()


@pytest.mark.parametrize("mode", ["RGBA", "LA"])
def test_a_qr_with_a_transparent_background_still_decodes(qr_image: QrImage, mode: str) -> None:
    # OpenCV's colour decode drops alpha and would turn the transparent black into a black square.
    data = _transparent_png(PAYLOAD, mode, qr_image)

    assert decode_qr_image(data) == PAYLOAD


def test_an_opaque_rgba_png_decodes_unchanged(qr_image: QrImage) -> None:
    rgba = Image.open(io.BytesIO(qr_image(PAYLOAD))).convert("RGBA")
    buffer = io.BytesIO()
    rgba.save(buffer, "PNG")

    assert decode_qr_image(buffer.getvalue()) == PAYLOAD


def _png_with_transparency(payload: str, mode: str, qr_image: QrImage) -> bytes:
    """A PNG whose background is marked transparent by a tRNS entry (palette or greyscale).

    In the palette variant the transparent background entry is stored as black, so a decoder that
    ignores transparency sees an all-black image; that is the case flattening has to handle.
    """
    grey = np.array(Image.open(io.BytesIO(qr_image(payload))).convert("L"))
    buffer = io.BytesIO()
    if mode == "P":
        indexed = Image.fromarray((grey < 128).astype(np.uint8), "P")  # 1 = module, 0 = background
        indexed.putpalette([0, 0, 0, 0, 0, 0])  # both entries are black
        indexed.save(buffer, "PNG", transparency=0)  # entry 0 (the background) is transparent
    else:
        Image.fromarray(grey, "L").save(buffer, "PNG", transparency=255)  # white = transparent
    return buffer.getvalue()


@pytest.mark.parametrize("mode", ["P", "L"])
def test_png_transparency_given_by_a_trns_entry_is_flattened_too(
    qr_image: QrImage, mode: str
) -> None:
    data = _png_with_transparency(PAYLOAD, mode, qr_image)

    with Image.open(io.BytesIO(data)) as check:
        assert "transparency" in check.info  # the fixture really is a tRNS image
    assert decode_qr_image(data) == PAYLOAD


def test_warm_up_drops_the_secrets_from_the_worker_environment(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    for name in WORKER_SECRET_ENV_VARS:
        monkeypatch.setenv(name, "secret-value-for-test")
    monkeypatch.setenv("FW_APP_MODE_MARKER", "kept")

    warm_up()

    assert not any(name in os.environ for name in WORKER_SECRET_ENV_VARS)
    assert os.environ["FW_APP_MODE_MARKER"] == "kept"  # only the known secrets are removed


def test_check_upload_is_the_cheap_precheck_the_api_runs_before_taking_a_worker() -> None:
    check_upload(b"\x89PNG\r\n\x1a\n" + bytes(10))  # signature and size only: no decoding
    with pytest.raises(InvalidImageError, match="empty"):
        check_upload(b"")
    with pytest.raises(InvalidImageError, match="too large"):
        check_upload(b"\x89PNG\r\n\x1a\n" + bytes(MAX_UPLOAD_BYTES))
    with pytest.raises(InvalidImageError, match="PNG and JPEG"):
        check_upload(b"GIF89a")


# --- images that cannot give one payload --------------------------------------------------


@pytest.mark.parametrize("optimize", [0, 20], ids=["byte-mode", "mixed-mode"])
def test_two_different_codes_are_refused(
    two_codes_image: Callable[..., bytes], optimize: int
) -> None:
    # In byte mode OpenCV reads one code and reports the other as detected but unreadable; in
    # mixed mode it reads both. Either way the answer must not be "the first code".
    other = encode_vietqr("970436", "9990000000003", amount=5000)

    with pytest.raises(InvalidImageError, match="more than one"):
        decode_qr_image(two_codes_image(PAYLOAD, other, optimize=optimize))


def test_an_image_without_a_code_is_refused() -> None:
    with pytest.raises(InvalidImageError, match="No readable QR"):
        decode_qr_image(_blank_png(400, 400))


def test_a_damaged_code_is_refused(qr_image: QrImage) -> None:
    image = Image.open(io.BytesIO(qr_image(PAYLOAD))).convert("L")
    width, height = image.size
    for x in range(width):  # wipe the middle third: too much damage for error correction
        for y in range(height // 3, 2 * height // 3):
            image.putpixel((x, y), 255)
    buffer = io.BytesIO()
    image.save(buffer, "PNG")

    with pytest.raises(InvalidImageError, match="No readable QR"):
        decode_qr_image(buffer.getvalue())


@pytest.mark.parametrize(
    ("data", "match"),
    [
        (b"", "empty"),
        (b"not an image at all", "PNG and JPEG"),
        (b"GIF89a" + bytes(100), "PNG and JPEG"),
        (b"RIFF\x00\x00\x00\x00WEBPVP8 " + bytes(100), "PNG and JPEG"),
        (b"BM" + bytes(100), "PNG and JPEG"),
        (b"%PDF-1.7 " + bytes(100), "PNG and JPEG"),
    ],
)
def test_empty_or_unsupported_input_is_refused(data: bytes, match: str) -> None:
    with pytest.raises(InvalidImageError, match=match):
        decode_qr_image(data)


def test_a_png_signature_followed_by_garbage_is_refused() -> None:
    with pytest.raises(InvalidImageError, match="could not be read"):
        decode_qr_image(b"\x89PNG\r\n\x1a\n" + b"garbage" * 50)


def test_a_jpeg_signature_followed_by_garbage_is_refused() -> None:
    with pytest.raises(InvalidImageError, match="could not be read"):
        decode_qr_image(b"\xff\xd8\xff\xe0" + b"garbage" * 50)


@pytest.mark.parametrize("keep", [8, 33, 100, 300])
def test_a_truncated_png_is_refused(qr_image: QrImage, keep: int) -> None:
    with pytest.raises(InvalidImageError):
        decode_qr_image(qr_image(PAYLOAD)[:keep])


def test_a_file_one_byte_over_the_size_limit_is_refused_before_any_decoding() -> None:
    data = b"\x89PNG\r\n\x1a\n" + bytes(MAX_UPLOAD_BYTES - 7)  # exactly one byte over

    assert len(data) == MAX_UPLOAD_BYTES + 1
    with pytest.raises(InvalidImageError, match="too large"):
        decode_qr_image(data)


def test_a_file_exactly_at_the_size_limit_passes_the_size_check() -> None:
    data = b"\x89PNG\r\n\x1a\n" + bytes(MAX_UPLOAD_BYTES - 8)

    assert len(data) == MAX_UPLOAD_BYTES
    with pytest.raises(InvalidImageError, match="could not be read"):  # not "too large"
        decode_qr_image(data)


def test_a_small_file_with_too_many_pixels_is_refused() -> None:
    data = _png_claiming_size(5000, 5000)  # 25 million pixels claimed by a ~60 byte file

    assert len(data) < 100
    with pytest.raises(InvalidImageError, match="too many pixels"):
        decode_qr_image(data)


def test_a_decompression_bomb_header_is_refused() -> None:
    data = _png_claiming_size(30000, 30000)  # 900 million pixels: Pillow's own bomb check trips

    with pytest.raises(InvalidImageError, match="too many pixels"):
        decode_qr_image(data)


def test_an_image_exactly_at_the_pixel_limit_is_accepted_by_the_pixel_check() -> None:
    data = _blank_png(4000, 4000)  # MAX_IMAGE_PIXELS exactly

    assert MAX_IMAGE_PIXELS == 4000 * 4000
    with pytest.raises(InvalidImageError, match="No readable QR"):  # decoded, nothing found
        decode_qr_image(data)


# --- privacy ------------------------------------------------------------------------------


@pytest.mark.parametrize(
    "data",
    [
        b"",
        b"junk",
        b"\x89PNG\r\n\x1a\n" + b"x" * 50,
        _blank_png(400, 400),
        _png_claiming_size(5000, 5000),
    ],
)
def test_error_messages_never_echo_content(data: bytes) -> None:
    with pytest.raises(InvalidImageError) as excinfo:
        decode_qr_image(data)

    assert not any(secret in str(excinfo.value) for secret in FORBIDDEN_IN_MESSAGES)


def test_decoding_logs_nothing(qr_image: QrImage, caplog: pytest.LogCaptureFixture) -> None:
    with caplog.at_level(logging.DEBUG):
        decode_qr_image(qr_image(PAYLOAD))

    assert PAYLOAD not in caplog.text
    assert "9990000000001" not in caplog.text
