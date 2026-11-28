"""Read the QR code out of an uploaded image (T-12, K02): bytes in, raw payload string out.

Only the pixels are handled here. Whether the text is a valid VietQR (CRC, bank, account) is
`parse_vietqr`'s job, so a non-VietQR code is returned as text and rejected one step later.

Uploads are untrusted, so the limits below are checked before the expensive work: the byte size
first, then the file signature, then the pixel count from the image header (a tiny PNG can claim
a billion pixels), and only then are the pixels decoded and scaled down. The limits are approved
as D-054. Every error message is fixed text: it never echoes file content, and the decoded
payload (which holds an account number) is never logged.

Known limit [CHƯA KIỂM CHỨNG on real bank-app QR images]: OpenCV reads a payload with non-ASCII
characters only when the image uses plain byte mode; images from encoders that mix numeric and
byte segments may come back unreadable, and the upload is then refused as `invalid_qr`.
"""

import io
import os
import warnings

import cv2
import numpy as np
from PIL import Image, UnidentifiedImageError

MAX_UPLOAD_BYTES = 5 * 1024 * 1024  # D-054: room for a phone photo, far above a QR screenshot
MAX_IMAGE_PIXELS = 16_000_000  # D-054: 4000 x 4000; a 12 MP phone photo (4032 x 3024) fits
# D-054: a decoded image is scaled down (keeping its aspect ratio) so its longer side is at most
# this many pixels. Detection time grows steeply with size: a noisy 9 MP photo took 6.5 s and 1.7 s
# after scaling. Cost: a QR code smaller than about 12% of the longer side may no longer be read.
MAX_LONG_SIDE = 1500
OPENCV_THREADS = 1  # per process; measured no gain from more, and two workers stay predictable
PNG_SIGNATURE = b"\x89PNG\r\n\x1a\n"
JPEG_SIGNATURE = b"\xff\xd8\xff"


# Each decoding worker is its own process that imports this module, so this caps its threads.
cv2.setNumThreads(OPENCV_THREADS)


class InvalidImageError(ValueError):
    """The upload cannot yield one QR payload (API error `invalid_qr`, HTTP 422)."""


def check_upload(data: bytes) -> None:
    """The cheap checks that need no image library: not empty, not too big, PNG or JPEG.

    Public so the API can refuse junk before it takes a decoder slot (and before a worker has to
    start) instead of spending a worker on it.
    """
    if not data:
        raise InvalidImageError("The image is empty")
    if len(data) > MAX_UPLOAD_BYTES:
        raise InvalidImageError("The image file is too large")
    if not data.startswith((PNG_SIGNATURE, JPEG_SIGNATURE)):
        raise InvalidImageError("Only PNG and JPEG images are supported")


def _check_pixel_count(data: bytes) -> bool:
    """Check the pixel count and report whether the image has transparency.

    Reads only the header: Pillow opens lazily, so nothing is decoded here.
    """
    try:
        with warnings.catch_warnings():
            # Pillow warns (and later raises) on huge images; the limit below is stricter.
            warnings.simplefilter("ignore", Image.DecompressionBombWarning)
            with Image.open(io.BytesIO(data)) as header:
                width, height = header.size
                # Alpha modes, and palette/grey/RGB PNGs with a tRNS transparency entry.
                transparent = header.mode in ("RGBA", "LA", "PA") or "transparency" in header.info
    except Image.DecompressionBombError:
        raise InvalidImageError("The image has too many pixels") from None
    except (UnidentifiedImageError, OSError, SyntaxError, ValueError):
        raise InvalidImageError("The image could not be read") from None
    if width * height > MAX_IMAGE_PIXELS:
        raise InvalidImageError("The image has too many pixels")
    return transparent


def _flatten_on_white(data: bytes) -> np.ndarray:
    """Decode an image with transparency onto a white background.

    OpenCV's colour decode drops the alpha channel, and a transparent pixel is usually stored as
    black, so a QR code exported with a transparent background would come out as a black square.
    """
    try:
        with Image.open(io.BytesIO(data)) as source:
            rgba = source.convert("RGBA")
        canvas = Image.new("RGBA", rgba.size, (255, 255, 255, 255))
        flat = Image.alpha_composite(canvas, rgba).convert("RGB")
    except (OSError, SyntaxError, ValueError):
        raise InvalidImageError("The image could not be read") from None
    return cv2.cvtColor(np.asarray(flat), cv2.COLOR_RGB2BGR)


def _decode_pixels(data: bytes, transparent: bool) -> np.ndarray:
    if transparent:
        return _flatten_on_white(data)
    try:
        image = cv2.imdecode(np.frombuffer(data, dtype=np.uint8), cv2.IMREAD_COLOR)
    except cv2.error:
        image = None
    if image is None:
        raise InvalidImageError("The image could not be read")
    return image


def _limit_size(image: np.ndarray) -> np.ndarray:
    """Scale the image down to MAX_LONG_SIDE on its longer side; smaller images pass unchanged."""
    height, width = image.shape[:2]
    scale = MAX_LONG_SIDE / max(height, width)
    if scale >= 1:
        return image
    size = (max(1, round(width * scale)), max(1, round(height * scale)))
    return cv2.resize(image, size, interpolation=cv2.INTER_AREA)


def _read_codes(image: np.ndarray) -> tuple[set[str], int, int]:
    """Return (distinct decoded texts, regions found by the multi reader, regions it failed on).

    Two readers are combined. The multi reader is what notices a second code, but on some larger
    codes it finds nothing where the single reader succeeds (seen with a 132-character payload),
    so neither alone is enough. The single reader returns nothing when an image holds several
    codes. The multi reader can also detect a second code and fail to decode it; that region is
    counted, because answering with only the first code would hide the other one.
    """
    detector = cv2.QRCodeDetector()
    regions: list[str] = []
    single = ""
    failures = 0
    # Each reader can raise a cv2.error (seen: a convexHull assertion on a very small code) where
    # the other one works, so one failure must not throw away the other's answer.
    try:
        _, texts, _, _ = detector.detectAndDecodeMulti(image)
        regions = list(texts or ())
    except cv2.error:
        failures += 1
    try:
        single, _, _ = detector.detectAndDecode(image)
    except cv2.error:
        failures += 1
    if failures == 2:
        raise InvalidImageError("The image could not be scanned")
    decoded = {text for text in (*regions, single) if text}
    return decoded, len(regions), sum(1 for text in regions if not text)


# Variables a decoding worker has no use for. It inherits the API's environment, so it drops the
# secrets first. This only limits what a compromised worker can read from its own environment: the
# API still unpickles whatever the worker sends back, so process isolation protects availability,
# not secrets (see api/qr_decoder.py).
WORKER_SECRET_ENV_VARS = (
    "FW_HMAC_KEY",
    "DATABASE_URL",
    "FW_TEST_DATABASE_URL",
    "API_KEYS",
    "POSTGRES_PASSWORD",
)


def warm_up() -> None:
    """First job of every decoding worker: load OpenCV and drop the secrets from its environment.

    Running it before the real job also lets a cold start (importing OpenCV, about a second) happen
    outside the decode time budget.
    """
    for name in WORKER_SECRET_ENV_VARS:
        os.environ.pop(name, None)
    cv2.QRCodeDetector()


def decode_qr_image(data: bytes) -> str:
    """Return the text of the single QR code in a PNG or JPEG image.

    Raises InvalidImageError for an oversized, unreadable or unsupported image, an image without
    a readable QR code, and an image with two different codes (it is ambiguous which one the
    user means, and a second code could be planted to mislead), including one whose second code
    was detected but could not be read. The same code printed twice is one code.
    """
    check_upload(data)
    transparent = _check_pixel_count(data)
    codes, regions, unreadable = _read_codes(_limit_size(_decode_pixels(data, transparent)))
    if not codes:
        raise InvalidImageError("No readable QR code was found in the image")
    if len(codes) > 1 or (regions > 1 and unreadable):
        raise InvalidImageError("The image contains more than one QR code")
    return next(iter(codes))
