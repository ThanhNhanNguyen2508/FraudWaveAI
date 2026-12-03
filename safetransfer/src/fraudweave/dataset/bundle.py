"""The encrypted deployment data bundle (T-35a, D-126).

Real datasets never enter Git in the clear. `FraudWave_Deployment_Data.zip` holds a short README,
a public manifest (versions, counts, checksums of whole files) and `payload.bin`: an inner ZIP of
the approved datasets, encrypted with AES-256-GCM under a key derived from a passphrase (scrypt).
The header (parameters, salt, nonce) is authenticated, so any change to it or to the ciphertext is
rejected. Nothing here logs, prints or puts file content or the passphrase into an error.

Payload layout: MAGIC | one JSON header line | ciphertext+tag.
The `cryptography` library is an optional dependency (`fraudweave[deploy]`), imported on use.
"""

import hashlib
import io
import json
import secrets
import zipfile
from collections.abc import Mapping
from pathlib import Path

MAGIC = b"FWDB1\n"
FORMAT_VERSION = 1
# Fixed on purpose: parameters read from a file must never let it choose a weak or huge KDF.
SCRYPT_N = 2**17
SCRYPT_R = 8
SCRYPT_P = 1
SALT_BYTES = 16
NONCE_BYTES = 12
MIN_PASSPHRASE_CHARS = 20
MAX_BUNDLE_BYTES = 20 * 1024 * 1024
MAX_UNPACKED_BYTES = 50 * 1024 * 1024
MAX_FILES = 1000

PAYLOAD_NAME = "payload.bin"
MANIFEST_NAME = "DATA_MANIFEST.json"
README_NAME = "README_DATA.md"
OUTER_NAMES = (README_NAME, MANIFEST_NAME, PAYLOAD_NAME)
# Inside the payload: sha256 of every other file, so it never has to be published.
INNER_MANIFEST = "inner_manifest.json"
ALLOWED_ROOTS = ("t34/", "t43/")


class BundleError(ValueError):
    """The bundle or the passphrase is not acceptable. Messages never contain data."""


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def check_passphrase(passphrase: str) -> None:
    if len(passphrase) < MIN_PASSPHRASE_CHARS:
        raise BundleError(f"the passphrase must have at least {MIN_PASSPHRASE_CHARS} characters")


def safe_member_name(name: str) -> bool:
    """A relative POSIX path under one of the allowed roots, with nothing that can escape."""
    if not name.startswith(ALLOWED_ROOTS) or "\\" in name or ":" in name or "\0" in name:
        return False
    return all(part not in ("", ".", "..") for part in name.split("/"))


def _cipher(passphrase: str, salt: bytes):
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
        from cryptography.hazmat.primitives.kdf.scrypt import Scrypt
    except ImportError:
        raise BundleError("install the deploy extra: uv sync --extra deploy") from None
    kdf = Scrypt(salt=salt, length=32, n=SCRYPT_N, r=SCRYPT_R, p=SCRYPT_P)
    return AESGCM(kdf.derive(passphrase.encode("utf-8")))


def _zip_files(files: Mapping[str, bytes]) -> bytes:
    buffer = io.BytesIO()
    with zipfile.ZipFile(buffer, "w", zipfile.ZIP_DEFLATED) as archive:
        for name in sorted(files):
            archive.writestr(zipfile.ZipInfo(name), files[name], zipfile.ZIP_DEFLATED)
    return buffer.getvalue()


def seal(files: Mapping[str, bytes], passphrase: str) -> bytes:
    """Encrypt `{relative path: content}` into the payload format."""
    check_passphrase(passphrase)
    if not files or not all(safe_member_name(name) for name in files):
        raise BundleError("every file must be a safe path under t34/ or t43/")
    content = dict(files)
    inner = {name: sha256_hex(data) for name, data in sorted(files.items())}
    content[INNER_MANIFEST] = json.dumps(inner, indent=1).encode("utf-8")
    salt, nonce = secrets.token_bytes(SALT_BYTES), secrets.token_bytes(NONCE_BYTES)
    header = (
        json.dumps(
            {
                "version": FORMAT_VERSION,
                "cipher": "AES-256-GCM",
                "kdf": "scrypt",
                "n": SCRYPT_N,
                "r": SCRYPT_R,
                "p": SCRYPT_P,
                "salt": salt.hex(),
                "nonce": nonce.hex(),
            },
            sort_keys=True,
        ).encode("ascii")
        + b"\n"
    )
    aad = MAGIC + header
    return aad + _cipher(passphrase, salt).encrypt(nonce, _zip_files(content), aad)


def _parse_header(payload: bytes) -> tuple[bytes, bytes, bytes, bytes]:
    if not payload.startswith(MAGIC):
        raise BundleError("this is not a FraudWave data payload")
    end = payload.find(b"\n", len(MAGIC))
    if end < 0 or end > len(MAGIC) + 1024:
        raise BundleError("the payload header is damaged")
    try:
        header = json.loads(payload[len(MAGIC) : end])
        if header["version"] != FORMAT_VERSION:
            raise BundleError("this payload format version is not supported")
        fixed = (header["cipher"], header["kdf"], header["n"], header["r"], header["p"])
        salt, nonce = bytes.fromhex(header["salt"]), bytes.fromhex(header["nonce"])
    except (KeyError, TypeError, ValueError, UnicodeDecodeError) as exc:
        if isinstance(exc, BundleError):
            raise
        raise BundleError("the payload header is damaged") from None
    if fixed != ("AES-256-GCM", "scrypt", SCRYPT_N, SCRYPT_R, SCRYPT_P):
        raise BundleError("the payload uses parameters this version does not accept")
    if len(salt) != SALT_BYTES or len(nonce) != NONCE_BYTES:
        raise BundleError("the payload header is damaged")
    return payload[: end + 1], salt, nonce, payload[end + 1 :]


def _unzip(data: bytes) -> dict[str, bytes]:
    try:
        with zipfile.ZipFile(io.BytesIO(data)) as archive:
            infos = archive.infolist()
            names = [info.filename for info in infos]
            if len(infos) > MAX_FILES or sum(i.file_size for i in infos) > MAX_UNPACKED_BYTES:
                raise BundleError("the payload is larger than a dataset bundle can be")
            if len(set(names)) != len(names) or not all(
                n == INNER_MANIFEST or safe_member_name(n) for n in names
            ):
                raise BundleError("the payload contains an unsafe or repeated path")
            return {info.filename: archive.read(info) for info in infos}
    except zipfile.BadZipFile:
        raise BundleError("the decrypted payload is not a valid archive") from None


def open_payload(payload: bytes, passphrase: str) -> dict[str, bytes]:
    """Decrypt and verify; returns `{relative path: content}` held in memory only."""
    check_passphrase(passphrase)
    if len(payload) > MAX_BUNDLE_BYTES:
        raise BundleError("the payload is larger than a dataset bundle can be")
    aad, salt, nonce, ciphertext = _parse_header(payload)
    cipher = _cipher(passphrase, salt)
    from cryptography.exceptions import InvalidTag

    try:
        plain = cipher.decrypt(nonce, ciphertext, aad)
    except (InvalidTag, ValueError):
        raise BundleError("wrong passphrase, or the payload was modified") from None
    files = _unzip(plain)
    try:
        inner = json.loads(files.pop(INNER_MANIFEST))
    except (KeyError, ValueError):
        raise BundleError("the payload has no readable file list") from None
    if not isinstance(inner, dict) or set(inner) != set(files):
        raise BundleError("the payload file list does not match its content")
    if any(sha256_hex(files[name]) != digest for name, digest in inner.items()):
        raise BundleError("a file in the payload does not match its checksum")
    return files


def read_bundle(archive_path: Path) -> tuple[dict, bytes]:
    """The public manifest and the (still encrypted) payload of a bundle archive."""
    try:
        if archive_path.stat().st_size > MAX_BUNDLE_BYTES:
            raise BundleError("the archive is larger than a dataset bundle can be")
        with zipfile.ZipFile(archive_path) as archive:
            if sorted(archive.namelist()) != sorted(OUTER_NAMES):
                raise BundleError("the archive must hold exactly the README, manifest and payload")
            manifest = json.loads(archive.read(MANIFEST_NAME))
            payload = archive.read(PAYLOAD_NAME)
    except (OSError, zipfile.BadZipFile, ValueError) as exc:
        if isinstance(exc, BundleError):
            raise
        raise BundleError("the bundle archive cannot be read") from None
    if not isinstance(manifest, dict) or manifest.get("payload_sha256") != sha256_hex(payload):
        raise BundleError("the payload does not match the public manifest")
    return manifest, payload


def write_bundle(archive_path: Path, readme: str, manifest: dict, payload: bytes) -> None:
    manifest = {**manifest, "payload_sha256": sha256_hex(payload)}
    archive_path.parent.mkdir(parents=True, exist_ok=True)
    with zipfile.ZipFile(archive_path, "w", zipfile.ZIP_STORED) as archive:
        archive.writestr(README_NAME, readme.encode("utf-8"))
        archive.writestr(MANIFEST_NAME, json.dumps(manifest, indent=2, sort_keys=True) + "\n")
        archive.writestr(PAYLOAD_NAME, payload)


def extract(files: Mapping[str, bytes], destination: Path) -> None:
    """Write already verified files under `destination` (created private where the OS allows)."""
    destination.mkdir(parents=True, exist_ok=True, mode=0o700)
    root = destination.resolve()
    for name, data in files.items():
        if not safe_member_name(name):
            raise BundleError("the payload contains an unsafe path")
        target = (root / name).resolve()
        if not target.is_relative_to(root):
            raise BundleError("the payload contains an unsafe path")
        target.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        target.write_bytes(data)
