"""Scam DNA: a keyed, text-free fingerprint of a message's script.

Scammers rotate accounts and domains quickly but reuse the wording. A message is normalised (the
parts that rotate become placeholders), cut into 3-syllable shingles, each shingle is hashed with
a secret key, and a MinHash signature is kept. The signature estimates how similar two scripts
are; without the key nobody can test which words produced it, and the text itself is never stored.

Stdlib only: Guardians' mirror imports it as `fraudweave.common.scam_dna`, and FraudWave Atlas (a
separate environment) loads this same file, so there is one implementation.
"""

import base64
import binascii
import hashlib
import hmac
import random
import re
import struct
import unicodedata

NUM_PERM = 64
SHINGLE = 3  # syllables
MIN_SHINGLES = 8  # shorter messages are too generic to identify a script
SIGNATURE_CHARS = 344  # base64 of 64 x 4 bytes

_PRIME = (1 << 61) - 1
_rng = random.Random(20261215)  # public permutation constants; secrecy comes from the key
_PERMS = [(_rng.randrange(1, _PRIME), _rng.randrange(0, _PRIME)) for _ in range(NUM_PERM)]

_URL = re.compile(
    r"(?:(?:https?|hxxps?)://\S+)|(?<![@\w])(?:[a-z0-9-]+(?:\[\.\]|\.))+"
    r"(?:demo|com|vn|net|org|info|xyz|top|io|me|cc|online|site|shop|app|link|vip|club)(?:/\S*)?"
)
_BANK = re.compile(
    r"(?<!\w)(?:vietcombank|vcb|mbbank|mb|techcombank|tcb|acb|vpbank|vpb|tpbank|tpb|bidv|agribank|"
    r"vib|sacombank|stb|vietinbank|momo|zalopay)(?!\w)"
)
_MONEY = re.compile(
    r"(?<!\w)\d{1,3}(?:[.,]\d{3})+(?:\s?(?:đồng|vnđ|vnd|đ|d))?(?!\w)"
    r"|(?<!\w)\d+(?:[.,]\d+)?\s?"
    r"(?:triệu|trieu|tr|nghìn|nghin|ngàn|ngan|k|tỷ|ty|đồng|vnđ|vnd|đ)(?!\w)"
)
_PHONE = re.compile(
    r"(?<![\d+])(?:(?:\+?84|0)[35789](?:[ .-]?\d){8}|1[89]00(?:[ .-]?\d){4,6})(?!\d)"
)
_ACCOUNT = re.compile(r"(?<!\d)\d(?:[ .-]?\d){7,18}(?!\d)")
_NUMBER = re.compile(r"\d+(?:[.,:/]\d+)*%?")
_EMOJI = re.compile("[\U0001f000-\U0001faff☀-➿⬀-⯿️‍]+")
_PUNCT = re.compile(r"[^\w<>]+")


def fold(text: str) -> str:
    """Drop Vietnamese diacritics: scammers and victims often type without them."""
    decomposed = unicodedata.normalize("NFD", text.replace("đ", "d").replace("Đ", "D"))
    return "".join(c for c in decomposed if unicodedata.category(c) != "Mn")


def normalize(text: str) -> tuple[str, str]:
    """Return (with diacritics, without) with the rotating parts replaced by placeholders."""
    out = unicodedata.normalize("NFC", text).lower()
    for pattern, token in (
        (_URL, "<url>"),
        (_PHONE, "<phone>"),
        (_MONEY, "<money>"),
        (_ACCOUNT, "<acct>"),
        (_BANK, "<bank>"),
        (_NUMBER, "<num>"),
        (_EMOJI, "<emo>"),
    ):
        out = pattern.sub(f" {token} ", out)
    out = " ".join(_PUNCT.sub(" ", out).split())
    return out, fold(out)


def shingles(text: str) -> set[str]:
    # the folded form is the one compared, so typing with or without diacritics matches
    words = [w for w in normalize(text)[1].split() if w != "<emo>"]
    return {" ".join(words[i : i + SHINGLE]) for i in range(len(words) - SHINGLE + 1)}


def signature(text: str, key: bytes) -> str | None:
    """Keyed MinHash of the script, base64; None when the message is too short to mean much."""
    grams = shingles(text)
    if len(grams) < MIN_SHINGLES:
        return None
    hashed = [int.from_bytes(hmac.new(key, g.encode(), hashlib.sha256).digest()[:8]) for g in grams]
    mins = [min((a * x + b) % _PRIME for x in hashed) & 0xFFFFFFFF for a, b in _PERMS]
    return base64.b64encode(struct.pack(f">{NUM_PERM}I", *mins)).decode()


def decode(sig: str) -> tuple[int, ...]:
    """The signature's values; raises ValueError for anything that is not a signature."""
    try:
        raw = base64.b64decode(sig, validate=True)
    except (binascii.Error, TypeError) as exc:
        raise ValueError("not a script signature") from exc
    if len(raw) != NUM_PERM * 4:
        raise ValueError("not a script signature")
    return struct.unpack(f">{NUM_PERM}I", raw)


def similarity(a: tuple[int, ...], b: tuple[int, ...]) -> float:
    """Estimated Jaccard similarity of the two shingle sets."""
    return sum(x == y for x, y in zip(a, b, strict=True)) / NUM_PERM


def bands(values: tuple[int, ...], rows: int = 2) -> list[tuple[int, ...]]:
    """LSH buckets: two signatures sharing any one are worth comparing."""
    return [(i, *values[i : i + rows]) for i in range(0, NUM_PERM, rows)]
