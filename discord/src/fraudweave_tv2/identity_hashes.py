# Vendored from monorepo commit be3ad331ac03152015ab038c873e68d974faa188.
# Upstream blob: f4e209a1fcc13eab55d53bd67da4a7480b25e29e.
"""Discord identity hashes: guild_hash, member_hash, reporter_hash, channel_hash (T-37, T-37b,
D-078, D-084, D-095, K01).

This file is standalone on purpose: standard library only, no import from `fraudweave`, so the
Discord bot can vendor this single file (plus fixture IH01) without installing the backend.

Formula (ASCII bytes, canonical decimal IDs, see below):

    msg(domain, ids...) = "fw-id:v1:" + domain + ":" + ":".join(canonical ids)
    digest              = hex(HMAC_SHA256(key, msg))[:32]            (128 bit, lowercase)

    guild_hash(guild_id, key)            = "g_" + digest("guild",    guild_id)
    member_hash(guild_id, user_id, key)  = "m_" + digest("member",   guild_id, user_id)
    reporter_hash(user_id, key)          = "r_" + digest("reporter", user_id)
    channel_hash(guild_id, channel_id, key) = "c_" + digest("channel", guild_id, channel_id)

Scopes:
- `member_hash` is per guild: the same user in two guilds gets two different hashes. It is used
  for group anchors and for `set_by_hash`.
- `channel_hash` is per guild: it takes the guild ID as well, so the same channel ID in two
  guilds gives two different hashes.
- `reporter_hash` is global (it takes no guild): it exists only to count distinct reporters of
  evidence, and must not be used for anything else.

Canonical Discord ID: a decimal ASCII string matching ^[1-9][0-9]{0,19}$ with a value of at most
2**64 - 1 (a snowflake is a uint64), or a positive `int` (never `bool`) that renders to one. `123`
and "123" give the same hash. Strings are never trimmed or repaired.

Key rules: the key comes from FW_IDENTITY_HMAC_KEY, which is separate from FW_HMAC_KEY (the
recipient_key key); this module never reads or compares FW_HMAC_KEY. Surrounding whitespace is
stripped, at least 32 characters are required, and the text is used as-is as UTF-8 bytes (it is
not hex-decoded). Never rotate the key while demo data exists: every stored hash would change.

These hashes are identifiers, not authentication or authorization credentials. The bot must still
check Discord permissions itself.

sender_hash is not a separate function: callers use the exact value of
member_hash(guild_id, user_id) (prefix `m_`, per-guild scope). Do not create a "sender" domain.

Nothing here logs, caches or performs I/O beyond reading the environment mapping it is given.
Error messages are fixed strings: they never contain an ID or the key.
"""

import hashlib
import hmac
import os
import re
from collections.abc import Mapping

IDENTITY_KEY_ENV = "FW_IDENTITY_HMAC_KEY"
# Same bar as FW_HMAC_KEY; it only blocks placeholders such as "change-me".
MIN_IDENTITY_KEY_LENGTH = 32

_FORMAT_VERSION = "fw-id:v1"
_CANONICAL_ID_RE = re.compile(r"[1-9][0-9]{0,19}", re.ASCII)
_UINT64_MAX = 2**64 - 1


class InvalidIdentityKeyError(ValueError):
    """FW_IDENTITY_HMAC_KEY is missing, too short, or an empty key was passed."""


class InvalidDiscordIdError(ValueError):
    """The value is not a canonical Discord ID (positive uint64 as decimal ASCII)."""


def identity_key_from_env(environ: Mapping[str, str] | None = None) -> bytes:
    """Read FW_IDENTITY_HMAC_KEY and return its UTF-8 bytes (used as-is, not hex-decoded)."""
    env = os.environ if environ is None else environ
    value = env.get(IDENTITY_KEY_ENV, "").strip()
    if len(value) < MIN_IDENTITY_KEY_LENGTH:
        raise InvalidIdentityKeyError(
            f"{IDENTITY_KEY_ENV} must be set to at least {MIN_IDENTITY_KEY_LENGTH} characters"
        )
    return value.encode("utf-8")


def _canonical_id(value: object) -> str:
    """Return the canonical decimal string of a Discord ID or raise InvalidDiscordIdError."""
    if isinstance(value, bool):
        raise InvalidDiscordIdError("invalid Discord ID")
    if isinstance(value, int):
        # Range first: str() of a huge int raises a plain ValueError (digit limit).
        if not 0 < value <= _UINT64_MAX:
            raise InvalidDiscordIdError("invalid Discord ID")
        text = str(value)
    elif isinstance(value, str):
        text = value
    else:
        raise InvalidDiscordIdError("invalid Discord ID")
    if not _CANONICAL_ID_RE.fullmatch(text) or int(text) > _UINT64_MAX:
        raise InvalidDiscordIdError("invalid Discord ID")
    return text


def _digest(domain: str, ids: tuple[object, ...], key: bytes) -> str:
    if not key:
        raise InvalidIdentityKeyError("empty identity key")
    canonical = [_canonical_id(i) for i in ids]
    message = f"{_FORMAT_VERSION}:{domain}:{':'.join(canonical)}"
    return hmac.new(key, message.encode("ascii"), hashlib.sha256).hexdigest()[:32]


def guild_hash(guild_id: int | str, key: bytes) -> str:
    """Return the `g_` hash of a Discord guild ID."""
    return "g_" + _digest("guild", (guild_id,), key)


def member_hash(guild_id: int | str, user_id: int | str, key: bytes) -> str:
    """Return the per-guild `m_` hash of a member (anchors and `set_by_hash`)."""
    return "m_" + _digest("member", (guild_id, user_id), key)


def channel_hash(guild_id: int | str, channel_id: int | str, key: bytes) -> str:
    """Return the per-guild `c_` hash of a Discord channel."""
    return "c_" + _digest("channel", (guild_id, channel_id), key)


def reporter_hash(user_id: int | str, key: bytes) -> str:
    """Return the global `r_` hash of a user, for counting distinct evidence reporters only."""
    return "r_" + _digest("reporter", (user_id,), key)
