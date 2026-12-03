"""Pure check for a public source link, shared by evidence ingestion and the dataset importer.

No dependency on the API layer: callers turn a False into their own error, so the URL is never
echoed. Rejected: credentials, query string, fragment, whitespace/control characters, a missing
host, a scheme other than http(s). The path is kept because it is the provenance of the evidence.
LIMITATION: a path can still hold an identifier (for example a profile id), and URL parsing
cannot find every kind of personal data, so callers must still send public warning pages only.
"""

from urllib.parse import urlsplit

MAX_SOURCE_URL = 2048


def is_acceptable_public_url(url: str, *, https_only: bool = False) -> bool:
    # printable ASCII only: no control, format (RTL override, zero-width) or look-alike
    # characters that would make the shown link differ from the real one
    if len(url) > MAX_SOURCE_URL or not all(33 <= ord(c) < 127 for c in url):
        return False
    try:
        parts = urlsplit(url)
        host, _port = parts.hostname, parts.port  # `port` raises ValueError when not a number
    except ValueError:
        return False
    schemes = ("https",) if https_only else ("http", "https")
    if parts.scheme not in schemes or not host:
        return False
    # a query or fragment always shows up as "?" or "#", even when empty, so checking the raw text
    # is enough and cannot be bypassed by how urlsplit reads it
    return not ({"@", "\\", "%"} & set(parts.netloc) or "?" in url or "#" in url)
