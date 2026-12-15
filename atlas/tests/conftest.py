"""Tests must not read the developer's keys or write an event log next to the source."""

import os

for name in [n for n in os.environ if n.startswith("ATLAS_") or n == "FW_HMAC_KEY"]:
    del os.environ[name]
os.environ["ATLAS_DATA_DIR"] = "off"
