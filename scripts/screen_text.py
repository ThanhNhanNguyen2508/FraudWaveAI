"""Screen messages from the command line with the real model and a JSON registry (no DB, no API).

    uv run python scripts/screen_text.py --text "VIETCOMBANK: ... diem-vn-vcbank[.]com"
    uv run python scripts/screen_text.py --file messages.txt      # one message per line

Uses a fixed throw-away HMAC key unless FW_HMAC_KEY is set, so recipient keys printed here only
match TV3 when FW_HMAC_KEY is the shared one.
"""

import argparse
import json
import os
import sys
from pathlib import Path

from fraudweave_guardian.claim_frame import TorchClaimFramePredictor, model_dir_from_env
from fraudweave_guardian.contracts import ScreenRequest
from fraudweave_guardian.engine import GuardianEngine
from fraudweave_guardian.registry import JsonDirectory

ROOT = Path(__file__).resolve().parents[1]
CLI_KEY = b"guardian-cli-local-key-not-for-production-0000"


class _PrintCache:
    def put(self, screening_id, context, now):  # noqa: ANN001
        pass


def build_engine(mode: str = "demo") -> GuardianEngine:
    key = os.environ.get("FW_HMAC_KEY", "").strip().encode() or CLI_KEY
    directory = JsonDirectory.from_files(
        ROOT / "data/registry/guardian-demo-orgs.json",
        key,
        include_synthetic=mode == "demo",
        groups_file=ROOT / "data/registry/guardian-demo-groups.json",
    )
    return GuardianEngine(
        TorchClaimFramePredictor(model_dir_from_env()), directory, key, _PrintCache()
    )


def request_for(
    text: str, guild: str = "g_demo_lop5a", account_age: int | None = 400
) -> ScreenRequest:
    return ScreenRequest.model_validate(
        {
            "guild_hash": guild,
            "channel_hash": "c_cli",
            "message": {"text": text},
            "sender": {
                "sender_hash": "s_cli",
                "account_age_days": account_age,
                "joined_age_days": 100,
            },
        }
    )


def main() -> None:
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument("--text")
    group.add_argument("--file", type=Path)
    args = parser.parse_args()
    sys.stdout.reconfigure(encoding="utf-8")
    engine = build_engine()
    texts = (
        [args.text]
        if args.text
        else [line for line in args.file.read_text(encoding="utf-8").splitlines() if line.strip()]
    )
    for text in texts:
        result = engine.screen(request_for(text))
        print(json.dumps(result.model_dump(mode="json", exclude_none=True), ensure_ascii=False))


if __name__ == "__main__":
    main()
