from __future__ import annotations

import logging
from pathlib import Path

from dotenv import load_dotenv

from fraudweave_tv2.bot import FraudWeaveBot
from fraudweave_tv2.config import Settings
from fraudweave_tv2.services import BotServices


def main() -> None:
    project_root = Path(__file__).resolve().parents[2]
    load_dotenv(dotenv_path=project_root / ".env", override=False)
    logging.basicConfig(
        level=logging.INFO,
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    settings = Settings.from_env()
    bot = FraudWeaveBot(BotServices.create(settings))
    bot.run(settings.discord_token, log_handler=None)


if __name__ == "__main__":
    main()
