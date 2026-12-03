"""Tests never build a real lookup provider from the developer's environment (D-116)."""

import os
import subprocess
import sys
from pathlib import Path

import pytest
from starlette.requests import Request

from conftest import lookup_env_names, scrub_lookup_env
from fraudweave.api.deps import get_account_lookup
from fraudweave.api.main import create_app
from fraudweave.config import LookupSettings, Settings, parse_lookup_settings
from fraudweave.safetransfer.account_lookup import (
    CassoAccountLookup,
    DisabledAccountLookup,
    GuardedAccountLookup,
    build_account_lookup,
)

FAKE = {
    "FW_LOOKUP_PROVIDER": "casso",
    "FW_CASSO_APP_ID": "fake-app-id",
    "FW_CASSO_APP_SECRET": "fake-secret-0123456789",
    "FW_CASSO_BASE_URL": "https://casso.invalid",
    "FW_LOOKUP_TOTAL_BUDGET": "100",
}


def test_lookup_env_names_cover_provider_and_credentials() -> None:
    names = lookup_env_names()
    assert set(FAKE) <= names and "FW_LOOKUP_TIMEOUT_MS" in names and "FW_LOOKUP_SHOW_NAME" in names


def test_the_environment_starts_without_any_lookup_variable() -> None:
    assert not [n for n in lookup_env_names() if n in os.environ]


def test_an_app_from_the_environment_gets_a_disabled_provider_even_if_casso_was_set(
    monkeypatch: pytest.MonkeyPatch, hmac_key: bytes
) -> None:
    # Model a `.env` that enables Casso, then run the scrub the autouse fixture runs.
    for name, value in FAKE.items():
        monkeypatch.setenv(name, value)
    scrub_lookup_env(monkeypatch)

    environment = {
        "FW_HMAC_KEY": hmac_key.decode(),
        "DATABASE_URL": "postgresql://u:p@localhost:1/none",
        "API_KEYS": "web:test-only-web-key-0123456789",
    } | {k: v for k, v in os.environ.items() if k.startswith(("FW_LOOKUP_", "FW_CASSO_"))}
    app = create_app(settings=Settings.from_env(environment))
    provider = get_account_lookup(Request({"type": "http", "app": app}))

    assert isinstance(provider, GuardedAccountLookup)
    assert isinstance(provider._inner, DisabledAccountLookup)  # noqa: SLF001
    assert not isinstance(provider._inner, CassoAccountLookup)  # noqa: SLF001


def test_build_account_lookup_still_builds_casso_from_explicit_settings() -> None:
    settings = parse_lookup_settings(FAKE)
    assert isinstance(settings, LookupSettings) and settings.provider == "casso"
    provider = build_account_lookup(settings)  # builds the object only; no network call
    assert isinstance(provider._inner, CassoAccountLookup)  # noqa: SLF001


LIVE_FLAG = "FW_CASSO_LIVE_TEST"


@pytest.mark.parametrize("live_flag", [None, "0", "1"], ids=["flag-absent", "flag-0", "flag-1"])
def test_the_autouse_fixture_scrubs_casso_set_in_the_parent_environment(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, live_flag: str | None
) -> None:
    """A real child pytest run, with the real conftest, sees none of the variables, whatever the
    live-test switch says (it is not a config setting, so it is scrubbed by its prefix)."""
    run = tmp_path / "run" / "tests"
    (run / "unit").mkdir(parents=True)
    (run / "conftest.py").write_text(
        Path(__file__).parents[1].joinpath("conftest.py").read_text("utf-8"), "utf-8"
    )
    (run / "unit" / "test_probe.py").write_text(
        "import os\n\n"
        "def test_probe():\n"
        "    leaked = [n for n in os.environ if n.startswith(('FW_LOOKUP_', 'FW_CASSO_'))]\n"
        "    assert leaked == []\n",
        "utf-8",
    )
    for name, value in FAKE.items():
        monkeypatch.setenv(name, value)
    if live_flag is None:
        monkeypatch.delenv(LIVE_FLAG, raising=False)
    else:
        monkeypatch.setenv(LIVE_FLAG, live_flag)
    monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

    done = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-p", "no:cacheprovider", str(run / "unit")],
        capture_output=True,
        text=True,
        cwd=tmp_path / "run",
        timeout=120,
        check=False,
    )

    assert done.returncode == 0, done.stdout[-800:]
    assert "1 passed" in done.stdout


@pytest.mark.parametrize(
    ("live_flag", "with_credentials"),
    [(None, True), ("0", True), ("1", False)],
    ids=["flag-absent", "flag-0", "flag-1-without-credentials"],
)
def test_the_live_casso_test_is_skipped_unless_fully_opted_in(
    tmp_path: Path, monkeypatch: pytest.MonkeyPatch, live_flag: str | None, with_credentials: bool
) -> None:
    """The only test that may call Casso skips in every non-opt-in case (never run with flag 1 and
    credentials here: that is the human live acceptance)."""
    tests = tmp_path / "run" / "tests"
    (tests / "integration").mkdir(parents=True)
    here = Path(__file__).parents[1]
    (tests / "conftest.py").write_text(here.joinpath("conftest.py").read_text("utf-8"), "utf-8")
    live = here / "integration" / "test_casso_live.py"
    (tests / "integration" / "test_casso_live.py").write_text(live.read_text("utf-8"), "utf-8")
    for name in [n for n in os.environ if n.startswith(("FW_LOOKUP_", "FW_CASSO_"))]:
        monkeypatch.delenv(name)
    if with_credentials:
        for name, value in {
            "FW_CASSO_APP_ID": "fake-app-id",
            "FW_CASSO_APP_SECRET": "fake-secret-0123456789",
            "FW_CASSO_LIVE_TEST_BIN": "970436",
            "FW_CASSO_LIVE_TEST_ACCOUNT": "9991000000042",
        }.items():
            monkeypatch.setenv(name, value)
    if live_flag is not None:
        monkeypatch.setenv(LIVE_FLAG, live_flag)
    monkeypatch.delenv("PYTEST_ADDOPTS", raising=False)

    done = subprocess.run(
        [sys.executable, "-m", "pytest", "-q", "-rs", "-p", "no:cacheprovider", str(tests)],
        capture_output=True,
        text=True,
        cwd=tmp_path / "run",
        timeout=120,
        check=False,
    )

    assert done.returncode == 0, done.stdout[-800:]
    assert "1 skipped" in done.stdout and "passed" not in done.stdout
