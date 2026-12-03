"""T-35a: the deployment kit keeps its security properties (static checks, no Docker needed).

The built image itself is audited by hand (README_DEPLOY.md); these tests stop silent regressions.
"""

import re
from pathlib import Path

import pytest

import fraudweave.config as fw_config

DEPLOY = Path(__file__).resolve().parents[3] / "deploy"

pytestmark = pytest.mark.skipif(not DEPLOY.is_dir(), reason="deploy/ is only in the monorepo")


def _read(name: str) -> str:
    return (DEPLOY / name).read_text(encoding="utf-8")


def _directives(name: str) -> list[str]:
    return [line.strip() for line in _read(name).splitlines() if not line.strip().startswith("#")]


def test_the_build_context_is_deny_by_default_and_excludes_secrets_and_data() -> None:
    lines = _directives("Dockerfile.dockerignore")

    assert lines.index("*") < lines.index("!safetransfer")
    for pattern in ["**/.env", "**/.env.*", "**/.venv", "**/*.zip", "**/*.dump"]:
        assert pattern in lines
    assert "safetransfer/data/local" in lines
    assert "!discord" not in lines


@pytest.mark.parametrize("name", ["nginx.conf.example", "nginx.docker.conf.example"])
def test_nginx_overwrites_the_forwarded_address(name: str) -> None:
    lines = _directives(name)

    assert "proxy_set_header X-Forwarded-For $remote_addr;" in lines
    assert not any("$proxy_add_x_forwarded_for" in line for line in lines)
    assert any("Strict-Transport-Security" in line for line in lines)


def test_the_api_runs_one_worker_and_trusts_only_the_configured_proxy() -> None:
    dockerfile = _read("Dockerfile")
    compose = _read("docker-compose.yml")

    assert '"--workers", "1"' in dockerfile
    assert '"--proxy-headers"' in dockerfile and "--forwarded-allow-ips" not in dockerfile
    assert "FORWARDED_ALLOW_IPS: ${FW_FORWARDED_ALLOW_IPS:-172.30.57.1}" in compose
    assert '"*"' not in compose
    assert '"127.0.0.1:${FW_API_PORT:-8000}:8000"' in compose
    assert compose.count("ports:") == 1  # Postgres is never published


def test_the_env_example_is_safe_by_default_and_names_only_known_settings() -> None:
    values = dict(
        line.split("=", 1)
        for line in _read(".env.example").splitlines()
        if re.match(r"^[A-Z][A-Z0-9_]*=", line)
    )
    known = {v for k, v in vars(fw_config).items() if k.endswith("_ENV") and isinstance(v, str)}
    known |= set(fw_config.WEB_LIMIT_ENVS.values())
    known |= {"APP_MODE", "DATABASE_URL", "FW_HMAC_KEY", "POSTGRES_PASSWORD"}

    unknown = {
        name
        for name in values
        if name not in known
        and not name.startswith(("FW_GUARDIAN_", "FW_SCREEN_", "FW_FORWARDED", "FW_DOCKER"))
    }
    assert unknown == set()
    assert values["FW_LOOKUP_SHOW_NAME"] == "off"
    assert values["FW_API_DOCS"] == "off"
    assert values["FW_CASSO_APP_SECRET"] == "" and values["FW_WEB_TEST_SESSION_SECRET"] == ""
    assert "@db:5432" in values["DATABASE_URL"]
