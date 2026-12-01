# AGENTS.md — FraudWeave SafeTransfer repo

Guide for teammates and coding agents working in this repository.

## Layout
- `src/fraudweave/api/` FastAPI shell and routers (`/v1/...`).
- `src/fraudweave/common/` = `fw_common`: Pydantic contracts (single source of truth), normaliser, banks, hashing, reason codes, `vietqr/`. TV1 imports it; do not re-implement normalisation elsewhere.
- `src/fraudweave/safetransfer/` service, decision-table policy, claim providers, name-inquiry mock.
- `contracts/` status table, generated `openapi.json` (never hand-written), golden fixtures.
- `tests/unit`, `tests/contract`, `tests/golden`: all official tests live here.

## Commands
- `uv sync` · `uv run pytest` · `uv run ruff check .` · `uv run ruff format --check .`
- `docker compose -p fraudwaveai-momo up -d db` for local Postgres (tests use it; Supabase is only for the demo). Always pass `-p fraudwaveai-momo`: without it Compose names the project after this folder and starts a new, empty volume.
- `uv run alembic upgrade head` applies migrations (reads `DATABASE_URL`); migration tests need `FW_TEST_DATABASE_URL` (a `*_test` database) and are skipped without it.
- `uv run uvicorn fraudweave.api.main:app --reload`; the web page `/web` needs `FW_WEB_MODE=demo` (off by default), the `.env` values loaded into the shell, `--no-access-log --no-proxy-headers` (no visitor IPs in the log, no forged `X-Forwarded-For`) and a `localhost` URL; see README.

## Rules
1. Python 3.11, FastAPI, Pydantic v2. Small typed functions, English comments, tests written with the code.
2. Privacy: never store or log message text, raw account numbers, Discord IDs, exact amounts or transfer memos. Store only `recipient_key`, masked numbers, `amount_band`.
3. Secrets only in `.env` (gitignored). `.env.example` holds placeholders.
4. Demo and fixture data is synthetic and flagged. Real organisation data needs a `source_url`.
5. Verdicts come only from the ordered decision table. Errors and timeouts never return green; green copy never says "an toàn".
6. Unconfirmed contract points go through an adapter + stub, marked exactly `# PENDING-NEED-CONFIRM-CONTRACT(Kxx): <description>`.
7. Contract changes go through a PR to `contracts/` and update fixtures in the same PR.
8. Branches `tv3/<module>-<short-desc>` (or your own prefix), merged by PR into `main`, which must always pass tests. Commits follow Conventional Commits, e.g. `feat(vietqr): parse tag 38`.
