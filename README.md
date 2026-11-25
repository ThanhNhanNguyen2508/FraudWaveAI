# FraudWeave — SafeTransfer

SafeTransfer warns users **before they transfer money**. Enter an account number or scan a VietQR, optionally say who the recipient claims to be, and get a verdict — **red / amber / grey / green** — with evidence and reason codes.

It is more than a blacklist lookup: the core signal is **claim–payee mismatch** (the recipient claims to be organisation X, but the account is not X's official or declared account, or belongs to a private person). Verdicts come from a deterministic, ordered decision table, never from an ML score.

Part of FraudWeave (MoMo Tech Contest 2026), together with Guardian, a Discord bot that flags impersonation scams in real time.

## Quick start

Requirements: Python 3.11, [uv](https://docs.astral.sh/uv/), Docker Desktop.

```powershell
uv sync                                  # create .venv and install dependencies
Copy-Item .env.example .env              # then fill in real values (never commit .env)
docker compose up -d db                  # local Postgres for development and tests
uv run pytest                            # run the test suite
uv run ruff check . ; uv run ruff format --check .
uv run uvicorn fraudweave.api.main:app --reload   # http://127.0.0.1:8000/v1/health
```

## Architecture

```mermaid
flowchart LR
  WEB["SafeTransfer Check web / banking simulator"] -->|"recipient + claim"| TR["POST /v1/transfer-risk"]
  TR --> NORM["fw_common: normaliser + VietQR + recipient_key"]
  TR --> CLAIM["Claim providers: user-declared / screening_id (Guardian)"]
  TR --> REG[("Org registry")]
  TR --> TRUST[("Group trust")]
  TR --> EVD[("Evidence store")]
  TR --> NI["Name inquiry (mock)"]
  TR --> POL["Decision table policy"]
  POL --> V["Verdict + reasons + evidence"]
  GUARD["Guardian (Discord)"] -.->|"evidence, claim context"| EVD
```

## Repository layout

| Path | Purpose |
| --- | --- |
| `src/fraudweave/api/` | FastAPI app shell and routers |
| `src/fraudweave/common/` | `fw_common`: contracts, normaliser, banks, hashing, reason codes, `vietqr/` |
| `src/fraudweave/safetransfer/` | Service, policy, claim providers, name-inquiry mock |
| `src/fraudweave/{evidence,registry,storage,integrations}/` | Evidence ingestion, registry, DB layer, Guardian adapter |
| `contracts/` | Contract status, generated OpenAPI, golden fixtures |
| `migrations/`, `data/seed/` | Alembic migrations, synthetic seed data (flagged) |
| `web/safetransfer-check/` | Minimal static check page |
| `scripts/`, `tests/{unit,contract,golden}/`, `docs/` | Tooling, tests, documentation |

## Contract status

The integration contract is v0.1 (draft). Its status table will live in `contracts/CONTRACT_STATUS.md`. Items that still need confirmation with other team members are marked in code as `# PENDING-NEED-CONFIRM-CONTRACT(Kxx): ...`.

## Privacy

Never stored: message text, raw account numbers, Discord IDs, exact amounts, transfer memos. Only `recipient_key` (HMAC), masked account numbers and amount bands are kept. All demo data is synthetic and flagged.
