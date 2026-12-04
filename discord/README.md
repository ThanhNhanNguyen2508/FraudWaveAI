# FraudWeave TV2 Discord Integration

This repository contains the TV2 Discord bot and its server-side clients for Guardian and
SafeTransfer. The bot does not implement scam classification or compute SafeTransfer verdicts.
The current implementation follows draft contract examples and keeps unresolved integrations
behind fail-closed adapters.

## Requirements

- Python 3.11 or newer.
- A Discord test application and bot token. The current bot enables the Message Content Intent
  for Guardian message screening; enable it in the application portal.
- A TV3 API base URL and API key, supplied out-of-band. The bot never prints them.
- An allowlist of Discord guild and channel IDs.

## Local setup

```powershell
py -3.11 -m venv .venv
.\.venv\Scripts\python.exe -m pip install -e ".[dev]"
Copy-Item .env.example .env
```

Set real values in `.env` or process environment variables without committing them. TV3 must
provide both `API_KEY` and `FW_IDENTITY_HMAC_KEY` out of band; the identity key must be at least
32 characters and must not be rotated while demo records exist.

```text
DISCORD_BOT_TOKEN=
API_BASE_URL=http://127.0.0.1:8000
API_KEY=
FW_IDENTITY_HMAC_KEY=
DISCORD_GUILD_IDS=123456789012345678
DISCORD_CHANNEL_IDS=234567890123456789
DISCORD_MOD_CHANNEL_ID=
SAFE_TRANSFER_WEB_URL=
DELETE_TIER3_MESSAGES=false
SAFE_TRANSFER_MODE=live
```

Start with `.\.venv\Scripts\python.exe -m fraudweave_tv2.main`. Run tests with
`.\.venv\Scripts\python.exe -m pytest`; lint with
`.\.venv\Scripts\ruff.exe check .` and
`.\.venv\Scripts\ruff.exe format --check .`.

The starter `.venv` in this checkout was created with Python 3.14 because Python 3.11 is not
installed on the development machine. CI and production should use Python 3.11; the project
declares `requires-python >=3.11`.

## NPC scenario simulator

Off by default. When `SIMULATOR_ENABLED=true` the bot adds `/demo`, `/demo_next` and `/demo_stop`
and screens messages from one allowlisted webhook in one guild and channel. Set `SIM_GUILD_A_ID`,
`SIM_CHANNEL_A_ID` (both must also be in the `DISCORD_*_IDS` lists), `SIM_WEBHOOK_A_URL` (secret)
and optionally `SIM_SESSION_TIMEOUT_SECONDS` (default 600). One session runs at a time.

`/demo` uses the same pack and fixtures as `npc_runner` (`fraudwave_discord_scenarios_v1.json`,
`demo_fixtures.json`; `999000` accounts only). QR images are in
`src/fraudweave_tv2/simulator/assets/` and must be regenerated if those accounts change. Expected results are shown only for
comparison. A public Web Check does not read synthetic data without a test session, so those
checkpoints are reported as BLOCKED.

## Screening scope and moderator alerts

`DISCORD_SCREEN_SCOPE=guild` (the default) screens every channel and thread of the allowed guilds
that the bot can view, including channels created later; `DISCORD_CHANNEL_IDS` is then not used.
`DISCORD_SCREEN_SCOPE=channels` restores the explicit list (`*` = all). The moderator channel is
never screened. A message that is not screened is logged as `screen skipped reason=...` (no IDs,
no text), so it cannot be mistaken for Tier 0. At start-up the bot logs how many channels it
screens.

Tier 1 is posted to the moderator channel; Tier 2/3 is answered in the channel and also posted to
the moderator channel, pinging `DISCORD_MOD_ROLE_ID` if set. Each message alerts at most once
(edits do not alert again) and alerts are capped at 20 per minute. NPC messages never page
moderators.

## Simulated data scope

NPC messages are screened with `mode=demo` inside the synthetic group `SIM_DEMO_GROUP_HASH`, so
Guardian sees the seeded EVN-demo organisation and the Lớp 5A fund, and its `screening_id` is
readable only by a `demo` SafeTransfer check. The simulator's **Kiểm tra SafeTransfer** button
calls `/v1/transfer-risk` with `mode=demo` for the scenario's synthetic account only (`999000`),
optionally through the scenario's VietQR image. A live check never counts synthetic data. If the
Guardian backend does not accept `mode` yet, the bot detects it once and screens NPCs as before.

## Implemented behavior

- Guild/channel allowlists, bot/self-message filtering, in-memory duplicate suppression, and
  per-user/global sliding-window limits.
- Authenticated asynchronous API client, request IDs, no automatic retries, `Retry-After`
  handling, and fail-closed timeout/5xx behavior.
- Guardian message request/response path based on the draft K08 shape. The bot vendors TV3's
  identity helper and uses a per-guild member hash as `sender_hash`; unresolved K08 remains subject
  to owner confirmation.
- `/report` submits `user_report` with a hashed reporter identity; `/confirm` checks moderator
  permission again when invoked and uses `mod_confirmed`; `/setup` requires an explicit confirmation
  before replacing the full trust configuration; `/transfer` opens the configured Web Check without
  adding an unconfirmed ID.
- Warning buttons (**Báo cáo**, **Moderator xác nhận**) are persistent: fixed `custom_id`s
  (`fw:warn:*`), no timeout, registered at start-up, so they work on old alerts and after a restart.
  Warnings posted before this change (random `custom_id`s) are recognised by their label and get
  the same form and checks. Any other expired button or form is answered with a clear message
  instead of Discord's "did not respond". The moderator channel accepts these buttons and
  `/confirm` even when it is not in `DISCORD_CHANNEL_IDS`.
- Evidence writes defer before the API call, refuse an identical write still in flight, and show
  only the backend's real answer (status, reporter count, merged or not). Timeout, 401, 403
  (missing `FW_EVIDENCE_GRANTS`), 400/422, 429 and 5xx each say whether anything was written. In
  the simulation channel only synthetic `999000` accounts are accepted, so test evidence never
  reaches the real store.
- SafeTransfer results (`/check-qr`, the simulator's **Kiểm tra SafeTransfer**) use the web page's
  own copy: verdict label (with the rule 4b / 5b green labels), reason messages with the org name,
  action and green disclaimer. `tests/test_web_parity.py` compares it with
  `safetransfer/src/fraudweave/common/reasons.py`. The check calls `POST /v1/transfer-risk`, the
  same service as the web; the web additionally runs the name lookup when no claim or screening ID
  is present, so for such checks it can add `account_lookup_invalid` (same verdict) or, for an
  account the lookup knows, reach `no_known_risk` where `/v1` stays grey.
- Simulator data: S02 names the synthetic org by its registry alias **Điện lực demo**, because the
  NER cuts "EVN-demo" to "EVN-" (no registry match: no C1, amber instead of red). S06 checks an
  account Công ty Điện lực Tây Ninh published itself (dataset record T34-033, QR image unchanged).
  Such a fixture must carry `real_published`, `org_name` and an `https` `source_url`; the loader
  refuses it in any step that reports or confirms, and the NPC only shares the published QR.
- SafeTransfer requests use `SAFE_TRANSFER_MODE` (`live` by default); warning handoff links carry
  an available screening ID only in the URL fragment (`#sid=`), never in a query parameter.
- `/check-qr` keeps image and QR payload in memory, enforces the draft image limit, sends only the
  `image` multipart field, and submits a QR-only recipient request.
- Guardian tier rendering is separate from SafeTransfer verdict rendering. Tier-3 deletion is
  disabled by default and requires an explicit local setting.

## Privacy and operational limits

- Message content, QR payloads, account numbers, API keys, and Discord IDs are never written by
  application code to persistent storage or log messages.
- Discord IDs are transformed with the vendored, pinned T-37b helper before they are sent to the
  API. Identity hashes are identifiers, not authorization credentials.
- Transfer-risk requests use the configured mode. The embed displays `demo_data_used` only when
  the server returns true; mode selection does not grant evidence or Group Trust permissions.
- Rate limits are process-local. Run one bot process unless K11/K12 are agreed and the limits
  are redesigned for shared state.
- No bot token, API key, public deployment, or live end-to-end run is included in this repository.

See [docs/contract-blockers.md](docs/contract-blockers.md) for items needing TV1/TV3 confirmation
and [docs/demo-runbook.md](docs/demo-runbook.md) for the local preflight. Use
[docs/contract-confirmation-request.md](docs/contract-confirmation-request.md) to collect owner
decisions. Do not treat this implementation as a contract freeze or a completed E2E acceptance.
