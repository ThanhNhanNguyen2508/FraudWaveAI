# TV2 local demo runbook

This runbook prepares a private test guild. It does not claim a live integration pass. Do not
paste credentials into chat, source files, screenshots, or test reports.

## Prerequisites and owner confirmations

Before attempting the end-to-end path, obtain from the owners:

- A Discord test application/bot and a private test guild.
- A TV3 API base URL and a dedicated API key with only the required client grants.
- A TV1 Guardian endpoint and confirmation of the vendored K01 helper plus final K08 schema.
- TV3 confirmation of K05/K06 evidence grants and K09 group-trust payload/permissions.
- TV1/TV3 approval of K07/K10 screening-ID handoff and TV3 Web Check URL.
- A safe synthetic dataset and an approved demo/live mode for the test environment.

Until these are supplied, identity-dependent screening, moderator confirmation, group setup, and
screening-ID transfer handoff remain subject to owner/API confirmation. Do not replace those
blockers with real Discord IDs, account numbers, message content, or a locally invented hash.

## Discord application setup

1. Use a dedicated test application and bot; do not use a personal or production bot.
2. Enable **Message Content Intent** in the application portal. This implementation currently
   enables that gateway intent to receive messages for Guardian screening.
3. Install to the test guild with `bot` and `applications.commands` scopes. Grant only the
   permissions needed for the planned tests: view channels, read message history, send messages,
   embed links, and use application commands. Add Manage Messages only if testing tier-3 deletion;
   that feature stays disabled by default.
4. Configure the guild/channel allowlists and, if used, a moderator alert channel. Keep raw IDs
   only in the local environment; never put them in committed config or reports.
5. Restrict the test channel to synthetic content. Do not use real account numbers or personal
   messages.

## Local configuration and startup

From the TV2 repository, create a local `.env` from `.env.example`, then set the values locally:

- `DISCORD_BOT_TOKEN`
- `API_BASE_URL` (HTTPS outside localhost)
- `API_KEY`
- `FW_IDENTITY_HMAC_KEY` (TV3-issued, at least 32 characters; keep stable while demo data exists)
- `DISCORD_GUILD_IDS` and `DISCORD_CHANNEL_IDS`
- Optional `DISCORD_MOD_CHANNEL_ID` and `SAFE_TRANSFER_WEB_URL`
- `SAFE_TRANSFER_MODE=demo` when Guardian and Web Check on the API are also configured for `demo`;
  use `live` otherwise.
- Keep `DELETE_TIER3_MESSAGES=false` unless the test specifically requires it and the bot has
  Manage Messages permission.

Do not print `.env` or run commands that echo its values. Start and validate the local code:

```powershell
.\.venv\Scripts\python.exe -m pytest -q
.\.venv\Scripts\python.exe -m ruff check .
.\.venv\Scripts\python.exe -m ruff format --check .
.\.venv\Scripts\python.exe -m fraudweave_tv2.main
```

The test suite uses synthetic inputs and mocked HTTP; it does not contact Discord, Guardian, or
SafeTransfer. The bot must not be announced as ready for real screening until K01/K08 and
server-side grants are confirmed.

## Manual acceptance checklist

Record only pass/fail, sanitized request IDs, and non-sensitive observations. Never include raw
message text, Discord IDs, QR payloads, account numbers, API keys, or exact transfer amounts.

| Case | Expected result | Current status |
| --- | --- | --- |
| I01 suspicious message | Warning follows the approved Guardian response; no locally computed verdict. | Blocked on K01/K08 and live Guardian. |
| I02 ordinary message | No warning when approved Guardian response maps to no action. | Blocked on K01/K08 and live Guardian. |
| I03 admin `/setup` | Full-replacement request accepted only after an explicit admin confirmation and with confirmed K09 payload/grant. | Confirmation, payload, and response covered with mocks; live API blocked. |
| I04 member `/setup` | Denied before any write request. | Permission denial unit-tested; gateway/API E2E pending. |
| I05 user report | Server records an unverified report under the agreed K05/K06 policy. | Request and response path unit-tested with mock; server grant pending. |
| I06 moderator confirmation | Moderator is rechecked at submit; server applies verified status only under approved grant. | Positive payload and permission recheck covered with mocks; live server grant pending. |
| I07 transfer handoff | Warning link carries an available screening ID only in `#sid=`; `/transfer` without context opens the plain Web Check URL. | Fragment construction is unit-tested; Web Check consumer/cache dependencies remain pending. |
| I08 invalid/expired screening ID | No stale claim is applied; server follows approved fallback. | Not testable until K07/K10 adapter exists. |
| I09 invalid QR | User receives a validation error, never a verdict. | Client/API error handling unit-tested with mock. |
| I10 QR plus manual recipient | Rejected as mutually exclusive by the API; no “QR wins” fallback. | Model validation unit-tested; live endpoint pending. |
| I11 timeout/5xx | “Unable to check”; no verdict is shown. | API fail-closed behavior unit-tested with mock. |
| I12 live/demo | Bot `SAFE_TRANSFER_MODE` matches API Guardian and Web Check modes; demo label follows server response. | Mode configuration and request propagation unit-tested; needs server-backed check. |
| I13 privacy | No raw content, IDs, account details, amounts, or secrets in app logs/reports. | Source/tests reviewed; hosting/platform logs still require audit. |
| I14 duplicate/permissions | Duplicate events are suppressed; unauthorized interactions cannot write. | Local guard and command/modal permission tests; Discord gateway E2E pending. |

Do not mark blocked or non-applicable cases as passed. Attach sanitized evidence and the exact
test environment/version when reporting results.

## Shutdown and cleanup

Stop the bot with Ctrl+C. Revoke test credentials if exposed, remove the local `.env` only through
the owner's approved process, and do not upload logs or screenshots containing identifiers. No
deployment, public URL, or multi-worker configuration is covered by this local runbook; K11/K12
must be settled first.
