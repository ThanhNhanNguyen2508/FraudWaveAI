# TV2 integration blockers and acceptance status

This repository is a local implementation against the 2026-11-29 TV2 work specification and
the draft contract/handoff examples. No pending contract is treated as frozen.

## Decisions requiring another owner

| Contract | Implemented provisionally | Still needs confirmation |
| --- | --- | --- |
| K01 | Identity provider interface; no hashing algorithm or salt is implemented here. | Use the TV3 shared hash helper, hash formats/salts, and reporter-hash policy. |
| K02 | Discord QR upload uses one in-memory `image` field, PNG/JPEG signature checks, and a 5 MiB cap; the API client allows time for the server decode queue. | Confirm upload constraints, user/client rate limits, and whether Discord QR scanning remains in scope after Web Check integration. |
| K03 | Transfer response is rendered from server-provided verdict, action, contradictions, reason codes, masked recipient, and demo flag. | Confirm any additional fields to display and the final interaction copy. |
| K04 | The bot does not calculate verdicts or apply a client-side decision table. | TV1/TV3 must approve the effective policy/version; TV2 should only render the response. |
| K05 | Evidence response is schema-validated and user/moderator submissions use separate sources. | Confirm endpoint schema, source grants, reporter hashing, and idempotency/retract behavior with TV3. |
| K06 | `user_report` and `mod_confirmed` request adapters; moderators are checked at interaction time. | Bot key/source grants, reporter hashing, idempotency/retract behavior, and final payload. |
| K07 | Optional `screening_id` fields are modeled; none is emitted in a Web Check URL. | ID format, TTL, cache owner, replay/scope controls, and claim-context schema. |
| K08 | Draft `/v1/screen` request/response adapter with a fail-closed identity stub. | Final request/response schema, threshold/action mapping, mount path, and attachment handling. |
| K09 | Draft full-replacement payload and administrator-only `/setup`. | Confirm limits/fields, anchor update policy, `display_name`, empty-account behavior, and allowed roles. |
| K10 | `/transfer` opens the configured Web Check without query data. | Agree URL/postMessage handoff and whether/how a screening ID is carried. |
| K11 | Separate Discord bot process using Python and `discord.py`. | TV1/TV3 confirmation of service/process and shared-cache architecture. |
| K12 | Local run configuration only. | Hosting, public origin, secret management, worker count, and trusted-proxy settings. |

Other behavior remains provisional where the SafeTransfer handoffs are not frozen. The bot does
not retry write requests. It uses `Retry-After` for user-facing guidance and never turns a timeout
or 5xx into a verdict.

## Acceptance matrix

| Case | Status | Reason |
| --- | --- | --- |
| I01–I02: suspicious/ordinary message end-to-end | Blocked | Requires TV1 K08 deployment, agreed warning mapping, and the K01 identity adapter. |
| I03–I04: `/setup` admin/member behavior | Unit-covered, E2E blocked | Admin payload construction and member denial are tested; real API grants and final K09 payload remain open. |
| I05–I06: report/moderator confirmation | Unit-covered with mocked API | User report, moderator permission recheck, and positive moderator payload are tested; final K06 grants/hash policy and server-side behavior need integration verification. |
| I07–I08: transfer click and real screening ID | Partial | Safe Web Check link exists; K07/K10 handoff and live screening cache are not confirmed. |
| I09–I10: QR errors, recipient exclusivity, rate limits | Unit-covered with mocked API | QR path uses memory only; Discord-to-API behavior and server response mapping have not been exercised against a real API. |
| I11–I12: errors fail closed, live/demo indicator | Unit-covered | Default mode is live; demo indication is server-driven. |
| I13: secret/privacy handling | Source-reviewed, not deployment-audited | Code avoids logging inputs/IDs/secrets; platform/hosting retention is outside this repo. |
| I14: duplicate events and permissions | Unit-covered, gateway E2E pending | Guard and permission helpers exist; no Discord credentials or test server are available. |
| TV2-08 deployment/demo | Blocked | No hosting, Discord app credentials, API credentials, or confirmed K12 runbook. |

No live Discord gateway, TV1 Guardian endpoint, or TV3 API was contacted during development. Run
the documented local preflight in [demo-runbook.md](demo-runbook.md) only after credentials,
permissions, and contract blockers are resolved.

Send [contract-confirmation-request.md](contract-confirmation-request.md) to the relevant TV1/TV3
owners to collect the decisions needed for the blocked integrations.
