# Contract status (copy for teammates)

This is a short copy kept in sync by TV3; TV3's own tracker is the source of truth.
Last synced: 2026-12-15 (K03/K04 graph lead `network_association`).

Labels:
- **FROZEN**: agreed by the whole team; change only by a PR approved by all three members.
- **DRAFT-TV3**: owned by TV3 and may still change; changes come with updated fixtures and a note to affected teammates.
- **PENDING-NEED-CONFIRM-CONTRACT**: needs a teammate's confirmation. Code uses a stub/adapter marked `# PENDING-NEED-CONFIRM-CONTRACT(Kxx): ...`.

| ID | Item | Status | Confirm with | Where in code |
| --- | --- | --- | --- | --- |
| K01 | Account/bank normalisation, `recipient_key` formula | DRAFT-TV3 | TV1 (imports `fw_common`) | `common/normalize.py`, `common/hashing.py`; Discord identity hashes: `common/identity.py` (`guild_hash` `g_`, `member_hash` `m_`, `reporter_hash` `r_`, `channel_hash` `c_`; `sender_hash` is the `member_hash` value, no separate function), fixture IH01, key `FW_IDENTITY_HMAC_KEY` |
| K02 | VietQR parse/encode/decode + `POST /v1/qr/decode` | DRAFT-TV3 | TV2 (image upload format) | `common/vietqr/` (parse, encode, decode_image), `api/routers/qr.py` (multipart upload, one `image` field) |
| K03 | `POST /v1/transfer-risk` request/response | DRAFT-TV3 | TV2 (fields the UI shows) | `common/contracts.py`; golden cases in `fixtures/transfer/` |
| K04 | Decision table red/amber/grey/green | DRAFT-TV3 (**v2 proposed**, pending team approval) | Whole team | planned `safetransfer/policy.py`; see K04 notes below |
| K05 | Evidence schema + `POST /v1/evidence` | DRAFT-TV3 | — | `common/contracts.py` (`EvidenceCreateRequest/Response`), `evidence/ingestion.py`, `api/routers/evidence.py` |
| K06 | Evidence fields sent by Guardian / mod confirm / report button | PENDING-NEED-CONFIRM-CONTRACT | TV1, TV2 | markers on `EvidenceCreateRequest` and `evidence/ingestion.py`; per-client source grants are a config stub (`FW_EVIDENCE_GRANTS`, default deny except `user_report`) |
| K07 | Discord claim context (`screening_id`, 30-min cache, `ClaimContext`) | PENDING-NEED-CONFIRM-CONTRACT | TV1 | markers on `ClaimContext`, `TransferRiskRequest.screening_id` and the in-memory screening cache stub |
| K08 | `POST /v1/screen` | PENDING-NEED-CONFIRM-CONTRACT | TV1 (owner) | not implemented by TV3 |
| K09 | Group Trust payload from `/setup` | PENDING-NEED-CONFIRM-CONTRACT | TV2 | markers on `GroupTrustRequest` and `GroupTrustService.put`; `api/routers/groups.py`; who may write is a config stub (`FW_GROUP_TRUST_WRITERS`, default nobody) |
| K10 | "Chuyển khoản" button → simulator handoff | PENDING-NEED-CONFIRM-CONTRACT | TV2 | `screening_id` is optional in the transfer-risk request; Web Check reads `#sid=` (T-29, D-095 Q6), marker on `WebCheckRequest.screening_id` in `api/web_models.py` |
| K11 | Shared stack, one app or two processes | PENDING-NEED-CONFIRM-CONTRACT | TV1, TV2 | one FastAPI app for now |
| K12 | Hosting/deploy for the demo | PENDING-NEED-CONFIRM-CONTRACT | Whole team | local only; the web page is off by default (`FW_WEB_MODE=off`); marker in `api/web_guard.py` (visitors counted by socket address, trusted proxy and public origins wait for K12) |

## Notes for consumers (K03)

- Validation errors: **422 `invalid_recipient`** only when the user typed something unusable; missing fields, wrong JSON types and unknown fields return **400 `bad_request`**. This differs from FastAPI's default (422 for every validation error).
- `TransferRiskResponse.reason_codes` is `list[str]` for now and will become an enum in `fw_common`.
- Request models reject unknown fields; response models ignore unknown fields so the server can add fields without breaking you.
- Golden fixtures list the C-codes and reason codes a response **must include**; the real response may contain more, except the codes listed as forbidden.
- **Live/demo isolation (T-22a, approved by TV3, D-062):** the 12 golden fixtures now send `mode: "demo"` because they rely on the synthetic seed. With `mode: "live"` (the request default) synthetic orgs, groups and the name inquiry mock are ignored: a claim such as `EVN-demo` is `unresolved` (amber, `org_not_in_registry`) and `name_inquiry.holder_type` is `unknown`. Use `mode: "demo"` with the seed. Synthetic evidence (`is_synthetic`, including `simulation`) is ignored in live mode too. `demo_data_used` is `true` when synthetic evidence, a synthetic org or group, or a name inquiry mock holder was actually used (widens contract s6, which only named simulation evidence); it is not set just because `mode` is `demo`.
- Fixture, seed and eval account numbers are synthetic and start with `999000`; never use real account numbers.
- Tests use the `999100...` range to stand for non-synthetic accounts (D-088); it is never a real account and is used in test databases only.

## Notes for consumers (K09)

- `payment_policy=declared_accounts_only` requires at least one entry in `declared_fund_accounts`, otherwise 400 `bad_request`; `none` with an empty list stays valid (D-082).

## Notes for consumers (K05/K06)

- **The server decides evidence origin (D-088).** Reports on synthetic `999000...` accounts (manual entry or VietQR) are stored as synthetic and only count in `mode=demo`; the client cannot declare origin. `curated_feed` / `public_warning` on a synthetic account return 400 `bad_request`. `simulation` is unchanged. Bots need the `mod_confirmed` grant, not `simulation`.
- Rows created before D-088 by `user_report`/`mod_confirmed` on `999000...` accounts are non-synthetic and block new reports on the same account and scam type (400); a demo or test database that received such reports must delete its evidence rows and re-run the seed before the demo.

## K04 decision table v2 (proposed, pending TV1/TV2 approval; effective order under st-policy-0.4)

First match wins, in the order 1 -> 2 -> 3 -> 3b -> 4 -> 5 -> 4b -> 5b -> 6 (the numbers are names, not the order):

| # | Condition | Verdict |
| --- | --- | --- |
| 0 | Recipient cannot be normalised | HTTP 422 |
| 1 | Hard contradiction C2 / C3 / C6 | red |
| 2 | Claim confirmed by its own account type and verified evidence (C5) | amber, `registry_conflict` |
| 3 | Verified evidence (C5) | red |
| 3b | Historical verified evidence (730-day window), nothing newer | amber, `historical_fraud_report` |
| 4 | Claim confirmed by its own account type | green |
| 5 | Unverified evidence, or claimed org not in the registry | amber |
| 4b | No claim and the account is an official account of exactly one registry org in scope | green, `registry_official_account` |
| 5b | No claim, lookup ok, no known risk (web only; `/v1` never gets it) | green, `no_known_risk` |
| 6 | Otherwise | grey |

- **Claim/account pairing.** An org claim (resolved or not) is confirmed only by an official account of that org; a group claim (with no org claim) only by a declared group fund account. A declared match never confirms an org claim and an official match never confirms a group claim. C2 fires when a resolved org claim has no official match, or when a `declared_accounts_only` group with a teacher / treasurer / admin role has no declared match.
- **C3** fires only when the holder is `personal` and the claim resolves to a registry org or the claimed role is org_staff / bank_staff / police. An unknown org name alone, or holder `unknown`, never fires C3. An official account of the claimed org exempts C3; C2 / C5 / C6 and `registry_conflict` still apply.
- **C6** fires when the claimed registry org has `never_asks` containing `transfer`; this beats an official account match. Only the `transfer` token is supported; `personal_transfer` is not. Limitation: the registry has no field for the scope of a policy, so `transfer` covers every transfer request made in that org's name.
- **`contradictions[]` holds effective contradictions only.** A red verdict lists every hard code that holds; amber / grey / green list none. Detected evidence is always reported in `evidence_summary` / `evidence` (golden A3: verified evidence is shown, C5 is not listed).
- **C7-C9 are reserved.** Soft signals and memo pressure words do not affect the SafeTransfer MVP verdict; the enum values stay so nothing breaks. Whether to use them is decided after TV1/TV2 finish their parts.
- Golden fixtures add `contradiction_codes_forbidden`, `reason_codes_forbidden` and `evidence_verified_min`, plus an extra case **A4** (unknown org + personal holder -> amber, no C3).

## K03/K04 history

- 2026-12-02: `st-policy-0.3` adds the reason codes `historical_fraud_report`, `no_known_risk`, `account_lookup_invalid` and `account_lookup_failed` (additive: `reason_codes` stays `list[str]`, no new response field, OpenAPI schema unchanged; D-110, D-111). `/v1` never returns `no_known_risk` or `account_lookup_*` (it has no account lookup); it can return `historical_fraud_report`. Consumers should map the new codes to display text.
- 2026-12-03: `st-policy-0.4` adds rule 4b (no claim and the account is an official account of exactly one registry org in scope -> green, reason `registry_official_account`; D-118). Additive K03: optional response field `registry_match {org_id, org_name, source_url}` (null unless exactly one org in scope owns the account; independent of the claim; `official_alternative` keeps its meaning). OpenAPI gains `RegistryMatch`. `/v1` can now return 4b green (still no account lookup). Consumers should map `registry_official_account` to display text and may show `registry_match`.
- 2026-12-15: optional graph lead from FraudWave Atlas (off unless `FW_ATLAS_URL` is set). Rule 5 also fires when the graph links the payee to verified evidence and the account is in no registry org: amber, reason `network_association` (additive; OpenAPI unchanged). It only turns grey or `no_known_risk` green into amber and never produces red. A look-alike scam script alone never changes a verdict. `script_similarity` has display text for consumers, but no rule emits it. Consumers: use the Vietnamese text in `common/reasons.py`.
