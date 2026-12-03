# SafeTransfer demo script (standalone part)

Scope: the SafeTransfer Check web page on its own (manual entry, QR upload, golden cases, approved
real-organisation registry, fail-closed behaviour). **Not covered yet:** the Discord Guardian flow,
`/setup` and the report button; they need the Guardian and bot teams' code and are scripted later.

Everything runs in **demo mode** on a local machine. Say this at the start: the page checks whether
a payee matches what we know about the organisation the payee claims to be. It does **not** verify
the account holder with a bank, does **not** block any transfer, and "green" never means "safe".

## Setup (about 5 minutes, once)

Follow the README section "SafeTransfer Check web page (local demo)": load the environment, run
`uv run alembic upgrade head` and `uv run python scripts/seed_db.py`, set `FW_WEB_MODE=demo`, start
uvicorn with `--no-access-log --no-proxy-headers`, open `http://localhost:8000/web`.

Synthetic QR images for the script (written to the git-ignored `out/demo_qr`):

```powershell
uv run python scripts/gen_demo_qr.py   # g1_evn_demo_official.png, r1_flagged_account.png, g2_class_fund.png
```

The approved real-organisation registry (Part C) is imported separately with the dataset importer
from a private staging folder that is not part of this repository; skip Part C if it is not loaded.

## Part A: synthetic golden cases (all data is simulated)

| Step | Action | Expected on screen | Point to make |
| --- | --- | --- | --- |
| A1 | Click preset **G2**, "Kiểm tra" | **Xanh: khớp thông tin đã biết**; "dữ liệu mô phỏng" block | The class fund account matches the group's declared account. |
| A2 | Click preset **R3**, "Kiểm tra" | **Đỏ: không nên chuyển**, reason "không khớp tài khoản quỹ" | Same group, different payee: claim–payee mismatch. |
| A3 | Manual: VCB, `9990000000001`, organisation `EVN-demo` | **Xanh**, "Tổ chức demo" label, "chưa xác minh tên chủ tài khoản qua ngân hàng" | Account is the registered official account of the demo organisation. |
| A4 | Same account, organisation field empty | **Xanh: tài khoản chính thức của tổ chức** (`registry_official_account`), "Tổ chức demo" name, no source link (demo data) | st-policy-0.4 (D-118): the account itself is an official account of exactly one registry organisation, so no claim is needed. It still does not say "safe". |
| A5 | Manual: VCB, `9990000000008`, no claim | **Xám** (solid border) | Unknown account is grey, not green. |

## Part B: QR upload

| Step | Action | Expected | Point to make |
| --- | --- | --- | --- |
| B1 | Tab "Tải ảnh mã VietQR", upload `g1_evn_demo_official.png`, organisation `EVN-demo` | "Đã đọc: <bank> <masked account>", then **Xanh** | The QR is decoded on the server; the account number is not stored or logged. |
| B2 | Upload `r1_flagged_account.png`, no claim | **Đỏ** | The account has verified (simulated) scam evidence. |
| B3 | Upload a non-QR image | Clear error message, no verdict | Bad input never yields a verdict. |

## Part C: approved real-organisation registry (optional, needs the private import)

Organisations come from a registry curated record by record, with an official source for each.
Claims must match the organisation name or alias exactly after removing accents and case.

| Step | Input | Claim | Expected | Point to make |
| --- | --- | --- | --- | --- |
| C1 | QR of an approved Quỹ Hy vọng account | Quỹ Hy vọng | **Xanh**, `matches_official_account` | Account is on the organisation's approved list. |
| C2 | QR of an approved RMIT Việt Nam account | RMIT Việt Nam | **Xanh** | Same, for a tuition account. |
| C3 | Same QR as C1 | (empty) | **Xanh: tài khoản chính thức của tổ chức** (`registry_official_account`), organisation name + official source link | st-policy-0.4 (D-118): an official registry account is recognised without a claim. An account in no registry (A5) stays grey. |
| C4 | Manual VCB `9990000000099` (synthetic) | RMIT Việt Nam | **Đỏ**, payee is not the organisation's official account | Impersonation: claims to be RMIT but pays elsewhere. |
| C5 | Manual VCB `9990000000099` | Hội Chữ thập đỏ Việt Nam | **Vàng**, `org_not_in_registry` | An organisation we do not hold data for is amber, not green. |
| C6 | QR whose BIN is not in our list (BIN `970499`, absent from the snapshot) | any | Error `unknown_bank`, **no verdict** | An institution we do not cover is an error, not "fine". |

## Part D: fail-closed and limits

| Step | Action | Expected | Point to make |
| --- | --- | --- | --- |
| D1 | Stop the server, click "Kiểm tra" | Dashed card "Không kiểm tra được", no green or grey | A system error is never turned into a verdict. |
| D2 | Edit any field after a result | The old result disappears at once | No stale verdict stays on screen. |
| D3 | Click "Kiểm tra" more than 20 times in a minute | "Bạn thao tác hơi nhanh" with seconds to wait | Per-visitor rate limit. |

## Limitations to state out loud

1. **Closed-world registry.** For an organisation that is loaded, any account not on its list is
   red, even a legitimate account the registry simply does not have yet. This is a demo assumption,
   not production accuracy.
2. **Identity only.** A green card means the payee matches an approved account of the claimed
   organisation. It says nothing about the purpose of the payment or the campaign.
3. **No bank lookup.** The holder-type check is a mock and exists only in demo mode.
4. **Coverage.** 58 institutions accepted out of a 76-entry VietQR snapshot (D-104(C); only the 10 original banks have a primary SBV source, the rest are `spec-only`); 40 approved organisations from the first dataset, not the 50 originally
   planned; some accounts (unsupported banks, malformed numbers) are rejected with no verdict.
5. **Live mode** uses real organisations only: synthetic organisations, groups and holder data do
   not exist there, so the synthetic cases in Part A are not green in live mode (this was
   checked by hand once).

## Run log

Rehearsal results are recorded by the person who ran it (date, machine, result per step).
Not rehearsed yet.
