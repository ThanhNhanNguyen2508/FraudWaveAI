# VietQR spec notes (T-07a)

Source check for the VietQR parser (T-09, T-10) and the bank table (T-07). Every parse rule has an
ID (`VQ-xx`) that code and tests should cite, at least one `source_url`, and a confidence label.

Checked on 2026-11-27. No QR image or payload from a real account was used; fixtures stay synthetic.

## Confidence labels

| Label | Meaning |
| --- | --- |
| `PRIMARY` | Read on an official NAPAS or State Bank of Vietnam (SBV) page |
| `SECONDARY` | Read on a third-party page (blog, open-source library, document mirror); not confirmed by an official text |
| `LOCAL` | Checked by running code here (e.g. a CRC check value), not a statement about the spec |

## Status and limitation

- The merchant-presented QR standard for Vietnam is an SBV base standard (TCCS "3:2018"). The decision number 1928/QĐ-NHNN and date 05/10/2018 were **seen only in a search-result snippet, not read**; the standard's text was not found online, so number, date and title are unconfirmed.
  - NAPAS states that VietQR follows the SBV base standard and is merchant-presented (`PRIMARY`, but no tag details): <https://www.napas.com.vn/dich-vu-thanh-toan-bang-ma-qr>
  - A VTV news article (22/10/2018) reports that a QR base standard was issued and is not mandatory, without number or title (`SECONDARY`, news): <https://vtv.vn/kinh-te/nhnn-ban-hanh-tieu-chuan-co-so-cho-thanh-toan-bang-qr-code-20181022144327076.htm>
  - SBV's published TCCS 04:2024/NHNN is the **consumer-presented** standard and does not cover VietQR transfers; it cites EMV QR Code Specification for Payment Systems as a reference (`PRIMARY`, out of scope): <https://sbv.gov.vn/documents/d/sbv_portal/587714>
- NAPAS's developer portal exposes no public QR spec (login only): <https://developer.napas.com.vn/>
- EMVCo lists "EMV QR Code Specification for Payment Systems (EMV QRCPS) Merchant-Presented Mode", version 1.1, published 27 Nov 2020 (`PRIMARY` for title, version and date only). The official PDF is locked behind a login / Terms of Use acceptance and was **not read**; sections 4.3.1.1-4.3.1.2, 4.4.1.1-4.4.1.2, 4.7.3, 4.7.4.1 and table 3.6 were read on a third-party copy [S2], so rules citing them stay `SECONDARY`: <https://www.emvco.com/specifications/emv-qr-code-specification-for-payment-systems-emv-qrcps-merchant-presented-mode/>
- Two third-party copies of NAPAS documents ("QR Format T&C v1.0 VN 09/2021" and "v1.5.2 EN 10/2022") on kiemtrabank.com could **not be read**: the host did not resolve in DNS on 2026-11-27. Authenticity, licence and validity are unverified; even if read later they stay `SECONDARY` until confirmed through NAPAS.
- **Consequence:** every tag-level rule below is `SECONDARY`. K02 must not move to FROZEN until TV3 gets the NAPAS VietQR spec ("Quy định về định dạng mã VietQR trong dịch vụ chuyển nhanh NAPAS247") or TCCS 3:2018 from an official channel and re-checks these rows.

## Parse rules

Secondary sources actually read:
- [S2] PCI Watch catalogue page reproducing text of EMVCo QRCPS Merchant-Presented Mode v1.1 (third-party copy, partly read: the page was truncated after chapter 4): <https://pciwatch.org/emvco/12643/emv-qr-code-specification-for-payment-systems-emv-qrcps-merchant-presented-mode/>
- [S1] Odd Eggs Studio, "Reading VietQR on the phone: TLV, NAPAS and 28 bank apps": <https://dev.to/oddeggs/reading-vietqr-on-the-phone-tlv-napas-and-28-bank-apps-4ghl>
- Seen only in search results, **not read** (to re-check when the official spec arrives): an open-source Go library <https://github.com/ducnpdev/vietqr/blob/main/tag38.go>, and a third-party copy of NAPAS's 2021 document "Quy định về định dạng mã VietQR trong dịch vụ chuyển nhanh NAPAS247" <https://www.studocu.vn/vn/document/truong-dai-hoc-mo-ha-noi/tin-dung-va-thanh-toan-quoc-te/qr-format-tc-v1-mo-ta-luong-qr-napas/81376677>

| ID | Rule | Confidence | source_url |
| --- | --- | --- | --- |
| VQ-01 | Payload is a sequence of TLV objects: 2-digit ID (`00`-`99`), 2-digit length (`01`-`99`) equal to the **number of characters** in the value (EMVCo 4.3.1.1, 4.4.1.1, 4.4.1.2). Some generators count UTF-8 bytes instead [S1]; the MVP counts characters only (D-043) | SECONDARY | <https://pciwatch.org/emvco/12643/emv-qr-code-specification-for-payment-systems-emv-qrcps-merchant-presented-mode/> |
| VQ-02 | ID `00` (payload format indicator) = `01`, first object | SECONDARY | <https://dev.to/oddeggs/reading-vietqr-on-the-phone-tlv-napas-and-28-bank-apps-4ghl> |
| VQ-03 | ID `01` (point of initiation) = `11` static, `12` dynamic (one-off) | SECONDARY | <https://dev.to/oddeggs/reading-vietqr-on-the-phone-tlv-napas-and-28-bank-apps-4ghl> |
| VQ-04 | ID `38` is the merchant account template used for VietQR through NAPAS | SECONDARY | <https://dev.to/oddeggs/reading-vietqr-on-the-phone-tlv-napas-and-28-bank-apps-4ghl> |
| VQ-05 | ID `38` sub-ID `00` = GUID `A000000727` (NAPAS) | SECONDARY | <https://dev.to/oddeggs/reading-vietqr-on-the-phone-tlv-napas-and-28-bank-apps-4ghl> |
| VQ-06 | ID `38` sub-ID `01` = nested beneficiary: sub-ID `00` acquirer BIN (6 digits), sub-ID `01` account number or card number | SECONDARY | <https://dev.to/oddeggs/reading-vietqr-on-the-phone-tlv-napas-and-28-bank-apps-4ghl> |
| VQ-07 | ID `38` sub-ID `02` = service code: `QRIBFTTA` transfer to account, `QRIBFTTC` transfer to card, `QRPUSH` merchant payment. Older static codes may omit it. **MVP scope (D-042): only `QRIBFTTA` is supported**; see VQ-Q5 for missing or other codes | SECONDARY | <https://dev.to/oddeggs/reading-vietqr-on-the-phone-tlv-napas-and-28-bank-apps-4ghl> |
| VQ-08 | ID `53` (currency) = `704` (VND) | SECONDARY | <https://dev.to/oddeggs/reading-vietqr-on-the-phone-tlv-napas-and-28-bank-apps-4ghl> |
| VQ-09 | ID `54` (amount), optional: if present, non-zero, digits `0`-`9` and at most one `.` decimal mark, up to 13 characters (EMVCo 4.7.4.1, table 3.6). VND has no minor unit [S1]. **LOCAL MVP restriction (D-043):** digits only, positive integer VND | SECONDARY | <https://pciwatch.org/emvco/12643/emv-qr-code-specification-for-payment-systems-emv-qrcps-merchant-presented-mode/> |
| VQ-10 | ID `58` (country) = `VN` | SECONDARY | <https://dev.to/oddeggs/reading-vietqr-on-the-phone-tlv-napas-and-28-bank-apps-4ghl> |
| VQ-11 | ID `62` (additional data) sub-ID `08` (purpose of transaction) carries the transfer memo | SECONDARY | <https://dev.to/oddeggs/reading-vietqr-on-the-phone-tlv-napas-and-28-bank-apps-4ghl> |
| VQ-12 | ID `63` (CRC) is the last object, value = 4 uppercase hex chars of CRC-16/CCITT-FALSE (poly `0x1021`, init `0xFFFF`) computed over the whole payload up to and including the literal `6304` (EMVCo 4.7.3.1: all data objects with ID, length and value, plus the CRC's own ID and length). EMVCo 4.7.3.2 requires uppercase `A`-`F`; the MVP compares case-insensitively on the unmodified payload (D-042, a deliberate leniency). (Mapping a bad CRC to `invalid_qr` is the team contract's error table, not this source.) | SECONDARY | <https://pciwatch.org/emvco/12643/emv-qr-code-specification-for-payment-systems-emv-qrcps-merchant-presented-mode/> |
| VQ-13 | CRC-16/CCITT-FALSE of ASCII `123456789` = `0x29B1` (algorithm check value used by T-09) | LOCAL | <https://reveng.sourceforge.io/crc-catalogue/16.htm> |
| VQ-14 | A BIN is 6 digits | PRIMARY | <https://sbv.gov.vn/vi/w/bank-identification-numbers> |
| VQ-15 | A data object ID occurs only once under the root (EMVCo 4.3.1.2). The MVP applies the same rule inside every template (D-043) | SECONDARY | <https://pciwatch.org/emvco/12643/emv-qr-code-specification-for-payment-systems-emv-qrcps-merchant-presented-mode/> |

Notes:
- All 56 BINs in the SBV list happen to start with `9704`; this is an observation, not a validation rule. The VietQR.IO list (`SECONDARY`, <https://api.vietqr.io/v2/banks>) includes acquirers outside `9704xx`, e.g. CAKE `546034`, Ubank `546035`. Project policy (D-042): a BIN is accepted only if it is in `bank_aliases.json`, never by prefix.
- VQ-13 was checked by running the algorithm here; the catalogue link is the conventional reference for the check value and was not read in this task.
- The decision table only needs BIN + account from VQ-06; amount (VQ-09) is returned in the response but never stored, and the memo (VQ-11) is never stored or logged.

## Bank BIN sources

- BIN numbers: SBV, "List of Bank Identification Numbers by December 31, 2023" (attached to document 1589/NHNN-TT, 05/03/2024), 56 rows, `PRIMARY`: <https://sbv.gov.vn/vi/w/bank-identification-numbers>
- Short names and codes used as aliases: VietQR.IO public bank list (76 banks, third-party, `SECONDARY`): <https://api.vietqr.io/v2/banks>

Banks checked in both sources (BIN matches in both):

| Bank (SBV name) | BIN | VietQR.IO code / shortName |
| --- | --- | --- |
| Joint-stock Commercial Bank for Foreign Trade of Vietnam (Vietcombank) | 970436 | VCB / Vietcombank |
| Vietnam Joint-stock Commercial Bank for Industry and Trade (Vietinbank) | 970415 | ICB / VietinBank |
| Joint-stock Commercial Bank for Investment and Development of Vietnam (BIDV) | 970418 | BIDV / BIDV |
| Vietnam Bank for Agriculture and Rural Development (Agribank) | 970405 | VBA / Agribank |
| Viet Nam Technological and Joint-Stock Commercial Bank (Techcombank) | 970407 | TCB / Techcombank |
| Military Joint-stock Commercial Bank (MB) | 970422 | MB / MBBank |
| Asia Joint-stock Commercial Bank (ACB) | 970416 | ACB / ACB |
| Vietnam Prosperity Joint-stock Commercial Bank (VP Bank) | 970432 | VPB / VPBank |
| Sai Gon Thuong Tin Joint-Stock Commercial Bank (Sacombank) | 970403 | STB / Sacombank |
| Tien Phong Joint-stock Commercial Bank (TienPhongBank) | 970423 | TPB / TPBank |

Alias hazards for T-07 (from the VietQR.IO list): `SHB` vs `SHBVN` (Shinhan), `ICB` (VietinBank) vs `ICBC`, `MB` vs `MBV`, `BIDV` vs `BIDC`, `VPB` vs `VAB` / `VIETBANK`, and `CBB` whose full name contains "Vietcombank". Exact-match aliases only (D-020 applies to banks too).

The SBV list is a 31/12/2023 snapshot; banks renamed or added later need a newer source before being added.
**MVP scope (D-042): only the 10 banks above are supported.** Any other BIN → `unknown_bank`. Adding a bank later needs its own source row here.

**Scope update (D-104(C), T-39):** the 10-bank limit above is superseded by the snapshot section below; the 10 banks keep their BIN, short name, aliases and `recipient_key` inputs.

## Bank registry v2: VietQR snapshot (D-104(C), T-39)

- Source (`SECONDARY`): <https://api.vietqr.io/v2/banks>, retrieved 2026-12-02, 76 entries, SHA-256 of the raw response body `7f905bc2da19a8848bd805646e74c64fee8531314f68ce2476fcccb977dd6596`, version `vietqr-2026-12-02`. The same metadata is in the `snapshot` object of `bank_aliases.json`. Kept per entry: `bin`, `code`, `name`, `shortName`, `transferSupported`, `lookupSupported` (no logos); a `null` flag counts as false.
- Acceptance rule: an entry is accepted for manual input and QR decoding (`decode_supported: true`) only if `transferSupported == 1` or `lookupSupported == 1`, its BIN is 6 ASCII digits, and it passes the synthetic encode/parse round-trip and QR/manual parity tests (`tests/unit/test_bank_registry_v2.py`). Entries that fail stay in the file with `decode_supported: false` and raise `UnknownBankError` (`unknown_bank`) on every path. `lookup_supported` is informational for T-40 and does not mean name lookup works.
- Aliases: `short_name` is the VietQR `code`; the VietQR `shortName` is an alias when it differs. Colliding aliases fail table construction and are never guessed. BVBank / Ngan hang Ban Viet / VietCapitalBank is BIN `970454`, code `VCCB` (alias `BVBank`); BaoViet Bank is BIN `970438`, code `BVB`. `BVB` resolves to BaoViet only.
- `institution_type` rule (deterministic, on the NFC-normalised lower-case VietQR `name`): contains "ví điện tử", "dịch vụ số", "dịch vụ tài chính số" or "di động trực tuyến" → `e_wallet`; else contains "chi nhánh" → `foreign_bank_branch`; else starts with "ngân hàng" or "tmcp" → `bank`; else `other`.
- The 10 original banks are typed `bank` by hand: the table keeps their short MVP names, which do not follow the keyword rule. KBank (668888) is classified `bank` by the rule although it operates as a foreign bank branch (known limitation).
- BIN provenance is per entry (`bin_source`): `sbv-primary` for the 10 original BINs (SBV list, `PRIMARY`), `vietqr-secondary` for every other BIN (VietQR snapshot only, `SECONDARY`).
- `verification`: `spec-only` for all 76 entries (taken from a public list, not real-world tested by us). `real-world-tested` is reserved for entries checked against a live bank app or transfer.
- Counts: 76 entries, 58 accepted, 18 kept for provenance only; by type 51 `bank`, 18 `foreign_bank_branch`, 5 `e_wallet`, 2 `other`.

## MVP scope and parser policy (D-042, decided by TV3 on 2026-11-27)

- Only account transfers (`QRIBFTTA`); card transfers (`QRIBFTTC`) and merchant payments are out of scope.
- `recipient_key` keeps the `acct:` namespace; K01 is not extended for card numbers.
- Accepted BINs are the `decode_supported` entries of the `bank_aliases.json` snapshot (D-104(C): 58 of 76); acceptance never comes from a `9704` prefix.
- An unsupported or missing QR **never** produces a green verdict: parsing fails before the policy runs.
- The CRC may be compared case-insensitively, but the payload is never altered before the CRC is computed.

## Parser questions for T-10

All questions are decided (D-042, D-043); T-10 tests should cite the `VQ-Qx` they cover.

| ID | Question | Status | T-10 behaviour |
| --- | --- | --- | --- |
| VQ-Q1 | Tag `38` absent, GUID not `A000000727`, several merchant templates (`26`-`51`) | Decided (D-042; tag `38` only per team contract §4.1) | Read only tag `38` with sub-ID `00` = `A000000727` (VQ-04, VQ-05); ignore templates `26`-`37`, `39`-`51`; no such tag `38` → `invalid_qr` |
| VQ-Q2 | Order and duplicates of sub-IDs inside tag `38` and its sub-ID `01` | Decided (D-043) | Look up by ID, not position; a duplicated ID at the same level / in the same template → `invalid_qr` (VQ-15) |
| VQ-Q3 | Value limits: BIN, account number, tag `54` amount | Decided (team contract §4.1, D-042, D-043) | BIN `^\d{6}$` and listed in `bank_aliases.json` (else `unknown_bank`); account through the T-08 normaliser (6-19 digits, else `invalid_recipient`); tag `54` optional, if present ASCII digits only and a positive integer, else `invalid_qr` (LOCAL MVP restriction, stricter than EMVCo 4.7.4.1) |
| VQ-Q4 | Card transfers (`QRIBFTTC`) and the `recipient_key` namespace | Decided (D-042) | Out of MVP; `acct:` namespace unchanged |
| VQ-Q5 | Missing service code, or a code other than `QRIBFTTA` | Decided (D-042, D-043) | Both → HTTP 422 `invalid_qr`; no new error code; never green |
| VQ-Q6 | Malformed TLV: non-numeric length, length past the end, data after tag `63`, CRC hex case | Decided (D-042) | Structure errors → `invalid_qr`; CRC compared case-insensitively on the unmodified payload |
| VQ-Q7 | Length counted in characters vs UTF-8 bytes (VQ-01) | Decided (D-043) | Characters only, no UTF-8 byte fallback; parse failure → `invalid_qr`. The CRC is computed over the original payload encoded as UTF-8 |

## Checks applied by the T-10 parser (D-046, approved by TV3 in D-047)

D-042/D-043 decided the tag 38, service code, amount, duplicate-ID and length rules. T-10 also checks the core objects below, because rows VQ-02/03/08/10 describe them. All are `SECONDARY`; any failure is `invalid_qr`.

- Tag `63` must be the last object, exactly 4 characters long, and the CRC must match (VQ-12; `crc_matches` only inspects the last 8 characters, so a longer tag 63 could otherwise swallow other objects).
- Tag `00` must be the first object and equal `01` (VQ-02).
- Tag `01` must be present and be `11` or `12` (VQ-03).
- Tag `53`, if present, must be `704` (VQ-08); tag `58`, if present, must be `VN` (VQ-10).
- Error order: structure (`invalid_qr`) → BIN not in the table (`unknown_bank`) → unusable account (`invalid_recipient`).
- The payload is never trimmed: leading or trailing whitespace is `invalid_qr`.
- A tag `54` amount with leading zeros (e.g. `0055000`) is accepted as 55000 (D-047).
