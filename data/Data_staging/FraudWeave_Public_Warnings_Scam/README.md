# FraudWeave T-43 public warnings, candidate set v1 (NOT APPROVED)

Recovered 2026-12-03 (D-122 Q1) from the user prompt of 2026-12-02 (section 6, 'Real-world Fraud Intelligence Dataset') in the project's Claude Code session log. `original_section6.md` is that section verbatim. Nothing was researched again, no record or URL was added, no account lookup was made.

- `warning_records.json`: one record per (group, bank, account) line, `approval_status: pending`, F09 `import_target: staging_only`.
- `source_manifest.json`: one entry per group with authority, dates, URLs, notes and record ids (lineage).
- `validation_report.json`: counts only.
- `manifest.json`: SHA-256 of every file and the provenance of the extraction.

Outside Git. A public warning is not a legal finding about the account holder. Approval (per record; F02 per record with the investigation note) is TV3's, in a separate file under `Data_staging/approvals/`.
