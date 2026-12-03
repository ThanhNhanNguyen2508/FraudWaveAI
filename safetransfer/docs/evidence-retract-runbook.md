# Runbook: retract an imported public-warning row

Use this when an imported warning (`source = 'public_warning'`) turns out to be wrong or withdrawn
by its authority. Retracting is an operator action. The API and the importer never do it.

## Before you start

1. Back up the database (for example `pg_dump` of the `evidence` table) and keep the file outside
   Git.
2. Identify the row by its provenance, not by an account number: `dataset_id` +
   `dataset_record_id` (the record id in the dataset handoff). There is currently no script that
   computes an `indicator_key` (`rk_...`) for you, so look the row up by provenance. Never type an
   account number into a SQL console: statements land in logs and shell history.
3. A row can stand for several records (same account and scam type are merged by the importer) and
   carries the id of the latest one only. To find the row of a merged record, use the
   `merged: <row record id> <- <merged ids>` lines that `scripts/evidence_import.py` prints, or
   look the record up in the dataset's `source_manifest.json`, then query by the row's id.
4. Limitation: each database imports one `dataset_version`. A newer version that meets rows of
   an older one reports a `conflict` and writes nothing (the importer never updates rows).

## Steps

Run the statements one at a time (not as a pasted block) so you can look at each result before
the next one. Placeholders are in angle brackets:

```sql
BEGIN;

-- 1. Lock the row and check that exactly one row comes back.
SELECT evidence_id, source, status, dataset_id, dataset_record_id, expires_at
FROM evidence
WHERE dataset_id = '<dataset_id>' AND dataset_record_id = '<record_id>'
FOR UPDATE;

-- 2. Retract it.
UPDATE evidence
SET status = 'retracted'
WHERE dataset_id = '<dataset_id>' AND dataset_record_id = '<record_id>'
  AND status <> 'retracted'
RETURNING evidence_id;   -- must return exactly one row

-- 3. Verify: one row, status 'retracted', nothing else changed.
SELECT evidence_id, status, source, expires_at
FROM evidence
WHERE dataset_id = '<dataset_id>' AND dataset_record_id = '<record_id>';

COMMIT;   -- or ROLLBACK; if step 1 did not return exactly one row or step 3 looks wrong
```

Rows merged from several records carry the provenance of the latest record only. If the withdrawn
record was merged into a row that another record also supports, decide first whether the whole
row should be retracted.

## Record keeping

`audit_log` only holds verdict rows (request id, recipient key, verdict, reasons) and has no
column for operator actions. Do not insert into it. Write the retraction into the operations log
instead: date, operator, `dataset_id`, `dataset_record_id`, reason, backup file name.

## What happens afterwards

- A `retracted` row no longer counts for any verdict, active or historical.
- Neither the importer nor `POST /v1/evidence` ever changes a `retracted` row back. A report for
  the same account and scam type leaves it untouched.
- The next import that contains the same record will report a `conflict` for this row and write
  nothing (the whole batch is refused). Re-importing it needs a separate decision: remove the
  record from the approval, or handle the row by hand.
