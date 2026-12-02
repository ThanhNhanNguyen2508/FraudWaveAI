# Eval baseline, revision 2 (D-071), policy st-policy-0.2

> synthetic, không phải hiệu năng thực tế (synthetic evaluation, AI-assisted labels, not real-world performance)

Immutable snapshot of the `st-policy-0.2` baseline (T-33), kept when the live policy became
`st-policy-0.3` (T-41). `labels.json` and `FREEZE.json` in this folder are byte copies of the files
in `contracts/fixtures/eval/` and must stay equal to them. The 0.3 policy is measured separately by
the supplemental set in `contracts/fixtures/eval_v03/`; the two results are never merged.

| Metric | Value |
| --- | --- |
| Cases | 165 (revision 2 labels, frozen under D-071) |
| Accuracy | 165/165 |
| False green | 0 |
| False red | 0 |
| Policy | st-policy-0.2 |

Caveats, unchanged from the T-33 report:
- Revision 2 is not a held-out measurement. Revision 1 (see `r1-d069/`) scored 98.8% (163/165)
  with one false green; the code and one label were then corrected, and revision 2 measures
  conformance of the corrected code to the spec, not generalisation.
- Labels were written by AI labelers from the spec and adjudicated by a person.
- The eval measures consistency between code and spec, not real-world accuracy.

Running the 0.2 eval runner against `st-policy-0.3` is refused by design. The intended drift of the
165 cases under 0.3 is asserted in `tests/golden/test_eval_set.py`: EV-017 and EV-157 (green to
amber `historical_fraud_report`), EV-076 and EV-088 (grey to amber), and EV-113, EV-114, EV-121
(no longer 422 since the bank table grew).
