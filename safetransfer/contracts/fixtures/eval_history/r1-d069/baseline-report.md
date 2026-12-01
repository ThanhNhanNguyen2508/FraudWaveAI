# Eval baseline, revision 1 (D-069)

> synthetic, không phải hiệu năng thực tế (synthetic evaluation, AI-assisted labels, not real-world performance)

Immutable snapshot. First PostgreSQL run of the frozen revision 1 (labels.json and FREEZE.json in
this folder), reported by TV3 on 2026-11-29. Figures as reported; the full runner output was not
captured in the repository.

| Metric | Value |
| --- | --- |
| Acceptance tests | 1 failed, 3 passed (`test_eval_set.py`, `test_eval_runner.py`) |
| Accuracy | 98.8% (163/165) |
| False green | 1: EV-131 |
| False red | 1: EV-041 |
| Noisy-input accuracy | 100% (70/70) |
| Drift since freeze | none |
| Policy | st-policy-0.2 |

Result: FAIL (the target is zero false green).

Follow-up (see D-070, D-071): EV-131 was a product rule ("the QR payload wins" when both
recipient forms are sent), replaced by mutually exclusive input (422 invalid_recipient). EV-041
was a label that contradicted the approved decision D-048(2); it is corrected in revision 2.
This baseline and any post-fix run are two different results and are reported separately.
