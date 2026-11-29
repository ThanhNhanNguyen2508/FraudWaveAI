"""Synthetic evaluation set for POST /v1/transfer-risk (T-24, D-023, D-027, D-067).

Labels are written on paper from the decision table by independent labelers and adjudicated by a
person, then frozen (FREEZE.json). This package only reads them: it never writes a label.
Every result is synthetic, not real-world performance.
"""

SYNTHETIC_WARNING = (
    "synthetic, không phải hiệu năng thực tế (synthetic evaluation, AI-assisted labels, "
    "not real-world performance)"
)
