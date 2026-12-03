"""evidence provenance columns for imported public warnings

Revision ID: 0003
Revises: 0002

T-43 (D-122 Q2, D-123): five nullable columns tie an imported row to its dataset record. Existing
rows are not touched. `dataset_id`, `dataset_record_id` and `dataset_source_url` (the record's
link, kept apart from `source_url` which a later moderator report may replace) are set together
or not at all.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0003"
down_revision: str | None = "0002"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column("evidence", sa.Column("dataset_id", sa.String(64), nullable=True))
    op.add_column("evidence", sa.Column("dataset_record_id", sa.String(64), nullable=True))
    op.add_column("evidence", sa.Column("dataset_source_url", sa.Text(), nullable=True))
    op.add_column("evidence", sa.Column("authority", sa.Text(), nullable=True))
    op.add_column("evidence", sa.Column("published_on", sa.Date(), nullable=True))
    op.create_check_constraint(
        op.f("ck_evidence_dataset_provenance_pair"),
        "evidence",
        "(dataset_id IS NULL) = (dataset_record_id IS NULL)"
        " AND (dataset_id IS NULL) = (dataset_source_url IS NULL)",
    )


def downgrade() -> None:
    op.drop_constraint(op.f("ck_evidence_dataset_provenance_pair"), "evidence", type_="check")
    op.drop_column("evidence", "published_on")
    op.drop_column("evidence", "authority")
    op.drop_column("evidence", "dataset_source_url")
    op.drop_column("evidence", "dataset_record_id")
    op.drop_column("evidence", "dataset_id")
