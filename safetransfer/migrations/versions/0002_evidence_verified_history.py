"""evidence.verified_history_until for historical verified warnings

Revision ID: 0002
Revises: 0001

Only this column (T-41, D-110): when an expired verified row is restarted by a weaker report, the
end of its verified period is kept here so the policy can still see it as history for 730 days.
Provenance columns for historical warnings are deferred to T-43.
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op

revision: str = "0002"
down_revision: str | None = "0001"
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None


def upgrade() -> None:
    op.add_column(
        "evidence",
        sa.Column("verified_history_until", sa.DateTime(timezone=True), nullable=True),
    )


def downgrade() -> None:
    op.drop_column("evidence", "verified_history_until")
