"""initial schema

Revision ID: 0001
Revises:
"""

from collections.abc import Sequence

import sqlalchemy as sa
from alembic import op
from sqlalchemy.dialects import postgresql

revision: str = "0001"
down_revision: str | None = None
branch_labels: str | Sequence[str] | None = None
depends_on: str | Sequence[str] | None = None

RLS_TABLES = (
    "audit_log",
    "evidence",
    "evidence_reporters",
    "group_anchors",
    "group_fund_accounts",
    "groups",
    "org_official_accounts",
    "orgs",
)


def upgrade() -> None:
    op.create_table(
        "audit_log",
        sa.Column("id", sa.BigInteger(), autoincrement=True, nullable=False),
        sa.Column("request_id", sa.String(length=64), nullable=False),
        sa.Column("recipient_key", sa.String(length=35), nullable=True),
        sa.Column("verdict", sa.String(length=8), nullable=False),
        sa.Column(
            "reason_codes",
            postgresql.ARRAY(sa.Text()),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column("policy_version", sa.String(length=32), nullable=False),
        sa.Column("latency_ms", sa.Integer(), nullable=False),
        sa.Column(
            "created_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.CheckConstraint(
            "recipient_key IS NULL OR left(recipient_key, 3) = 'rk_'",
            name=op.f("ck_audit_log_recipient_key_prefix"),
        ),
        sa.CheckConstraint(
            "verdict IN ('red', 'amber', 'grey', 'green')", name=op.f("ck_audit_log_verdict_values")
        ),
        sa.CheckConstraint("latency_ms >= 0", name=op.f("ck_audit_log_latency_non_negative")),
        sa.PrimaryKeyConstraint("id", name=op.f("pk_audit_log")),
    )
    op.create_index("ix_audit_log_created_at", "audit_log", ["created_at"], unique=False)
    op.create_index("ix_audit_log_request_id", "audit_log", ["request_id"], unique=False)
    op.create_table(
        "evidence",
        sa.Column(
            "evidence_id", sa.UUID(), server_default=sa.text("gen_random_uuid()"), nullable=False
        ),
        sa.Column("indicator_type", sa.String(length=16), nullable=False),
        sa.Column("indicator_key", sa.Text(), nullable=False),
        sa.Column("indicator_display", sa.Text(), nullable=False),
        sa.Column("scam_type", sa.String(length=32), nullable=False),
        sa.Column("source", sa.String(length=32), nullable=False),
        sa.Column("status", sa.String(length=16), nullable=False),
        sa.Column("source_url", sa.Text(), nullable=True),
        sa.Column("distinct_reporters", sa.Integer(), server_default=sa.text("1"), nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("is_synthetic", sa.Boolean(), nullable=False),
        sa.CheckConstraint(
            "indicator_type <> 'account' OR indicator_display ~ '^[*]+[0-9]{4}$'",
            name=op.f("ck_evidence_account_indicator_display_masked"),
        ),
        sa.CheckConstraint(
            "indicator_type <> 'account' OR left(indicator_key, 3) = 'rk_'",
            name=op.f("ck_evidence_account_indicator_needs_rk_key"),
        ),
        sa.CheckConstraint(
            "indicator_type IN ('account', 'phone', 'domain', 'url')",
            name=op.f("ck_evidence_indicator_type_values"),
        ),
        sa.CheckConstraint(
            "scam_type IN ('impersonation_org', 'impersonation_role', 'fake_fundraising', 'investment', 'job_task', 'phishing_link', 'loan', 'other')",
            name=op.f("ck_evidence_scam_type_values"),
        ),
        sa.CheckConstraint(
            "source <> 'public_warning' OR (source_url IS NOT NULL AND source_url <> '')",
            name=op.f("ck_evidence_public_warning_needs_source_url"),
        ),
        sa.CheckConstraint(
            "source <> 'simulation' OR status IN ('simulation', 'retracted')",
            name=op.f("ck_evidence_simulation_source_needs_status"),
        ),
        sa.CheckConstraint(
            "source IN ('mod_confirmed', 'user_report', 'public_warning', 'curated_feed', 'simulation')",
            name=op.f("ck_evidence_source_values"),
        ),
        sa.CheckConstraint(
            "status <> 'simulation' OR source = 'simulation'",
            name=op.f("ck_evidence_simulation_status_needs_source"),
        ),
        sa.CheckConstraint(
            "status IN ('verified', 'unverified', 'simulation', 'retracted')",
            name=op.f("ck_evidence_status_values"),
        ),
        sa.CheckConstraint(
            "distinct_reporters >= 0", name=op.f("ck_evidence_reporters_non_negative")
        ),
        sa.PrimaryKeyConstraint("evidence_id", name=op.f("pk_evidence")),
        sa.UniqueConstraint("indicator_key", "scam_type", name="uq_evidence_dedup"),
    )
    op.create_index(
        "ix_evidence_lookup", "evidence", ["indicator_key", "status", "expires_at"], unique=False
    )
    op.create_table(
        "groups",
        sa.Column("guild_hash", sa.String(length=64), nullable=False),
        sa.Column(
            "payment_policy", sa.String(length=32), server_default=sa.text("'none'"), nullable=False
        ),
        sa.Column("set_by_hash", sa.String(length=64), nullable=True),
        sa.Column(
            "updated_at",
            sa.DateTime(timezone=True),
            server_default=sa.text("now()"),
            nullable=False,
        ),
        sa.Column("is_synthetic", sa.Boolean(), nullable=False),
        sa.CheckConstraint(
            "payment_policy IN ('declared_accounts_only', 'none')",
            name=op.f("ck_groups_payment_policy_values"),
        ),
        sa.PrimaryKeyConstraint("guild_hash", name=op.f("pk_groups")),
    )
    op.create_table(
        "orgs",
        sa.Column("org_id", sa.String(length=64), nullable=False),
        sa.Column("name", sa.Text(), nullable=False),
        sa.Column(
            "aliases", postgresql.ARRAY(sa.Text()), server_default=sa.text("'{}'"), nullable=False
        ),
        sa.Column(
            "domains", postgresql.ARRAY(sa.Text()), server_default=sa.text("'{}'"), nullable=False
        ),
        sa.Column(
            "hotlines", postgresql.ARRAY(sa.Text()), server_default=sa.text("'{}'"), nullable=False
        ),
        sa.Column(
            "never_asks",
            postgresql.ARRAY(sa.Text()),
            server_default=sa.text("'{}'"),
            nullable=False,
        ),
        sa.Column("source_url", sa.Text(), nullable=False),
        sa.Column("verified_at", sa.Date(), nullable=False),
        sa.Column("is_synthetic", sa.Boolean(), nullable=False),
        sa.CheckConstraint("source_url <> ''", name=op.f("ck_orgs_source_url_not_empty")),
        sa.PrimaryKeyConstraint("org_id", name=op.f("pk_orgs")),
    )
    op.create_table(
        "evidence_reporters",
        sa.Column("evidence_id", sa.UUID(), nullable=False),
        sa.Column("reporter_hash", sa.String(length=64), nullable=False),
        sa.ForeignKeyConstraint(
            ["evidence_id"],
            ["evidence.evidence_id"],
            name=op.f("fk_evidence_reporters_evidence_id_evidence"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("evidence_id", "reporter_hash", name=op.f("pk_evidence_reporters")),
    )
    op.create_table(
        "group_anchors",
        sa.Column("guild_hash", sa.String(length=64), nullable=False),
        sa.Column("member_hash", sa.String(length=64), nullable=False),
        sa.Column("role", sa.String(length=32), nullable=False),
        sa.Column("display_name", sa.Text(), nullable=True),
        sa.CheckConstraint(
            "role IN ('org_staff', 'bank_staff', 'police', 'teacher', 'admin', 'treasurer', 'org_support', 'other')",
            name=op.f("ck_group_anchors_role_values"),
        ),
        sa.ForeignKeyConstraint(
            ["guild_hash"],
            ["groups.guild_hash"],
            name=op.f("fk_group_anchors_guild_hash_groups"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("guild_hash", "member_hash", "role", name=op.f("pk_group_anchors")),
    )
    op.create_table(
        "group_fund_accounts",
        sa.Column("guild_hash", sa.String(length=64), nullable=False),
        sa.Column("recipient_key", sa.String(length=35), nullable=False),
        sa.Column("account_masked", sa.String(length=32), nullable=False),
        sa.CheckConstraint(
            "account_masked ~ '^[*]+[0-9]{4}$'",
            name=op.f("ck_group_fund_accounts_account_masked_format"),
        ),
        sa.CheckConstraint(
            "left(recipient_key, 3) = 'rk_'",
            name=op.f("ck_group_fund_accounts_recipient_key_prefix"),
        ),
        sa.ForeignKeyConstraint(
            ["guild_hash"],
            ["groups.guild_hash"],
            name=op.f("fk_group_fund_accounts_guild_hash_groups"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("guild_hash", "recipient_key", name=op.f("pk_group_fund_accounts")),
    )
    op.create_index(
        "ix_group_fund_accounts_recipient_key",
        "group_fund_accounts",
        ["recipient_key"],
        unique=False,
    )
    op.create_table(
        "org_official_accounts",
        sa.Column("org_id", sa.String(length=64), nullable=False),
        sa.Column("recipient_key", sa.String(length=35), nullable=False),
        sa.Column("account_masked", sa.String(length=32), nullable=False),
        sa.CheckConstraint(
            "account_masked ~ '^[*]+[0-9]{4}$'",
            name=op.f("ck_org_official_accounts_account_masked_format"),
        ),
        sa.CheckConstraint(
            "left(recipient_key, 3) = 'rk_'",
            name=op.f("ck_org_official_accounts_recipient_key_prefix"),
        ),
        sa.ForeignKeyConstraint(
            ["org_id"],
            ["orgs.org_id"],
            name=op.f("fk_org_official_accounts_org_id_orgs"),
            ondelete="CASCADE",
        ),
        sa.PrimaryKeyConstraint("org_id", "recipient_key", name=op.f("pk_org_official_accounts")),
    )
    op.create_index(
        "ix_org_official_accounts_recipient_key",
        "org_official_accounts",
        ["recipient_key"],
        unique=False,
    )

    # Supabase exposes tables through its API; with RLS on and no policy only the backend's
    # service role (which bypasses RLS) can read or write (privacy rule, contract s7).
    for table in RLS_TABLES:
        op.execute(f"ALTER TABLE {table} ENABLE ROW LEVEL SECURITY")


def downgrade() -> None:
    op.drop_index("ix_org_official_accounts_recipient_key", table_name="org_official_accounts")
    op.drop_table("org_official_accounts")
    op.drop_index("ix_group_fund_accounts_recipient_key", table_name="group_fund_accounts")
    op.drop_table("group_fund_accounts")
    op.drop_table("group_anchors")
    op.drop_table("evidence_reporters")
    op.drop_table("orgs")
    op.drop_table("groups")
    op.drop_index("ix_evidence_lookup", table_name="evidence")
    op.drop_table("evidence")
    op.drop_index("ix_audit_log_request_id", table_name="audit_log")
    op.drop_index("ix_audit_log_created_at", table_name="audit_log")
    op.drop_table("audit_log")
