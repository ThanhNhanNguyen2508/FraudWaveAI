"""SQLAlchemy models: org registry, group trust, evidence, audit log (T-14).

Privacy (privacy-security rule): only `recipient_key` (HMAC), `account_masked`, salted hashes and
amount bands are stored. No raw account number, message text, Discord ID or exact amount has a
column here. Enum-like columns are CHECK-constrained so a bad value cannot reach the policy.
"""

import uuid
from datetime import date, datetime

from sqlalchemy import (
    BigInteger,
    Boolean,
    CheckConstraint,
    Date,
    DateTime,
    ForeignKey,
    Index,
    Integer,
    MetaData,
    String,
    Text,
    UniqueConstraint,
    func,
    text,
)
from sqlalchemy.dialects.postgresql import ARRAY, UUID
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

# Stable constraint names keep Alembic migrations deterministic.
NAMING_CONVENTION = {
    "ix": "ix_%(table_name)s_%(column_0_N_name)s",
    "uq": "uq_%(table_name)s_%(column_0_N_name)s",
    "ck": "ck_%(table_name)s_%(constraint_name)s",
    "fk": "fk_%(table_name)s_%(column_0_name)s_%(referred_table_name)s",
    "pk": "pk_%(table_name)s",
}

# Values mirror common/contracts.py; the tests compare them so the two cannot drift apart.
EVIDENCE_STATUSES = ("verified", "unverified", "simulation", "retracted")
EVIDENCE_SOURCES = ("mod_confirmed", "user_report", "public_warning", "curated_feed", "simulation")
SCAM_TYPES = (
    "impersonation_org",
    "impersonation_role",
    "fake_fundraising",
    "investment",
    "job_task",
    "phishing_link",
    "loan",
    "other",
)
INDICATOR_TYPES = ("account", "phone", "domain", "url")
VERDICTS = ("red", "amber", "grey", "green")
PAYMENT_POLICIES = ("declared_accounts_only", "none")
GROUP_ROLES = (
    "org_staff",
    "bank_staff",
    "police",
    "teacher",
    "admin",
    "treasurer",
    "org_support",
    "other",
)


# Same shape as normalize.mask_account(): stars, then the last four digits.
MASKED_CHECK = "account_masked ~ '^[*]+[0-9]{4}$'"


def _in(column: str, values: tuple[str, ...]) -> str:
    return f"{column} IN ({', '.join(repr(v) for v in values)})"


class Base(DeclarativeBase):
    metadata = MetaData(naming_convention=NAMING_CONVENTION)


class Org(Base):
    """Org Registry row (contract s5.5). Real rows need a `source_url` from the org's own site."""

    __tablename__ = "orgs"

    org_id: Mapped[str] = mapped_column(String(64), primary_key=True)
    name: Mapped[str] = mapped_column(Text)
    aliases: Mapped[list[str]] = mapped_column(ARRAY(Text), server_default=text("'{}'"))
    domains: Mapped[list[str]] = mapped_column(ARRAY(Text), server_default=text("'{}'"))
    hotlines: Mapped[list[str]] = mapped_column(ARRAY(Text), server_default=text("'{}'"))
    never_asks: Mapped[list[str]] = mapped_column(ARRAY(Text), server_default=text("'{}'"))
    source_url: Mapped[str] = mapped_column(Text)
    verified_at: Mapped[date] = mapped_column(Date)
    is_synthetic: Mapped[bool] = mapped_column(Boolean)

    __table_args__ = (CheckConstraint("source_url <> ''", name="source_url_not_empty"),)


class OrgOfficialAccount(Base):
    """One official account of an org, stored as recipient_key + masked number only."""

    __tablename__ = "org_official_accounts"

    org_id: Mapped[str] = mapped_column(
        ForeignKey("orgs.org_id", ondelete="CASCADE"), primary_key=True
    )
    recipient_key: Mapped[str] = mapped_column(String(35), primary_key=True)
    account_masked: Mapped[str] = mapped_column(String(32))

    __table_args__ = (
        CheckConstraint("left(recipient_key, 3) = 'rk_'", name="recipient_key_prefix"),
        CheckConstraint(MASKED_CHECK, name="account_masked_format"),
        Index("ix_org_official_accounts_recipient_key", "recipient_key"),
    )


class Group(Base):
    """Group Trust: payment policy of one Discord guild, identified only by `guild_hash`."""

    __tablename__ = "groups"

    guild_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    payment_policy: Mapped[str] = mapped_column(String(32), server_default=text("'none'"))
    set_by_hash: Mapped[str | None] = mapped_column(String(64))
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())
    is_synthetic: Mapped[bool] = mapped_column(Boolean)

    __table_args__ = (
        CheckConstraint(_in("payment_policy", PAYMENT_POLICIES), name="payment_policy_values"),
    )


class GroupAnchor(Base):
    """A member whose role the group vouches for (teacher, treasurer, ...), by `member_hash`."""

    __tablename__ = "group_anchors"

    guild_hash: Mapped[str] = mapped_column(
        ForeignKey("groups.guild_hash", ondelete="CASCADE"), primary_key=True
    )
    member_hash: Mapped[str] = mapped_column(String(64), primary_key=True)
    role: Mapped[str] = mapped_column(String(32), primary_key=True)
    display_name: Mapped[str | None] = mapped_column(Text)

    __table_args__ = (CheckConstraint(_in("role", GROUP_ROLES), name="role_values"),)


class GroupFundAccount(Base):
    """A fund account the group declared; only recipient_key + masked number are kept."""

    __tablename__ = "group_fund_accounts"

    guild_hash: Mapped[str] = mapped_column(
        ForeignKey("groups.guild_hash", ondelete="CASCADE"), primary_key=True
    )
    recipient_key: Mapped[str] = mapped_column(String(35), primary_key=True)
    account_masked: Mapped[str] = mapped_column(String(32))

    __table_args__ = (
        CheckConstraint("left(recipient_key, 3) = 'rk_'", name="recipient_key_prefix"),
        CheckConstraint(MASKED_CHECK, name="account_masked_format"),
        Index("ix_group_fund_accounts_recipient_key", "recipient_key"),
    )


class Evidence(Base):
    """One indicator + scam type, merged across reports (dedup key, contract s5.3)."""

    __tablename__ = "evidence"

    evidence_id: Mapped[uuid.UUID] = mapped_column(
        UUID(as_uuid=True), primary_key=True, server_default=text("gen_random_uuid()")
    )
    indicator_type: Mapped[str] = mapped_column(String(16))
    indicator_key: Mapped[str] = mapped_column(Text)  # recipient_key for accounts
    indicator_display: Mapped[str] = mapped_column(Text)  # masked for accounts
    scam_type: Mapped[str] = mapped_column(String(32))
    source: Mapped[str] = mapped_column(String(32))
    status: Mapped[str] = mapped_column(String(16))
    source_url: Mapped[str | None] = mapped_column(Text)
    distinct_reporters: Mapped[int] = mapped_column(Integer, server_default=text("1"))
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    # NOT NULL: simulation rows "never expire" (contract s7); writers give them a far date.
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    is_synthetic: Mapped[bool] = mapped_column(Boolean)
    # Set when a verified row that expired is restarted by a weaker report: the verified period
    # then ended here, and it still counts as history for 730 days (T-41, D-110). Null otherwise.
    verified_history_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    # Provenance of rows imported from a public-warning dataset (T-43, D-122 Q2); null otherwise.
    dataset_id: Mapped[str | None] = mapped_column(String(64))
    dataset_record_id: Mapped[str | None] = mapped_column(String(64))
    dataset_source_url: Mapped[str | None] = mapped_column(Text)
    authority: Mapped[str | None] = mapped_column(Text)
    published_on: Mapped[date | None] = mapped_column(Date)

    __table_args__ = (
        UniqueConstraint("indicator_key", "scam_type", name="uq_evidence_dedup"),
        CheckConstraint(
            "(dataset_id IS NULL) = (dataset_record_id IS NULL)"
            " AND (dataset_id IS NULL) = (dataset_source_url IS NULL)",
            name="dataset_provenance_pair",
        ),
        CheckConstraint(_in("indicator_type", INDICATOR_TYPES), name="indicator_type_values"),
        CheckConstraint(_in("scam_type", SCAM_TYPES), name="scam_type_values"),
        CheckConstraint(_in("source", EVIDENCE_SOURCES), name="source_values"),
        CheckConstraint(_in("status", EVIDENCE_STATUSES), name="status_values"),
        CheckConstraint("distinct_reporters >= 0", name="reporters_non_negative"),
        # Privacy: an account indicator is stored as an HMAC key plus a masked display only.
        CheckConstraint(
            "indicator_type <> 'account' OR left(indicator_key, 3) = 'rk_'",
            name="account_indicator_needs_rk_key",
        ),
        CheckConstraint(
            "indicator_type <> 'account' OR indicator_display ~ '^[*]+[0-9]{4}$'",
            name="account_indicator_display_masked",
        ),
        # K05: a public warning without a source_url cannot be shown or trusted.
        CheckConstraint(
            "source <> 'public_warning' OR (source_url IS NOT NULL AND source_url <> '')",
            name="public_warning_needs_source_url",
        ),
        # Simulation evidence only counts in demo mode, so it must stay identifiable at rest:
        # the simulation source and the simulation status go together (until retracted).
        CheckConstraint(
            "source <> 'simulation' OR status IN ('simulation', 'retracted')",
            name="simulation_source_needs_status",
        ),
        CheckConstraint(
            "status <> 'simulation' OR source = 'simulation'",
            name="simulation_status_needs_source",
        ),
        Index("ix_evidence_lookup", "indicator_key", "status", "expires_at"),
    )


class EvidenceReporter(Base):
    """Salted reporter hash per evidence row, so distinct reporters can be counted."""

    __tablename__ = "evidence_reporters"

    evidence_id: Mapped[uuid.UUID] = mapped_column(
        ForeignKey("evidence.evidence_id", ondelete="CASCADE"), primary_key=True
    )
    reporter_hash: Mapped[str] = mapped_column(String(64), primary_key=True)


class AuditLog(Base):
    """One row per verdict: ids, key and outcome only, never a raw identifier (contract s7)."""

    __tablename__ = "audit_log"

    id: Mapped[int] = mapped_column(BigInteger, primary_key=True, autoincrement=True)
    request_id: Mapped[str] = mapped_column(String(64))
    recipient_key: Mapped[str | None] = mapped_column(String(35))
    verdict: Mapped[str] = mapped_column(String(8))
    reason_codes: Mapped[list[str]] = mapped_column(ARRAY(Text), server_default=text("'{}'"))
    policy_version: Mapped[str] = mapped_column(String(32))
    latency_ms: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), server_default=func.now())

    __table_args__ = (
        CheckConstraint(_in("verdict", VERDICTS), name="verdict_values"),
        CheckConstraint("latency_ms >= 0", name="latency_non_negative"),
        CheckConstraint(
            "recipient_key IS NULL OR left(recipient_key, 3) = 'rk_'", name="recipient_key_prefix"
        ),
        Index("ix_audit_log_created_at", "created_at"),
        Index("ix_audit_log_request_id", "request_id"),
    )
