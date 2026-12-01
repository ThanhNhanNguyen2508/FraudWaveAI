"""Org Registry search and Group Trust writes for the API (T-22, K09 PENDING, contract s5.4-5.5).

Group trust decides which accounts count as a group's own (a match can turn a verdict green), so
changing it is the most sensitive write in the API:
- only clients named in `FW_GROUP_TRUST_WRITERS` may do it (deny by default); the client comes from
  the API key, never from the body. The Discord bot must check the caller is a server admin;
- a synthetic (demo / golden) group can never be changed through the API, and a group created here
  is never synthetic, so demo data and live data stay apart;
- the raw account number is only used in memory to compute the key; rows keep the key and the
  masked number. `member_hash` / `guild_hash` must carry their salted-hash prefix, which a raw
  Discord ID (all digits) cannot.
A PUT replaces the anchors and fund accounts as a whole inside one transaction, so a retry gives the
same result and two PUTs on one group cannot interleave.
"""

import logging
from collections.abc import Mapping
from datetime import UTC, datetime

from sqlalchemy import delete
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from fraudweave.api.errors import ApiError, ErrorCode
from fraudweave.common.contracts import (
    FundAccountOut,
    GroupAnchorOut,
    GroupTrustRequest,
    GroupTrustResponse,
    RecipientInput,
    RegistryOrg,
    RegistryOrgsResponse,
)
from fraudweave.registry.repository import MAX_SEARCH_RESULTS, OrgRecord, get_org, search_orgs
from fraudweave.safetransfer.service import Clock, normalize_recipient
from fraudweave.storage.models import Group, GroupAnchor, GroupFundAccount

logger = logging.getLogger(__name__)


def _unavailable(exc: SQLAlchemyError, what: str, request_id: str) -> ApiError:
    logger.error("%s storage failure %s request_id=%s", what, type(exc).__name__, request_id)
    return ApiError(503, ErrorCode.INTERNAL_ERROR, "The registry is temporarily unavailable")


def _registry_org(org: OrgRecord) -> RegistryOrg:
    return RegistryOrg(
        org_id=org.org_id,
        name=org.name,
        aliases=list(org.aliases),
        domains=list(org.domains),
        hotlines=list(org.hotlines),
        official_account_keys=sorted(org.official_account_keys),
        never_asks=list(org.never_asks),
        source_url=org.source_url,
        verified_at=org.verified_at,
        is_synthetic=org.is_synthetic,
    )


class OrgRegistryService:
    def __init__(self, session_factory: sessionmaker[Session]) -> None:
        self._sessions = session_factory

    def describe(
        self, org_id: str, *, include_synthetic: bool, request_id: str
    ) -> RegistryOrg | None:
        """One org by id, or None; a synthetic org is hidden unless `include_synthetic`."""
        try:
            with self._sessions() as session:
                org = get_org(session, org_id, include_synthetic=include_synthetic)
        except SQLAlchemyError as exc:
            raise _unavailable(exc, "registry lookup", request_id) from exc
        return _registry_org(org) if org is not None else None

    def search(self, query: str | None, request_id: str) -> RegistryOrgsResponse:
        try:
            with self._sessions() as session:
                orgs = search_orgs(session, query, MAX_SEARCH_RESULTS)
        except SQLAlchemyError as exc:
            raise _unavailable(exc, "registry search", request_id) from exc
        return RegistryOrgsResponse(orgs=[_registry_org(o) for o in orgs])


class GroupTrustService:
    def __init__(
        self,
        session_factory: sessionmaker[Session],
        hmac_key: bytes,
        writers: frozenset[str] = frozenset(),
        *,
        clock: Clock = lambda: datetime.now(UTC),
    ) -> None:
        self._sessions = session_factory
        self._hmac_key = hmac_key
        self._writers = writers
        self._clock = clock

    def put(
        self, guild_hash: str, request: GroupTrustRequest, request_id: str, client: str
    ) -> GroupTrustResponse:
        """Replace the trust settings of one guild; ApiError for a denied client or bad input."""
        # PENDING-NEED-CONFIRM-CONTRACT(K09): who may call /setup and its payload follow s5.4 draft
        if client not in self._writers:
            logger.warning("group trust write denied client=%s request_id=%s", client, request_id)
            raise ApiError(403, ErrorCode.BAD_REQUEST, "This client may not change group trust")
        funds = self._fund_accounts(request)
        now = self._clock()
        try:
            with self._sessions() as session:
                response = self._replace(session, guild_hash, request, funds, now)
                session.commit()
        except SQLAlchemyError as exc:
            raise _unavailable(exc, "group trust", request_id) from exc
        # the only trace of who changed a group's trust (no audit table yet); no identifiers
        logger.info(
            "group trust written client=%s accounts=%d anchors=%d request_id=%s",
            client,
            len(response.declared_fund_accounts),
            len(response.anchors),
            request_id,
        )
        return response

    def _fund_accounts(self, request: GroupTrustRequest) -> dict[str, str]:
        """Return {recipient_key: account_masked}; a repeated account is stored once."""
        funds: dict[str, str] = {}
        for account in request.declared_fund_accounts:
            recipient = normalize_recipient(
                RecipientInput(bank=account.bank, account_no=account.account_no), self._hmac_key
            )
            funds.setdefault(recipient.recipient_key, recipient.account_masked)
        return funds

    @staticmethod
    def _replace(
        session: Session,
        guild_hash: str,
        request: GroupTrustRequest,
        funds: Mapping[str, str],
        now: datetime,
    ) -> GroupTrustResponse:
        values = {
            "payment_policy": request.payment_policy,
            "set_by_hash": request.set_by_hash,
            "updated_at": now,
        }
        # The upsert takes the row lock, so concurrent PUTs on one guild run one after the other.
        # `where` keeps a synthetic row out of reach: nothing is returned and nothing changes.
        written = session.execute(
            pg_insert(Group)
            .values(guild_hash=guild_hash, is_synthetic=False, **values)
            .on_conflict_do_update(
                index_elements=[Group.guild_hash],
                set_=values,
                where=Group.is_synthetic.is_(False),
            )
            .returning(Group.guild_hash)
        ).scalar()
        if written is None:
            raise ApiError(
                400, ErrorCode.BAD_REQUEST, "This group cannot be changed through the API"
            )
        session.execute(delete(GroupAnchor).where(GroupAnchor.guild_hash == guild_hash))
        session.execute(delete(GroupFundAccount).where(GroupFundAccount.guild_hash == guild_hash))
        for anchor in request.anchors:
            session.add(
                GroupAnchor(
                    guild_hash=guild_hash,
                    role=anchor.role,
                    member_hash=anchor.member_hash,
                    display_name=anchor.display_name,
                )
            )
        for key, masked in funds.items():
            session.add(
                GroupFundAccount(guild_hash=guild_hash, recipient_key=key, account_masked=masked)
            )
        session.flush()
        return GroupTrustResponse(
            guild_hash=guild_hash,
            payment_policy=request.payment_policy,
            anchors=[
                GroupAnchorOut(role=a.role, member_hash=a.member_hash, display_name=a.display_name)
                for a in request.anchors
            ],
            declared_fund_accounts=[
                FundAccountOut(account_masked=masked, recipient_key=key)
                for key, masked in funds.items()
            ],
            updated_at=now,
        )
