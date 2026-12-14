"""Synthetic world: 14 days of history + a live simulator. ALL data here is synthetic.

Accounts live in the 999000... range (same convention as SafeTransfer), orgs carry a "-demo"
suffix, domains use the non-existent `.demo` TLD and authority cases point at example.invalid.
Keys are HMAC'd with a public demo key: this is not FW_HMAC_KEY and protects nothing.
"""

import hashlib
import hmac
import random
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from fraudwave_atlas.contracts import AtlasEvent, Indicator

DEMO_KEY = b"atlas-demo-key-not-a-secret"
BANKS = ["VCB", "MB", "TCB", "ACB", "VPB", "TPB", "BIDV", "Agribank", "VIB", "Sacombank"]


def _h(prefix: str, raw: str) -> str:
    return prefix + hmac.new(DEMO_KEY, raw.encode(), hashlib.sha256).hexdigest()[:32]


class Factory:
    def __init__(self, rng: random.Random) -> None:
        self.rng = rng
        self.acc_n = 0
        self.ph_n = 0

    def account(self, bank: str | None = None) -> Indicator:
        self.acc_n += 1
        bank = bank or self.rng.choice(BANKS)
        no = f"999000{self.rng.randint(0, 9_999_999):07d}"
        return Indicator(type="account", key=_h("rk_", f"{bank}:{no}"), display="******" + no[-4:], bank=bank)

    def phone(self) -> Indicator:
        self.ph_n += 1
        no = f"09{self.rng.randint(0, 99_999_999):08d}"
        return Indicator(type="phone", key=_h("ph_", no), display=no[:2] + "******" + no[-2:])

    @staticmethod
    def domain(name: str) -> Indicator:
        return Indicator(type="domain", key=name, display=name)


@dataclass
class Ring:
    code: str
    org: str
    scam_type: str
    lure: str
    groups: list[str]
    role: str | None = None
    accounts: list[Indicator] = field(default_factory=list)
    phones: list[Indicator] = field(default_factory=list)
    domains: list[Indicator] = field(default_factory=list)
    activity: float = 1.0
    verify: str | None = None  # "mod" | "authority" | None
    authority: str | None = None
    never_asks_transfer: bool = False

    def pool(self) -> list[Indicator]:
        """Interleaved so a ring's first events already mix accounts with channels."""
        out, lists = [], [self.domains, self.accounts, self.phones]
        for i in range(max(map(len, lists))):
            out += [lst[i] for lst in lists if i < len(lst)]
        return out


GROUPS = [
    "Lớp 5A · TH-demo",
    "Lớp 3B · TH-demo",
    "Khu phố 3 · P.7",
    "Chung cư Sky-B",
    "Hội phụ huynh K12",
    "Sinh viên KTX-B",
    "Việc làm Online HCM",
    "Hội đồng hương QN",
    "CLB Hưu trí P.7",
    "Cộng đồng Crypto VN-demo",
]


def build_rings(f: Factory) -> list[Ring]:
    d = Factory.domain
    rings = [
        Ring(
            "EVN",
            "EVN-demo",
            "impersonation_org",
            "Hoàn tiền điện",
            GROUPS[2:4] + [GROUPS[8]],
            accounts=[f.account() for _ in range(6)],
            phones=[f.phone() for _ in range(3)],
            domains=[d("evn-hoantien.demo"), d("evn-cskh-24h.demo")],
            activity=1.4,
            verify="authority",
            authority="Công an tỉnh A (mô phỏng)",
        ),
        Ring(
            "BHXH",
            "BHXH-demo",
            "phishing_link",
            "Cập nhật sinh trắc VssID",
            [GROUPS[4], GROUPS[2], GROUPS[8]],
            accounts=[f.account() for _ in range(2)],
            phones=[f.phone() for _ in range(3)],
            domains=[d("bhxh-vneid.demo"), d("vssid-capnhat.demo"), d("dichvucong-bhxh.demo")],
            activity=1.2,
            verify="mod",
            never_asks_transfer=True,
        ),
        Ring(
            "TEACHER",
            "Trường TH-demo",
            "impersonation_role",
            "Đóng quỹ lớp gấp",
            GROUPS[0:2],
            role="teacher",
            accounts=[f.account() for _ in range(3)],
            phones=[f.phone()],
            activity=0.9,
            verify="mod",
        ),
        Ring(
            "JOB",
            "Sàn TMĐT-demo",
            "job_task",
            "Cộng tác viên chốt đơn hoa hồng 30%",
            GROUPS[5:7],
            accounts=[f.account() for _ in range(8)],
            phones=[f.phone() for _ in range(3)],
            domains=[d("san-ctv-online.demo"), d("nhiemvu-hoahong.demo")],
            activity=1.1,
        ),
        Ring(
            "INVEST",
            "Quỹ đầu tư-demo",
            "investment",
            "Đầu tư tiền ảo lãi 30%/tháng",
            [GROUPS[9], GROUPS[6]],
            accounts=[f.account() for _ in range(12)],
            phones=[f.phone(), f.phone()],
            domains=[d("vn-crypto-profit.demo"), d("quy-dautu-an.demo")],
            activity=0.8,
            verify="authority",
            authority="Cục CSHS (mô phỏng)",
        ),
        Ring(
            "CHARITY",
            "Quỹ thiện nguyện-demo",
            "fake_fundraising",
            "Ủng hộ đồng bào vùng lũ",
            [GROUPS[7], GROUPS[8]],
            accounts=[f.account() for _ in range(3)],
            phones=[f.phone()],
            domains=[d("cuutro-vunglu.demo")],
            activity=0.7,
        ),
        Ring(
            "POLICE",
            "Công an-demo",
            "impersonation_org",
            "Phong toả tài khoản, chuyển tiền 'xác minh'",
            [GROUPS[8], GROUPS[3]],
            accounts=[f.account() for _ in range(2)],
            phones=[f.phone() for _ in range(2)],
            domains=[d("dichvucong-congan.demo")],
            activity=0.9,
            never_asks_transfer=True,
        ),
    ]
    by = {r.code: r for r in rings}
    # Money-layering mules shared by JOB and INVEST; one call-centre phone shared by EVN and POLICE.
    mules = [f.account("MB"), f.account("TCB")]
    for code in ("JOB", "INVEST"):  # early in the pool so both rings really use them
        by[code].accounts[1:1] = mules
    by["POLICE"].phones.append(by["EVN"].phones[0])
    return rings


NEW_RING_TEMPLATES = [
    (
        "BANK",
        "VCB-demo",
        "phishing_link",
        "Nâng hạn mức thẻ tín dụng",
        [GROUPS[3], GROUPS[4]],
        ["vcb-nanghanmuc.demo", "the-tindung-uudai.demo"],
    ),
    (
        "TAX",
        "Thuế-demo",
        "impersonation_org",
        "Hoàn thuế TNCN qua app giả",
        [GROUPS[2], GROUPS[8]],
        ["hoanthue-tncn.demo"],
    ),
    (
        "LOAN",
        "App vay-demo",
        "loan",
        "Vay nhanh không thế chấp, phí giải ngân",
        [GROUPS[5], GROUPS[6]],
        ["vaynhanh-24h.demo"],
    ),
]

OFFICIAL = [("EVN-demo", 2), ("BHXH-demo", 1), ("Quỹ thiện nguyện-demo", 1), ("Trường TH-demo", 1)]


class World:
    def __init__(self, seed: int = 7) -> None:
        self.rng = random.Random(seed)
        self.f = Factory(self.rng)
        self.rings = build_rings(self.f)
        self.officials: dict[str, list[Indicator]] = {
            org: [self.f.account("VCB") for _ in range(n)] for org, n in OFFICIAL
        }
        self.n = 0
        self.introduced: dict[str, int] = {r.code: 2 for r in self.rings}
        self._new_ring_idx = 0

    def _id(self) -> str:
        self.n += 1
        return f"ev_{self.n:06d}"

    # -- event generators ---------------------------------------------------------------------
    def official_events(self, ts: datetime) -> list[AtlasEvent]:
        out = []
        for org, accs in self.officials.items():
            for a in accs:
                out.append(
                    AtlasEvent(
                        event_id=self._id(),
                        ts=ts,
                        kind="official_account",
                        source="registry",
                        indicators=[a],
                        claimed_org=org,
                    )
                )
        return out

    def ring_event(self, ring: Ring, ts: datetime, grow: float = 0.08) -> AtlasEvent:
        rng = self.rng
        pool = ring.pool()
        k = self.introduced[ring.code]
        if k < len(pool) and rng.random() < grow:
            k += 1
            self.introduced[ring.code] = k
        visible = pool[:k] if k >= 2 else pool[:2]
        # Order matters for growth: interleave so early events already span types.
        roll = rng.random()
        group = rng.choice(ring.groups)
        if roll < 0.45:
            chans = [i for i in visible if i.type != "account"] or visible
            inds = rng.sample(chans, min(len(chans), rng.choice([1, 2])))
            if rng.random() < 0.35:
                accs = [i for i in visible if i.type == "account"]
                if accs:
                    inds.append(rng.choice(accs))
            tier = rng.choice([1, 2, 2, 3])
            return AtlasEvent(
                event_id=self._id(),
                ts=ts,
                kind="screening",
                source="guardians",
                indicators=_uniq(inds),
                claimed_org=ring.org,
                claimed_role=ring.role,
                group=group,
                scam_type=ring.scam_type,
                lure=ring.lure,
                tier=tier,
                reason_codes=["C1", "C7"] + (["C6"] if ring.never_asks_transfer else []),
            )
        if roll < 0.82:
            accs = [i for i in visible if i.type == "account"] or [ring.accounts[0]]
            inds = [rng.choice(accs)]
            if rng.random() < 0.4:
                others = [i for i in visible if i.type != "account"]
                if others:
                    inds.append(rng.choice(others))
            verdict = "red" if rng.random() < 0.5 else "amber"
            reasons = ["C2"] if verdict == "red" else ["registry_unknown"]
            if ring.never_asks_transfer and verdict == "red":
                reasons.append("C6")
            return AtlasEvent(
                event_id=self._id(),
                ts=ts,
                kind="transfer_check",
                source="safetransfer",
                indicators=_uniq(inds),
                claimed_org=ring.org,
                claimed_role=ring.role,
                group=group,
                scam_type=ring.scam_type,
                verdict=verdict,
                reason_codes=reasons,
            )
        inds = [rng.choice(visible)]
        return AtlasEvent(
            event_id=self._id(),
            ts=ts,
            kind="user_report",
            source="discord_mod",
            indicators=inds,
            claimed_org=ring.org,
            group=group,
            scam_type=ring.scam_type,
        )

    def verification_event(self, ring: Ring, ts: datetime) -> AtlasEvent | None:
        k = self.introduced[ring.code]
        accs = [i for i in ring.pool()[:k] if i.type == "account"] or ring.accounts[:1]
        if ring.verify == "mod":
            return AtlasEvent(
                event_id=self._id(),
                ts=ts,
                kind="mod_confirm",
                source="discord_mod",
                indicators=accs[:1],
                claimed_org=ring.org,
                group=ring.groups[0],
                scam_type=ring.scam_type,
            )
        if ring.verify == "authority":
            listed = accs[: max(2, len(accs) // 2)]
            return AtlasEvent(
                event_id=self._id(),
                ts=ts,
                kind="public_warning",
                source="authority",
                indicators=listed,
                claimed_org=ring.org,
                scam_type=ring.scam_type,
                authority=ring.authority,
                source_url=f"https://example.invalid/canh-bao/{ring.code.lower()}-{ts:%Y%m%d}",
            )
        return None

    def history(self, days: int = 14) -> list[AtlasEvent]:
        now = datetime.now(UTC)
        start = now - timedelta(days=days)
        events = self.official_events(start)
        for ring in self.rings:
            begin = start + timedelta(days=self.rng.uniform(0, days * 0.55))
            n = int(self.rng.randint(32, 48) * ring.activity)
            span = (now - timedelta(minutes=20) - begin).total_seconds()
            stamps = sorted(begin + timedelta(seconds=self.rng.uniform(0, span)) for _ in range(n))
            verify_at = int(n * 0.55)
            for i, ts in enumerate(stamps):
                events.append(self.ring_event(ring, ts, grow=0.4))
                if i == verify_at and ring.verify:
                    ev = self.verification_event(ring, ts + timedelta(hours=2))
                    if ev:
                        events.append(ev)
        # A few green checks to official accounts: the graph must keep them clean.
        for _ in range(12):
            org = self.rng.choice(list(self.officials))
            ts = start + timedelta(seconds=self.rng.uniform(0, days * 86400))
            events.append(
                AtlasEvent(
                    event_id=self._id(),
                    ts=ts,
                    kind="transfer_check",
                    source="safetransfer",
                    indicators=[self.rng.choice(self.officials[org])],
                    claimed_org=org,
                    group=self.rng.choice(GROUPS),
                    verdict="green",
                    reason_codes=[],
                )
            )
        # Unlinked grey noise: isolated one-off checks.
        for _ in range(8):
            ts = start + timedelta(seconds=self.rng.uniform(0, days * 86400))
            events.append(
                AtlasEvent(
                    event_id=self._id(),
                    ts=ts,
                    kind="transfer_check",
                    source="safetransfer",
                    indicators=[self.f.account()],
                    verdict="grey",
                    group=self.rng.choice(GROUPS),
                )
            )
        events.sort(key=lambda e: e.ts)
        return events

    # -- live ---------------------------------------------------------------------------------
    def live_event(self) -> AtlasEvent:
        now = datetime.now(UTC)
        ring = self.rng.choices(self.rings, weights=[r.activity for r in self.rings])[0]
        # Scammers rotate mule accounts but reuse their channels: a brand-new account shows up
        # next to a known domain/phone, and the graph links it before anyone reports it.
        if self.rng.random() < 0.12:
            fresh = self.f.account()
            ring.accounts.append(fresh)
            chan = self.rng.choice(ring.phones + ring.domains or ring.accounts)
            return AtlasEvent(
                event_id=self._id(),
                ts=now,
                kind="screening",
                source="guardians",
                indicators=[chan, fresh],
                claimed_org=ring.org,
                claimed_role=ring.role,
                group=self.rng.choice(ring.groups),
                scam_type=ring.scam_type,
                lure=ring.lure,
                tier=1,
                reason_codes=["C7"],
            )
        return self.ring_event(ring, now, grow=0.05)

    def wave_events(self, org: str | None = None, n: int = 14) -> list[AtlasEvent]:
        ring = next((r for r in self.rings if r.org == org), None) or next(r for r in self.rings if r.code == "BHXH")
        # The wave hits new groups with a fresh domain + fresh accounts.
        fresh_dom = Factory.domain(f"{ring.code.lower()}-xacthuc-{self.rng.randint(10, 99)}.demo")
        ring.domains.append(fresh_dom)
        fresh_accs = [self.f.account() for _ in range(2)]
        ring.accounts.extend(fresh_accs)
        self.introduced[ring.code] = len(ring.pool())
        out = []
        for i in range(n):
            now = datetime.now(UTC)
            inds = [fresh_dom] if i % 3 else [fresh_dom, self.rng.choice(fresh_accs)]
            if i % 4 == 0:
                inds.append(self.rng.choice(ring.phones or ring.domains))
            out.append(
                AtlasEvent(
                    event_id=self._id(),
                    ts=now,
                    kind="screening",
                    source="guardians",
                    indicators=_uniq(inds),
                    claimed_org=ring.org,
                    group=self.rng.choice(GROUPS),
                    scam_type=ring.scam_type,
                    lure=ring.lure,
                    tier=self.rng.choice([2, 3]),
                    reason_codes=["C1", "C4", "C7"],
                )
            )
        return out

    def spawn_ring(self) -> Ring:
        code, org, st, lure, groups, doms = NEW_RING_TEMPLATES[self._new_ring_idx % len(NEW_RING_TEMPLATES)]
        self._new_ring_idx += 1
        ring = Ring(
            f"{code}{self._new_ring_idx}",
            org,
            st,
            lure,
            groups,
            accounts=[self.f.account() for _ in range(3)],
            phones=[self.f.phone()],
            domains=[Factory.domain(d) for d in doms],
            activity=2.2,
        )
        self.rings.append(ring)
        self.introduced[ring.code] = 3
        return ring


def _uniq(inds: list[Indicator]) -> list[Indicator]:
    seen, out = set(), []
    for i in inds:
        if i.key not in seen:
            seen.add(i.key)
            out.append(i)
    return out
