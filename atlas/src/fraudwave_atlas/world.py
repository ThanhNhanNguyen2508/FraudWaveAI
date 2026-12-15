"""Synthetic world: 14 days of history + a live simulator. ALL data here is synthetic.

Accounts live in the 999000... range (same convention as SafeTransfer), orgs carry a "-demo"
suffix, domains use the non-existent `.demo` TLD and authority cases point at example.invalid.

The world also keeps ground truth (which indicator belongs to which gang, which ones are
innocent bystanders), so the graph's inferences can be measured instead of merely shown.
"""

import random
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta

from fraudwave_atlas import keys, registry, scripts
from fraudwave_atlas.contracts import AtlasEvent, Indicator

BANKS = list(keys.BANK_BINS)
AMOUNT_BANDS = ["lt_1m", "1m_10m", "10m_50m", "gt_50m"]
HISTORY_DAYS = 14


class Factory:
    def __init__(self, rng: random.Random, key: bytes) -> None:
        self.rng = rng
        self.key = key

    def account(self, bank: str | None = None, number: str | None = None) -> Indicator:
        bank = bank or self.rng.choice(BANKS)
        number = number or f"{keys.SYNTHETIC_PREFIX}{self.rng.randint(0, 9_999_999):07d}"
        return Indicator(
            type="account",
            key=keys.recipient_key(keys.BANK_BINS[bank], number, self.key),
            display=keys.mask_account(number),
            bank=bank,
        )

    def phone(self) -> Indicator:
        number = f"09{self.rng.randint(0, 99_999_999):08d}"
        return Indicator(type="phone", key=keys.phone_key(number, self.key), display=keys.mask_phone(number))

    @staticmethod
    def domain(name: str) -> Indicator:
        return Indicator(type="domain", key=name, display=name)

    @staticmethod
    def url(value: str) -> Indicator:
        return Indicator(type="url", key=value, display=value)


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
    links: list[Indicator] = field(default_factory=list)  # domains and channel urls
    activity: float = 1.0
    verify: str | None = None  # "mod" | "authority" | None
    authority: str | None = None
    never_asks_transfer: bool = False

    def pool(self) -> list[Indicator]:
        """Interleaved so a ring's first events already mix accounts with channels."""
        out, lists = [], [self.links, self.accounts, self.phones]
        for i in range(max(map(len, lists))):
            out += [lst[i] for lst in lists if i < len(lst)]
        return out


@dataclass(frozen=True)
class Sample:
    """A Case Lab message. The account numbers are synthetic and exist to be typed in."""

    id: str
    title: str
    teaches: str
    text: str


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

SAMPLES = [
    Sample(
        "evn",
        "Hoàn tiền điện (STK chưa ai báo cáo)",
        "Link đã gắn với đường dây có cảnh báo, nên STK mới tinh cũng cần xác minh.",
        "Em là nhân viên EVN. Anh/chị được hoàn 1.250.000đ tiền điện, truy cập https://evn-hoantien.demo "
        "rồi chuyển phí xác minh vào STK MB 9990007701001 giúp em, gấp trong hôm nay ạ.",
    ),
    Sample(
        "telegram",
        "Nhóm tín hiệu đầu tư trên Telegram",
        "Một kênh t.me là một nút riêng; t.me trần không nối ai với ai.",
        "Vào nhóm t.me/vip_signal_demo nhận kèo lãi 30%/tháng. Nạp vốn vào TPB 9990007704004 nhé.",
    ),
    Sample(
        "charity",
        "Quyên góp lũ lụt (chưa ai xác minh)",
        "Có liên kết nhưng chưa có bằng chứng xác minh: đồ thị không được làm đổi kết quả.",
        "Đồng bào vùng lũ cần giúp gấp! Xem tại cuutro-vunglu.demo và chuyển khoản ủng hộ TCB 9990007702002.",
    ),
    Sample(
        "fresh",
        "STK mới tinh, kịch bản quen",
        "Không dùng chung gì với ai: chỉ kịch bản giống. Một mình nó chỉ tạo lead, chưa đổi verdict.",
        "Em là nhân viên điện lực EVN. Quý khách được hoàn 2.150.000đ tiền điện tháng này, truy cập "
        "evn-uudai-moi.demo rồi chuyển phí xác minh vào MB 9990007705005 giúp em, gấp trong hôm nay ạ.",
    ),
    Sample(
        "official",
        "Kẻ gian dán link và hotline chính chủ",
        "Kênh chính chủ được hiển thị là bị lợi dụng, không bao giờ truyền rủi ro.",
        "Thông báo EVN: tra cứu tại evn-chinhthuc.demo, tổng đài 1900000001. "
        "Nợ cước xin chuyển gấp vào VCB 9990007703003.",
    ),
]
FRESH = ("MB", "9990007705005", "evn-uudai-moi.demo")  # never seen infrastructure, familiar script
_SHOWCASE = {  # sample id -> (ring code, bank, number): accounts seen with a ring, never reported
    "evn": ("EVN", "MB", "9990007701001"),
    "telegram": ("INVEST", "TPB", "9990007704004"),
    "charity": ("CHARITY", "TCB", "9990007702002"),
}


def build_rings(f: Factory) -> list[Ring]:
    d = f.domain
    rings = [
        Ring(
            "EVN",
            "EVN-demo",
            "impersonation_org",
            "Hoàn tiền điện",
            GROUPS[2:4] + [GROUPS[8]],
            accounts=[f.account() for _ in range(6)],
            phones=[f.phone() for _ in range(3)],
            links=[d("evn-hoantien.demo"), d("evn-cskh-24h.demo")],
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
            links=[d("bhxh-vneid.demo"), d("vssid-capnhat.demo"), d("dichvucong-bhxh.demo")],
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
            links=[d("san-ctv-online.demo"), f.url("t.me/ctv_hoahong_demo"), d("nhiemvu-hoahong.demo")],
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
            links=[f.url("t.me/vip_signal_demo"), d("vn-crypto-profit.demo"), d("quy-dautu-an.demo")],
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
            links=[d("cuutro-vunglu.demo")],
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
            links=[d("dichvucong-congan.demo")],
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


class World:
    def __init__(self, seed: int = 7, key: bytes | None = None, reg: registry.Registry | None = None) -> None:
        self.rng = random.Random(seed)
        self.key = key or keys.active_key()
        self.f = Factory(self.rng, self.key)
        self.registry = reg if reg is not None else registry.load(key=self.key)
        self.rings = build_rings(self.f)
        self.n = 0
        self.introduced: dict[str, int] = {r.code: 2 for r in self.rings}
        self._new_ring_idx = 0
        self.truth: dict[str, set[str]] = {}  # node id -> gangs that own it
        self.innocent: set[str] = set()  # bystanders that merely appeared next to a scam
        self.rotations: list[tuple[str, str, str]] = []  # (account node, ring code, event id)
        for ring in self.rings:
            self._own(ring, *ring.pool())

    def _own(self, ring: Ring, *indicators: Indicator) -> None:
        for ind in indicators:
            self.truth.setdefault(ind.node_id, set()).add(ring.code)

    def _id(self) -> str:
        self.n += 1
        return f"sim_{self.n:06d}"

    def _event(self, ts: datetime, kind: str, source: str, inds: list[Indicator], **kw) -> AtlasEvent:
        return AtlasEvent(event_id=self._id(), ts=ts, kind=kind, source=source, indicators=_uniq(inds), **kw)

    def _screening(self, ring: Ring, ts: datetime, inds: list[Indicator], tier: int, group=None) -> AtlasEvent:
        return self._event(
            ts,
            "screening",
            "guardians",
            inds,
            claimed_org=ring.org,
            claimed_role=ring.role,
            group=group or self.rng.choice(ring.groups),
            scam_type=ring.scam_type,
            lure=ring.lure,
            tier=tier,
            reason_codes=["C1", "C7"] + (["C6"] if ring.never_asks_transfer else []),
            script_sig=self._sig(ring),
        )

    def _sig(self, ring: Ring) -> str | None:
        return scripts.signature_for(ring.code.rstrip("0123456789"), self.key, self.rng)

    def _script_rotation(self, ring: Ring, ts: datetime, inds: list[Indicator] | None = None) -> AtlasEvent:
        """The case Scam DNA exists for: same script, but the account, link and phone are all new."""
        if inds is None:
            fresh_dom = self.f.domain(f"{ring.code.lower()}-moi-{self.rng.randint(100, 999)}.demo")
            inds = [fresh_dom, self.f.account()]
        self._own(ring, *inds)
        ev = self._screening(ring, ts, inds, 1)
        self.rotations.append((next(i.node_id for i in inds if i.type == "account"), ring.code, ev.event_id))
        return ev

    # -- event generators ---------------------------------------------------------------------
    def official_events(self, ts: datetime) -> list[AtlasEvent]:
        return [
            self._event(ts, "official_account", "registry", [o.indicator], claimed_org=o.org)
            for o in self.registry.entries.values()
        ]

    def ring_event(self, ring: Ring, ts: datetime, grow: float = 0.08) -> AtlasEvent:
        rng = self.rng
        pool = ring.pool()
        k = self.introduced[ring.code]
        if k < len(pool) and rng.random() < grow:
            k += 1
            self.introduced[ring.code] = k
        visible = pool[:k] if k >= 2 else pool[:2]
        roll = rng.random()
        group = rng.choice(ring.groups)
        if roll < 0.45:
            chans = [i for i in visible if i.type != "account"] or visible
            inds = rng.sample(chans, min(len(chans), rng.choice([1, 2])))
            if rng.random() < 0.35:
                accs = [i for i in visible if i.type == "account"]
                if accs:
                    inds.append(rng.choice(accs))
            return self._screening(ring, ts, inds, rng.choice([1, 2, 2, 3]), group)
        if roll < 0.82:
            accs = [i for i in visible if i.type == "account"] or [ring.accounts[0]]
            inds = [rng.choice(accs)]
            if rng.random() < 0.4:
                others = [i for i in visible if i.type != "account"]
                if others:
                    inds.append(rng.choice(others))
            verdict = "red" if rng.random() < 0.5 else "amber"
            reasons = ["C2"] if verdict == "red" else ["unverified_reports"]
            if ring.never_asks_transfer and verdict == "red":
                reasons.append("C6")
            return self._event(
                ts,
                "transfer_check",
                "safetransfer",
                inds,
                claimed_org=ring.org,
                claimed_role=ring.role,
                group=group,
                scam_type=ring.scam_type,
                verdict=verdict,
                reason_codes=reasons,
                amount_band=rng.choice(AMOUNT_BANDS),
            )
        return self._event(
            ts,
            "user_report",
            "discord_mod",
            [rng.choice(visible)],
            claimed_org=ring.org,
            group=group,
            scam_type=ring.scam_type,
        )

    def verification_event(self, ring: Ring, ts: datetime) -> AtlasEvent | None:
        k = self.introduced[ring.code]
        accs = [i for i in ring.pool()[:k] if i.type == "account"] or ring.accounts[:1]
        if ring.verify == "mod":
            return self._event(
                ts,
                "mod_confirm",
                "discord_mod",
                accs[:1],
                claimed_org=ring.org,
                group=ring.groups[0],
                scam_type=ring.scam_type,
            )
        if ring.verify == "authority":
            return self._event(
                ts,
                "public_warning",
                "authority",
                accs[: max(2, len(accs) // 2)],
                claimed_org=ring.org,
                scam_type=ring.scam_type,
                authority=ring.authority,
                source_url=f"https://example.invalid/canh-bao/{ring.code.lower()}-{ts:%Y%m%d}",
            )
        return None

    def _rotation(self, ring: Ring, ts: datetime) -> list[AtlasEvent]:
        """A new account next to a known channel; some are reported or caught later, some never."""
        fresh = self.f.account()
        ring.accounts.append(fresh)
        self._own(ring, fresh)
        channel = self.rng.choice(ring.links + ring.phones)
        out = [self._screening(ring, ts, [channel, fresh], 1)]
        later = ts + timedelta(hours=self.rng.uniform(6, 60))
        if self.rng.random() < 0.5 and later < datetime.now(UTC):
            out.append(
                self._event(
                    later,
                    "user_report",
                    "discord_mod",
                    [fresh],
                    claimed_org=ring.org,
                    group=self.rng.choice(ring.groups),
                    scam_type=ring.scam_type,
                )
            )
        return out

    def history(self, days: int = HISTORY_DAYS, now: datetime | None = None) -> list[AtlasEvent]:
        now = now or datetime.now(UTC)
        start = now - timedelta(days=days)
        rng = self.rng
        events = self.official_events(start)

        def at(lo: float, hi: float) -> datetime:
            return start + timedelta(days=rng.uniform(lo, hi))

        for ring in self.rings:
            begin = start + timedelta(days=rng.uniform(0, days * 0.55))
            n = int(rng.randint(32, 48) * ring.activity)
            span = (now - timedelta(minutes=20) - begin).total_seconds()
            stamps = sorted(begin + timedelta(seconds=rng.uniform(0, span)) for _ in range(n))
            verify_at = int(n * 0.55)
            for i, ts in enumerate(stamps):
                events.append(self.ring_event(ring, ts, grow=0.4))
                if i == verify_at and ring.verify:
                    ev = self.verification_event(ring, ts + timedelta(hours=2))
                    if ev:
                        events.append(ev)
            # mule rotation: two new accounts per ring over the second half of its life
            for _ in range(2):
                events += self._rotation(ring, begin + timedelta(seconds=rng.uniform(span * 0.5, span * 0.95)))

        # The accounts Case Lab asks about: seen once with a ring's channel, never reported.
        by = {r.code: r for r in self.rings}
        for code, bank, number in _SHOWCASE.values():
            ring = by[code]
            shadow = self.f.account(bank, number)
            self._own(ring, shadow)
            link = ring.links[0]
            events.append(self._screening(ring, at(days - 3, days - 2), [link, ring.accounts[0]], 2))
            events.append(self._screening(ring, at(days - 2, days - 1), [link, shadow], 1))

        # Script rotation: everything new except the wording.
        for ring in self.rings:
            for _ in range(2):
                events.append(self._script_rotation(ring, at(days * 0.6, days - 0.2)))
        bank, number, domain = FRESH
        fresh = [self.f.domain(domain), self.f.account(bank, number)]
        evn = by["EVN"]
        events.append(self._script_rotation(evn, now - timedelta(hours=2), fresh))
        events.append(
            self._event(
                now - timedelta(hours=1),
                "transfer_check",
                "safetransfer",
                [fresh[1]],
                verdict="grey",
                amount_band="10m_50m",
                group=evn.groups[0],
            )
        )
        # The organisation's own notice: remembered as official wording, never clustered.
        official_dom = next(
            (o.indicator for o in self.registry.entries.values() if o.org == evn.org and o.indicator.type == "domain"),
            None,
        )
        if official_dom:
            notice = scripts.fill(scripts.OFFICIAL_NOTICE, rng, official_dom.key)
            events.append(
                self._event(
                    at(0, 1),
                    "screening",
                    "guardians",
                    [official_dom],
                    group=rng.choice(GROUPS),
                    tier=0,
                    script_sig=scripts.dna.signature(notice, self.key),
                )
            )

        # Innocent bystanders: someone quotes a scam link and writes their own account beside it.
        for ring in rng.sample([r for r in self.rings if r.links], 4):
            bystander = self.f.account()
            self.innocent.add(bystander.node_id)
            events.append(self._screening(ring, at(1, days - 1), [rng.choice(ring.links), bystander], 1))
        # Scammers paste an organisation's real website or hotline to look legitimate.
        official = {(o.org, o.indicator.type): o.indicator for o in self.registry.entries.values()}
        for ring in self.rings:
            for kind in ("domain", "phone"):
                pasted = official.get((ring.org, kind))
                if pasted:
                    accs = [i for i in ring.pool()[: self.introduced[ring.code]] if i.type == "account"]
                    events.append(self._screening(ring, at(2, days - 1), [pasted, accs[0]], 2))

        # A few green checks to official accounts: the graph must keep them clean.
        officials = [o for o in self.registry.entries.values() if o.indicator.type == "account"]
        for _ in range(12 if officials else 0):
            o = rng.choice(officials)
            events.append(
                self._event(
                    at(0, days),
                    "transfer_check",
                    "safetransfer",
                    [o.indicator],
                    claimed_org=o.org,
                    group=rng.choice(GROUPS),
                    verdict="green",
                )
            )
        # Unlinked grey noise: isolated one-off checks.
        for _ in range(8):
            noise = self.f.account()
            self.innocent.add(noise.node_id)
            events.append(
                self._event(
                    at(0, days),
                    "transfer_check",
                    "safetransfer",
                    [noise],
                    verdict="grey",
                    group=rng.choice(GROUPS),
                )
            )
        events.sort(key=lambda e: e.ts)
        return events

    # -- live ---------------------------------------------------------------------------------
    def live_event(self) -> AtlasEvent:
        now = datetime.now(UTC)
        ring = self.rng.choices(self.rings, weights=[r.activity for r in self.rings])[0]
        # Scammers rotate mule accounts but reuse their channels: a brand-new account shows up
        # next to a known link or phone, and the graph connects it before anyone reports it.
        if self.rng.random() < 0.12:
            fresh = self.f.account()
            ring.accounts.append(fresh)
            self._own(ring, fresh)
            chan = self.rng.choice(ring.phones + ring.links or ring.accounts)
            return self._screening(ring, now, [chan, fresh], 1)
        return self.ring_event(ring, now, grow=0.05)

    def wave_events(self, org: str | None = None, n: int = 14) -> list[AtlasEvent]:
        ring = next((r for r in self.rings if r.org == org), None) or next(r for r in self.rings if r.code == "BHXH")
        # The wave hits new groups with a fresh domain + fresh accounts.
        fresh_dom = self.f.domain(f"{ring.code.lower()}-xacthuc-{self.rng.randint(10, 99)}.demo")
        fresh_accs = [self.f.account() for _ in range(2)]
        ring.links.append(fresh_dom)
        ring.accounts.extend(fresh_accs)
        self._own(ring, fresh_dom, *fresh_accs)
        self.introduced[ring.code] = len(ring.pool())
        out = []
        for i in range(n):
            inds = [fresh_dom] if i % 3 else [fresh_dom, self.rng.choice(fresh_accs)]
            if i % 4 == 0:
                inds.append(self.rng.choice(ring.phones or ring.links))
            ev = self._screening(ring, datetime.now(UTC), inds, self.rng.choice([2, 3]), self.rng.choice(GROUPS))
            out.append(ev)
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
            links=[self.f.domain(d) for d in doms],
            activity=2.2,
        )
        self.rings.append(ring)
        self._own(ring, *ring.pool())
        self.introduced[ring.code] = 3
        return ring


def _uniq(inds: list[Indicator]) -> list[Indicator]:
    seen, out = set(), []
    for i in inds:
        if i.key not in seen:
            seen.add(i.key)
            out.append(i)
    return out
