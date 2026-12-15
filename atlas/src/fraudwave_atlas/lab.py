"""Case Lab: walk one message through the graph, without changing the graph.

A case is a private copy ("sandbox") of the graph with the message folded in as if Guardians had
just screened it. The shared graph is never written, so whatever anyone types cannot poison it.
The message and its raw account numbers are parsed in memory and dropped; only hashed, masked
indicators are kept in the sandbox, for a limited time.
"""

import re
import secrets
import time
from dataclasses import dataclass

from fraudwave_atlas import dna, keys, views
from fraudwave_atlas.analytics import Engine
from fraudwave_atlas.contracts import PLATFORM_HOSTS, AtlasEvent, Indicator, split_url
from fraudwave_atlas.registry import Registry

CASE_TTL_S = 30 * 60
MAX_CASES = 100

_TLDS = "demo|com|vn|net|org|info|xyz|top|io|me|cc|co|biz|online|site|shop|app|link|club|vip|icu|ly|gd|be|tk|ml"
_URL = re.compile(
    rf"(?<![@\w.-])(?:(?:https?|hxxps?)://)?(?:[a-z0-9-]+(?:\[\.\]|\.))+(?:{_TLDS})(?![a-z0-9-])(?:/[^\s,;\"'<>)]*)?",
    re.IGNORECASE,
)
_BANKS = {
    "vietcombank": "VCB",
    "vcb": "VCB",
    "mbbank": "MB",
    "mb": "MB",
    "techcombank": "TCB",
    "tcb": "TCB",
    "acb": "ACB",
    "vpbank": "VPB",
    "vpb": "VPB",
    "tpbank": "TPB",
    "tpb": "TPB",
    "bidv": "BIDV",
    "agribank": "Agribank",
    "vib": "VIB",
    "sacombank": "Sacombank",
    "stb": "Sacombank",
}
_BANK_WORD = "|".join(sorted(_BANKS, key=len, reverse=True))
# "MB 999...", "STK Vietcombank: 999..." or "999... (MB)"
_BANK_FIRST = re.compile(rf"(?<!\w)({_BANK_WORD})(?!\w)[^\d\n]{{0,20}}?(\d(?:[ .-]?\d){{5,18}})(?!\d)", re.I)
_NUMBER_FIRST = re.compile(rf"(?<!\d)(\d(?:[ .-]?\d){{5,18}})[^\d\n\w]{{0,6}}({_BANK_WORD})(?!\w)", re.I)
_PHONE = re.compile(r"(?<![\d+])(?:(?:\+?84|0)[35789](?:[ .-]?\d){8}|1[89]00(?:[ .-]?\d){4,6})(?!\d)")


@dataclass
class Parsed:
    indicators: list[Indicator]
    claimed_org: str | None
    accounts: list[tuple[str, str, str]]  # (node id, bank, raw number): request memory only
    skipped: list[str]  # masked accounts that are outside the demo range
    script_sig: str | None = None


def parse(text: str, key: bytes, registry: Registry, demo_only: bool = True) -> Parsed:
    """Pull the channels out of a message. Raw numbers never leave the returned object."""
    found: dict[str, Indicator] = {}
    accounts: list[tuple[str, str, str]] = []
    skipped: list[str] = []
    rest = text

    def add(ind: Indicator) -> None:
        found.setdefault(ind.node_id, ind)

    def phone(number: str) -> None:
        add(Indicator(type="phone", key=keys.phone_key(number, key), display=keys.mask_phone(number)))

    for match in _URL.finditer(text):
        host, path = split_url(match.group(0).rstrip("."))
        rest = rest.replace(match.group(0), " ")
        try:
            if host not in PLATFORM_HOSTS:
                add(Indicator(type="domain", key=host, display=host))
                continue
            channel = path.split("/")[0]
            digits = re.sub(r"\D", "", channel)
            if len(digits) >= 8:  # zalo.me/<phone>: the channel is the phone number itself
                phone(digits)
            elif channel:
                add(Indicator(type="url", key=f"{host}/{channel}", display=f"{host}/{channel}"))
        except ValueError:
            continue

    for pattern, bank_group, number_group in ((_BANK_FIRST, 1, 2), (_NUMBER_FIRST, 2, 1)):
        for match in pattern.finditer(rest):
            bank = _BANKS[match.group(bank_group).lower()]
            number = re.sub(r"\D", "", match.group(number_group))
            rest = rest.replace(match.group(number_group), " ")
            if demo_only and not number.startswith(keys.SYNTHETIC_PREFIX):
                skipped.append(f"{bank} {keys.mask_account(number)}")
                continue
            ind = Indicator(
                type="account",
                key=keys.recipient_key(keys.BANK_BINS[bank], number, key),
                display=keys.mask_account(number),
                bank=bank,
            )
            add(ind)
            accounts.append((ind.node_id, bank, number))

    for match in _PHONE.finditer(rest):
        phone(match.group(0))

    low = text.lower()
    claimed = next(
        (org for alias, org in registry.aliases.items() if re.search(rf"(?<!\w){re.escape(alias)}(?!\w)", low)), None
    )
    return Parsed(list(found.values()), claimed, accounts, skipped, dna.signature(text, key))


@dataclass
class Case:
    id: str
    engine: Engine
    node_ids: list[str]
    claimed_org: str | None
    created: float


class Lab:
    def __init__(self) -> None:
        self.cases: dict[str, Case] = {}

    def get(self, case_id: str | None) -> Case | None:
        case = self.cases.get(case_id or "")
        if case and time.monotonic() - case.created > CASE_TTL_S:
            del self.cases[case.id]
            return None
        return case

    def open(self, base: Engine, parsed: Parsed, tier: int, scam_type: str | None) -> Case:
        """Fold the message into a private copy of the graph."""
        case_id = "case-" + secrets.token_urlsafe(12).replace("_", "-")
        sandbox = base.store.fork()
        sandbox.ingest(
            AtlasEvent(
                event_id=f"lab.{case_id}",
                kind="screening",
                source="guardians",
                indicators=parsed.indicators,
                claimed_org=parsed.claimed_org,
                group="Case Lab",
                tier=tier,
                scam_type=scam_type,
                script_sig=parsed.script_sig,
            )
        )
        engine = base.fork(sandbox)
        engine.recompute()
        case = Case(case_id, engine, [i.node_id for i in parsed.indicators], parsed.claimed_org, time.monotonic())
        while len(self.cases) >= MAX_CASES:
            del self.cases[next(iter(self.cases))]
        self.cases[case_id] = case
        return case


def describe(base: Engine, case: Case) -> dict:
    """Steps 1-3 of the walk-through: the chips, where they touch the graph, and the ring behind."""
    store, engine = base.store, case.engine
    chips = []
    for nid in case.node_ids:
        known = nid in store.g
        a = store.g.nodes[nid] if known else None
        chips.append(
            {
                "node": views.node_json(engine, nid),
                "known": known,
                "events": a["hits"] if known else 0,
                "groups": len(a["groups"]) if known else 0,
                "ring": base.analysis.ring_of.get(nid),
            }
        )
    # the ring the message points into: links first (that is what scammers reuse)
    order = sorted(case.node_ids, key=lambda n: (not n.startswith(("domain:", "url:")), n))
    established = {r["id"] for r in engine.analysis.rings if r["size"] >= 5 or r["verified"]}
    ring_id = next((engine.analysis.ring_of[n] for n in order if engine.analysis.ring_of.get(n) in established), None)
    # nothing shared by infrastructure: does the wording match a known ring?
    match = None
    if ring_id is None:
        hits = [engine.analysis.dna[n] for n in case.node_ids if n in engine.analysis.dna]
        if hits:
            match = dict(max(hits, key=lambda h: h["similarity"]))
            ring_id = match["ring"]
            node = match["script"]
            # messages of that ring that used the script, not counting this one
            match["messages"] = sum(
                1
                for e in store.events
                if e.script_sig
                and any(engine.analysis.ring_of.get(i.node_id) == ring_id for i in e.indicators)
                and engine.store.g.has_edge(e.indicators[0].node_id, node)
            )
    elif ring_id is None:
        ring_id = next((engine.analysis.ring_of[n] for n in order if n in engine.analysis.ring_of), None)
    ring = views.find_ring(engine, ring_id)
    members = views.ring_members(engine, ring_id) if ring else []
    wanted = {m["id"] for m in members} | set(case.node_ids)
    if match:
        wanted.add(match["script"])
        wanted.update(
            n for n in engine.store.g[match["script"]] if n in wanted or engine.analysis.ring_of.get(n) == ring_id
        )
    for nid in list(wanted):
        if engine.store.g.nodes[nid]["type"] == "script":
            continue
        wanted.update(m for m in engine.store.g[nid] if engine.store.g.nodes[m]["type"] in ("org", "case"))
    sub = engine.store.g.subgraph(wanted)
    shadows = [
        {**m, "why": [engine.store.g.nodes[p]["label"] for p in engine.explain(m["id"])]}
        for m in members
        if m["type"] == "account" and engine.pre_emptive(engine.analysis, m["id"])
    ]
    shadows.sort(key=lambda s: (s["id"] not in case.node_ids, -s["risk"], s["id"]))
    return {
        "case_id": case.id,
        "claimed_org": case.claimed_org,
        "chips": chips,
        "ring": ring,
        "dna": match,
        "nodes": [views.node_json(engine, n) for n in wanted],
        "links": [views.link_json(engine, u, v) for u, v in sub.edges],
        "shadows": shadows[:12],
    }


def letter(dossier: dict, sha256: str | None) -> str:
    """A draft request to a bank. A person edits and sends it; nothing is sent automatically."""
    ring = dossier.get("ring")
    accounts = [m for m in dossier.get("ring_members", []) if m["type"] == "account" and m["status"] != "official"]
    lines = [
        "DỰ THẢO — ĐỀ NGHỊ XÁC MINH VÀ TẠM GIỮ GIAO DỊCH",
        "(Bản nháp để cán bộ có thẩm quyền rà soát, chỉnh sửa và gửi qua kênh chính thức.)",
        "",
        "Kính gửi: Bộ phận phòng chống gian lận, Ngân hàng ................................",
        "",
        "Đề nghị xác minh chủ tài khoản và xem xét tạm giữ giao dịch đến các tài khoản sau,",
        "theo đúng quy trình và thẩm quyền:",
        *(
            f"  • {a['bank']} {a['label']} · mã đối chiếu {a['id'].split(':', 1)[1]} · "
            f"{'đã xác minh' if a['status'] == 'verified' else 'liên đới, CẦN XÁC MINH'}"
            for a in accounts[:12]
        ),
        "",
        f"Đường dây: {ring['name']} ({ring['size']} thực thể, {ring['groups']} nhóm bị ảnh hưởng)." if ring else "",
        f"Dấu vân tay gói STIX 2.1 kèm theo (SHA-256): {sha256}" if sha256 else "",
        "",
        "Lưu ý: tài khoản ghi 'liên đới' chỉ là manh mối từ việc dùng chung hạ tầng, không phải kết luận.",
    ]
    if dossier.get("data_origin") != "public_warning":
        lines.append("DỮ LIỆU MÔ PHỎNG — KHÔNG SỬ DỤNG CHO VỤ VIỆC THẬT.")
    lines += ["", "Người đề nghị: ........................   Ngày: ....../....../......"]
    return "\n".join(lines)
