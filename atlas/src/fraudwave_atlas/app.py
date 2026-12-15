"""FraudWave Atlas API + console.

    uv run uvicorn fraudwave_atlas.app:app --port 8800 --no-access-log   ->  http://localhost:8800

Event in (POST /api/ingest or the simulator) -> append to log -> fold into graph -> recompute
analytics -> push one `update` over Server-Sent Events to every open console.

Every handler that reads or writes the graph is `async`, so it runs on the one event loop and can
never observe a half-applied event. Blocking calls (SafeTransfer, Guardians, metrics) run in a
thread and never touch the graph.

Configuration (all optional): ATLAS_SIM, ATLAS_DATA_DIR ("off" disables the log), ATLAS_API_KEY,
ATLAS_REGISTRY_FILE, ATLAS_WARNINGS_FILE, FW_HMAC_KEY, ATLAS_SAFETRANSFER_URL / _KEY,
ATLAS_GUARDIANS_URL / _KEY.
"""

import asyncio
import contextlib
import hmac
import json
import os
import random
import time
from collections import OrderedDict, deque
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from uuid import uuid4

from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from fraudwave_atlas import __version__, keys, lab, queue, registry, views
from fraudwave_atlas.analytics import Engine, WaveDetector
from fraudwave_atlas.chat import SUGGESTIONS, UNVERIFIED_PROVINCES, Chat
from fraudwave_atlas.clients import Service, ServiceError, screen_message, transfer_check
from fraudwave_atlas.contracts import (
    NETWORK_REASON,
    AtlasEvent,
    CaseRef,
    ChatQuestion,
    Decision,
    Indicator,
    LabMessage,
    LookupQuery,
    SearchQuery,
    SimCommand,
)
from fraudwave_atlas.evaluate import evaluate
from fraudwave_atlas.eventlog import EventLog
from fraudwave_atlas.graph import FW_KINDS, INDICATOR_TYPES, GraphStore, event_summary
from fraudwave_atlas.realdata import load_public_warnings
from fraudwave_atlas.stix import ring_bundle
from fraudwave_atlas.world import SAMPLES, World

ROOT = Path(__file__).resolve().parents[2]
WEB_DIR = ROOT / "web"
LOOPBACK = frozenset({"127.0.0.1", "::1", "localhost", "testclient"})
RESERVED_IDS = ("sim_", "lab.", "t43_", "an.")  # ids this service generates itself
JOIN_TTL_S = 30 * 60  # the Guardians screening cache lives this long
MAX_JOINS = 5000
LAB_CHECKS_PER_MIN = 40  # each one costs two SafeTransfer calls
CHAT_PER_MIN = 30  # a question can cost a SafeTransfer call or a model call

REASON_VI = {
    NETWORK_REASON: "Đồ thị điều tra liên hệ tài khoản với một cảnh báo đã xác minh (manh mối, chưa phải kết luận)",
    "no_data": "Chưa có dữ liệu về tài khoản này — điều này không có nghĩa là an toàn",
    "unverified_reports": "Có báo cáo chưa được xác minh",
    "org_not_in_registry": "Tổ chức được nhắc tới chưa có trong danh sách",
    "registry_conflict": "Khớp tài khoản đã đăng ký nhưng có báo cáo đã xác minh",
    "historical_fraud_report": "Từng có trong cảnh báo đã xác minh",
    "matches_official_account": "Khớp tài khoản chính thức",
    "registry_official_account": "Là tài khoản chính thức của một tổ chức trong danh sách",
    "no_known_risk": "Chưa phát hiện dấu hiệu lừa đảo trong các nguồn đã kiểm tra",
}


@dataclass
class Config:
    seed: int = 7
    history: bool = True
    sim: bool = True
    data_dir: Path | None = None
    api_key: str = field(default="", repr=False)
    registry_file: Path | None = None
    real_data: bool = True
    safetransfer: Service = field(default_factory=Service)
    guardians: Service = field(default_factory=Service)

    @classmethod
    def from_env(cls) -> "Config":
        env = os.environ.get
        data_dir = env("ATLAS_DATA_DIR", "").strip()
        registry_file = env("ATLAS_REGISTRY_FILE", "").strip()
        return cls(
            seed=int(env("ATLAS_SEED", "7")),
            sim=env("ATLAS_SIM", "1") != "0",
            data_dir=None if data_dir == "off" else Path(data_dir) if data_dir else ROOT / ".data",
            api_key=env("ATLAS_API_KEY", "").strip(),
            registry_file=Path(registry_file) if registry_file else None,
            safetransfer=Service(env("ATLAS_SAFETRANSFER_URL", "").strip(), env("ATLAS_SAFETRANSFER_KEY", "").strip()),
            guardians=Service(env("ATLAS_GUARDIANS_URL", "").strip(), env("ATLAS_GUARDIANS_KEY", "").strip()),
        )


def _measure() -> dict:
    from fraudwave_atlas import chat_eval  # it builds an Atlas, so it imports this module

    return {**evaluate(), "chat": chat_eval.run(with_llm=False)}


class Hub:
    """Fan-out of SSE messages; a slow client drops messages instead of blocking ingest."""

    def __init__(self) -> None:
        self.queues: set[asyncio.Queue] = set()

    def publish(self, msg: dict) -> None:
        data = json.dumps(msg, ensure_ascii=False, default=list)
        for q in list(self.queues):
            if q.qsize() < 200:
                q.put_nowait(data)


class Atlas:
    def __init__(self, cfg: Config) -> None:
        self.cfg = cfg
        self.key = keys.active_key()
        self.registry = registry.load(cfg.registry_file, self.key)
        self.store = GraphStore(self.registry)
        self.engine = Engine(self.store)
        # Non-synthetic events only: a `live` SafeTransfer check must never rest on demo data.
        self.real_store = GraphStore(self.registry)
        self.real_engine = Engine(self.real_store)
        self._real_dirty = True
        self.waves = WaveDetector()
        self.hub = Hub()
        self.lab = lab.Lab()
        self.chat = Chat()
        self.world = World(cfg.seed, self.key, self.registry)
        self.log = EventLog(cfg.data_dir / "events.jsonl" if cfg.data_dir else None)
        self.joins: OrderedDict[str, tuple] = OrderedDict()
        self.sim_running = cfg.sim
        self.sim_speed = 1.0
        self.recent: list[dict] = []
        self.lab_calls: deque = deque()
        self.chat_calls: deque = deque()
        self.metrics: dict | None = None
        if cfg.history:
            for ev in self.world.history():
                self._fold(ev)
        if cfg.real_data:
            for ev in load_public_warnings(keys.configured_key()):
                self._fold(ev)
        for ev in self.log.load():
            self._fold(ev)
        self.engine.recompute()

    # -- ingest -------------------------------------------------------------------------------
    def _fold(self, ev: AtlasEvent):
        if ev.claimed_org:  # one label per organisation, whatever id or alias the sender used
            ev = ev.model_copy(update={"claimed_org": self.registry.org_name(ev.claimed_org)})
        delta = self.store.ingest(ev)
        if delta is None:
            return None, None, ev
        if not ev.is_synthetic:
            self.real_store.ingest(ev)
            self._real_dirty = True
        wave = None
        if ev.kind in FW_KINDS and ev.verdict != "green":
            wave = self.waves.observe(ev.claimed_org, ev.ts.timestamp(), ev.group, [i.display for i in ev.indicators])
        self.recent.insert(0, event_summary(ev))
        del self.recent[60:]
        return delta, wave, ev

    def process(self, ev: AtlasEvent) -> dict | None:
        delta, wave, ev = self._fold(ev)
        if delta is None:
            return None
        self.engine.recompute()
        msg = {
            "type": "update",
            "event": event_summary(ev),
            "removed": sorted(delta.removed),
            "nodes": [views.node_json(self.engine, n) for n in delta.nodes],
            "links": [views.link_json(self.engine, u, v) for u, v in delta.links],
            "scores": self.scores(),
            "rings": self.engine.analysis.rings,
            "stats": self.engine.analysis.stats,
            "waves": self.waves.snapshot(),
            "new_wave": wave,
        }
        self.hub.publish(msg)
        return msg

    async def check_text(self, text: str) -> list[str] | None:
        """What we can say about one account, link or phone found in a question."""
        parsed = lab.parse(text, self.key, self.registry, demo_only=False)
        if not parsed.indicators:
            return None
        nid = parsed.indicators[0].node_id
        record = self.lookup(text)
        label = parsed.indicators[0].display
        lines = [f"{label}: {record['title']}. {record['message']}"]
        if parsed.accounts:
            account, bank, number = parsed.accounts[0]
            st = self.cfg.safetransfer
            if not st.configured:
                lines.append("SafeTransfer chưa được nối: không kiểm tra được verdict, đừng coi đây là an toàn.")
            else:
                demo = number.startswith(keys.SYNTHETIC_PREFIX)
                try:
                    res = await asyncio.to_thread(transfer_check, st, bank, number, None, "chat", True, demo)
                    names = {"red": "ĐỎ", "amber": "VÀNG", "grey": "XÁM", "green": "XANH"}
                    why = " ".join(_verdict(res)["reasons"][:2])
                    who = f"STK {keys.mask_account(number)} ({bank})"
                    lines.append(f"SafeTransfer với {who} trả {names.get(res.get('verdict'), '?')}. {why}".strip())
                except ServiceError:
                    lines.append("Không kiểm tra được với SafeTransfer lúc này, đừng coi đây là an toàn.")
        elif nid in self.store.g and self.engine.analysis.ring_of.get(nid):
            lines.append(f"Thuộc đường dây {self.engine.analysis.ring_of[nid]}.")
        return lines

    async def ask(self, q: ChatQuestion) -> dict:
        # a refused question reaches no tool, so nothing in it is looked up or sent on
        looked = None if self.chat.refusal(q.text) else await self.check_text(q.text)
        return self.chat.ask(q.text, q.role, self.engine, self.waves.snapshot(), lambda _: looked)

    def decide(self, d: Decision) -> dict:
        """Record an investigator's decision and report what it changed."""
        board = queue.build(self.engine, self.waves.snapshot())
        lead = next((x for x in board["leads"] if x["id"] == d.lead_id), None)
        if lead is None:
            raise KeyError(d.lead_id)
        node = self.store.g.nodes.get(lead["subject"]) if lead["type"] in queue.NODE_LEADS else None
        if node and d.decision == "reject" and (node["kinds"]["public_warning"] or node["kinds"]["mod_confirm"]):
            raise ValueError("this item carries verified evidence; it cannot be rejected here")
        indicators = []
        if node:
            key = lead["subject"].split(":", 1)[1]
            indicators = [Indicator(type=node["type"], key=key, display=node["label"], bank=node["bank"])]
        before = dict(self.engine.analysis.risk)
        old = {x["id"] for x in board["leads"]}
        event = AtlasEvent(
            event_id=f"an.{uuid4().hex}",
            kind=f"analyst_{d.decision}",
            source="analyst",
            indicators=indicators,
            analyst=d.analyst,
            reason=d.reason or None,
            lead_id=d.lead_id,
            lead_type=lead["type"],
            is_synthetic=lead["synthetic"],  # a demo decision stays in demo data
        )
        self.log.append(event)
        self.process(event)
        after = self.engine.analysis.risk
        changed = [
            {
                "id": n,
                "label": self.store.g.nodes[n]["label"],
                "before": round(r, 2),
                "after": round(after.get(n, 0), 2),
            }
            for n, r in before.items()
            if n in self.store.g
            and self.store.g.nodes[n]["type"] in INDICATOR_TYPES
            and abs(after.get(n, 0) - r) > 0.01
        ]
        board = queue.build(self.engine, self.waves.snapshot())
        dropped = sorted(old - {x["id"] for x in board["leads"]} - {d.lead_id})
        return {"changed": changed, "dropped_leads": dropped, "queue": board}

    def audit(self) -> list[dict]:
        return [
            {
                "ts": int(e.ts.timestamp() * 1000),
                "analyst": e.analyst,
                "decision": e.kind.removeprefix("analyst_"),
                "lead_id": e.lead_id,
                "reason": e.reason,
                "synthetic": e.is_synthetic,
            }
            for e in reversed(self.store.events)
            if e.kind.startswith("analyst_")
        ]

    def accept(self, ev: AtlasEvent) -> bool:
        """An event from outside: join it to its alert, persist it, apply it. False = already seen."""
        if ev.event_id.startswith(RESERVED_IDS):
            raise ValueError("event_id prefix is reserved")
        if ev.kind.startswith("analyst_"):
            raise ValueError("analyst decisions are made in the queue, not ingested")
        if self.store.has_event(ev.event_id):
            return False
        ev = self._join(ev)
        self.log.append(ev)
        return self.process(ev) is not None

    def _join(self, ev: AtlasEvent) -> AtlasEvent:
        """Tie a transfer check to the message that led to it (Guardians screening_id)."""
        now = time.monotonic()
        while self.joins and next(iter(self.joins.values()))[0] < now:
            self.joins.popitem(last=False)
        if not ev.join_key:
            return ev
        if ev.kind == "screening":
            self.joins[ev.join_key] = (now + JOIN_TTL_S, ev.indicators, ev.claimed_org, ev.is_synthetic)
            while len(self.joins) > MAX_JOINS:
                self.joins.popitem(last=False)
            return ev
        entry = self.joins.get(ev.join_key)
        if ev.kind != "transfer_check" or not entry or entry[3] != ev.is_synthetic:
            return ev
        have = {i.node_id for i in ev.indicators}
        claim = ev.claimed_org or (entry[2] if ev.verdict != "green" else None)
        return ev.model_copy(update={"linked": [i for i in entry[1] if i.node_id not in have], "claimed_org": claim})

    # -- reads --------------------------------------------------------------------------------
    def scores(self) -> dict:
        an = self.engine.analysis
        return {
            n: [
                round(an.risk.get(n, 0), 3),
                an.ring_of.get(n),
                n in an.bridges,
                bool(an.risk.get(n, 0) and not an.base.get(n, 0)),
                self.store.status(n),
            ]
            for n in self.store.g
        }

    def graph_json(self) -> dict:
        g = self.store.g
        return {
            "nodes": [views.node_json(self.engine, n) for n in g.nodes],
            "links": [views.link_json(self.engine, u, v) for u, v in g.edges],
            "rings": self.engine.analysis.rings,
            "stats": self.engine.analysis.stats,
            "waves": self.waves.snapshot(),
            "events": self.recent[:40],
            "sim": {"running": self.sim_running, "speed": self.sim_speed},
            "services": {
                "safetransfer": self.cfg.safetransfer.configured,
                "guardians": self.cfg.guardians.configured,
            },
            "version": __version__,
        }

    def watch(self, recipient_key: str, mode: str, case_id: str | None) -> dict:
        """What SafeTransfer may learn from the graph: a lead at most, and why."""
        nid = f"account:{recipient_key}"
        case = self.lab.get(case_id) if mode == "demo" else None
        if case:
            engine = case.engine
        elif mode == "demo":
            engine = self.engine
        else:
            if self._real_dirty:
                self.real_engine.recompute()
                self._real_dirty = False
            engine = self.real_engine
        lead = engine.network_lead(nid)
        return {
            "known": nid in engine.store.g,
            "lead": lead,
            "score": round(engine.analysis.verified_risk.get(nid, 0.0), 3),
            "ring": engine.analysis.ring_of.get(nid),
            "why": [engine.store.g.nodes[n]["label"] for n in engine.explain(nid, verified_only=True)] if lead else [],
            "max_effect": "amber",
        }

    def lookup(self, q: str) -> dict:
        """Public check of one account, link or phone. Says what is on record, never "safe"."""
        parsed = lab.parse(q, self.key, self.registry, demo_only=False)
        if not parsed.indicators:
            return _answer(
                "unreadable", "Chưa đọc được", "Nhập link, số điện thoại, hoặc tên ngân hàng kèm số tài khoản."
            )
        nid = parsed.indicators[0].node_id
        if nid not in self.store.g:
            owner = self.registry.org_of(nid)
            if owner:
                return _answer(
                    "official", f"Kênh chính thức của {owner}", "Hãy chắc bạn đang liên hệ đúng nơi cần liên hệ."
                )
            return _answer(
                "unknown", "Chưa có dữ liệu", "Chưa có dữ liệu về mục này. Điều đó không có nghĩa là an toàn."
            )
        node = views.node_json(self.engine, nid)
        ring = views.find_ring(self.engine, node["ring"])
        if node["status"] == "official":
            title = f"Kênh chính thức của {node['official_of']}"
            message = "Khớp danh bạ tổ chức."
            if node["abused"]:
                message += " Kênh này cũng đang bị kẻ gian chèn vào tin lừa đảo: hãy tự liên hệ, đừng theo tin nhắn."
            answer = _answer("official", title, message)
        elif node["status"] in ("verified", "conflict"):
            answer = _answer("verified", "Đừng chuyển tiền", "Đã có cảnh báo được xác minh về mục này.")
        elif node["status"] in ("flagged", "reported"):
            answer = _answer("warned", "Cần xác minh", "Đang có cảnh báo từ cộng đồng, chưa được cơ quan xác minh.")
        elif node["risk"] >= 0.3:
            answer = _answer("linked", "Cần xác minh", "Mục này dùng chung hạ tầng với một đường dây đã biết.")
        else:
            answer = _answer(
                "observed",
                "Chưa đủ căn cứ",
                "Đã xuất hiện trong tín hiệu nhưng chưa đủ để kết luận, cũng không có nghĩa là an toàn.",
            )
        public = ring and {k: ring[k] for k in ("name", "size", "groups", "authorities", "synthetic")}
        return {**answer, "found": True, "label": node["label"], "synthetic": node["synthetic"], "ring": public}

    # -- simulator ----------------------------------------------------------------------------
    async def run_sim(self) -> None:
        while True:
            await asyncio.sleep(random.uniform(1.4, 3.2) / self.sim_speed)
            if self.sim_running:
                self.process(self.world.live_event())

    async def wave(self, org: str | None) -> None:
        for ev in self.world.wave_events(org):
            self.process(ev.model_copy(update={"ts": datetime.now(UTC)}))
            await asyncio.sleep(random.uniform(0.6, 1.6))

    async def new_ring(self) -> None:
        ring = self.world.spawn_ring()
        for _ in range(8):
            self.process(self.world.ring_event(ring, datetime.now(UTC), grow=0.5))
            await asyncio.sleep(random.uniform(0.8, 1.8))


def _answer(status: str, title: str, message: str) -> dict:
    return {"found": False, "status": status, "title": title, "message": message}


def _verdict(response: dict) -> dict:
    codes = response.get("reason_codes", [])
    reasons = [c.get("message_vi") for c in response.get("contradictions", [])]
    reasons += [REASON_VI[c] for c in codes if c in REASON_VI]
    return {
        "verdict": response.get("verdict"),
        "action": response.get("recommended_action"),
        "reasons": [r for r in reasons if r],
        "codes": codes,
        "policy_version": response.get("policy_version"),
        "latency_ms": response.get("latency_ms"),
    }


def create_app(
    seed: int | None = None,
    history: bool = True,
    sim: bool | None = None,
    config: Config | None = None,
) -> FastAPI:
    cfg = config or Config.from_env()
    cfg.history = cfg.history and history
    if seed is not None:
        cfg.seed = seed
    if sim is not None:
        cfg.sim = sim
    atlas = Atlas(cfg)
    tasks: set[asyncio.Task] = set()

    @asynccontextmanager
    async def lifespan(app: FastAPI) -> AsyncIterator[None]:
        t = asyncio.create_task(atlas.run_sim())
        tasks.add(t)
        try:
            yield
        finally:
            for t in tasks:
                t.cancel()

    app = FastAPI(title="FraudWave Atlas", version=__version__, lifespan=lifespan)
    app.state.atlas = atlas

    @app.exception_handler(RequestValidationError)
    async def _no_echo(_: Request, exc: RequestValidationError) -> JSONResponse:
        # Pydantic echoes the offending input by default; a rejected raw account must not bounce back.
        errs = [{"loc": e.get("loc"), "msg": e.get("msg")} for e in exc.errors()]
        return JSONResponse({"detail": errs}, status_code=422)

    @app.middleware("http")
    async def _no_store(request: Request, call_next):
        response = await call_next(request)
        if request.url.path.startswith("/api/"):
            response.headers.setdefault("Cache-Control", "no-store")
        return response

    def require_trusted(request: Request, console: bool = False) -> None:
        """Writes and the lead feed need the API key, or a direct local client when none is set.

        "Direct local" checks the Host header too: behind a proxy every client looks like
        loopback, and a rebound DNS name must not pass. `console` lets the page's own simulator
        buttons work on the machine that runs it even when a key is set.
        """
        # JSON only: a cross-site page cannot send this content type without a CORS preflight
        if request.method == "POST" and not request.headers.get("content-type", "").startswith("application/json"):
            raise HTTPException(415, "send application/json")
        presented = request.headers.get("x-api-key", "")
        if cfg.api_key and hmac.compare_digest(presented.encode(), cfg.api_key.encode()):
            return
        local = (
            (request.client.host if request.client else "") in LOOPBACK
            and request.url.hostname in LOOPBACK
            and "x-forwarded-for" not in request.headers
        )
        same_origin = request.headers.get("sec-fetch-site") == "same-origin"
        if local and (not cfg.api_key or (console and same_origin)):
            return
        raise HTTPException(401, "invalid api key")

    def spawn(coro) -> None:
        t = asyncio.create_task(coro)
        tasks.add(t)
        t.add_done_callback(tasks.discard)

    def found(fn, *args, **kwargs):
        try:
            return fn(*args, **kwargs)
        except KeyError as e:
            raise HTTPException(404, "node not found") from e

    @app.get("/api/graph")
    async def graph() -> dict:
        return atlas.graph_json()

    @app.get("/api/node/{nid:path}")
    async def node(nid: str) -> dict:
        return found(views.node_detail, atlas.engine, nid)

    @app.get("/api/dossier/{nid:path}")
    async def dossier(nid: str) -> dict:
        return found(views.dossier, atlas.engine, nid)

    @app.get("/api/path")
    async def path(src: str = Query(...), dst: str = Query(...), via_context: bool = False) -> dict:
        return found(views.shortest_path, atlas.engine, src, dst, via_context)

    @app.post("/api/search")
    async def search(query: SearchQuery) -> list[dict]:
        ql = query.q.lower()
        hits = [
            views.node_json(atlas.engine, n)
            for n, a in atlas.store.g.nodes(data=True)
            if ql in a["label"].lower() or ql in (a["bank"] or "").lower() or ql in n.lower()
        ]
        return sorted(hits, key=lambda x: -x["risk"])[:20]

    @app.post("/api/lookup")
    async def lookup(query: LookupQuery) -> dict:
        return atlas.lookup(query.q)

    @app.post("/api/ingest")
    async def ingest(ev: AtlasEvent, request: Request) -> dict:
        require_trusted(request)
        try:
            accepted = atlas.accept(ev)
        except ValueError as e:
            raise HTTPException(422, str(e)) from e
        return {"accepted": accepted, "event_id": ev.event_id}

    @app.get("/api/watch/{recipient_key}")
    async def watch(recipient_key: str, request: Request, mode: str = "live", case: str | None = None) -> dict:
        require_trusted(request)
        return atlas.watch(recipient_key, "demo" if mode == "demo" else "live", case)

    @app.post("/api/sim")
    async def sim_ctl(cmd: SimCommand, request: Request) -> dict:
        require_trusted(request, console=True)
        if cmd.action == "start":
            atlas.sim_running = True
        elif cmd.action == "stop":
            atlas.sim_running = False
        elif cmd.action == "speed" and cmd.speed:
            atlas.sim_speed = cmd.speed
        elif cmd.action == "wave":
            spawn(atlas.wave(cmd.org))
        elif cmd.action == "new_ring":
            spawn(atlas.new_ring())
        atlas.hub.publish({"type": "sim", "sim": {"running": atlas.sim_running, "speed": atlas.sim_speed}})
        return {"running": atlas.sim_running, "speed": atlas.sim_speed}

    @app.post("/api/chat")
    async def chat(q: ChatQuestion) -> dict:
        now = time.monotonic()
        while atlas.chat_calls and atlas.chat_calls[0] < now - 60:
            atlas.chat_calls.popleft()
        if len(atlas.chat_calls) >= CHAT_PER_MIN:
            raise HTTPException(429, "too many questions, wait a minute")
        atlas.chat_calls.append(now)
        return await atlas.ask(q)

    @app.get("/api/chat/suggestions")
    async def chat_suggestions() -> dict:
        return SUGGESTIONS

    @app.get("/api/queue")
    async def queue_view() -> dict:
        return queue.build(atlas.engine, atlas.waves.snapshot())

    @app.post("/api/queue/decide")
    async def queue_decide(decision: Decision, request: Request) -> dict:
        require_trusted(request, console=True)
        try:
            return atlas.decide(decision)
        except KeyError as e:
            raise HTTPException(404, "lead is no longer in the queue") from e
        except ValueError as e:
            raise HTTPException(409, str(e)) from e

    @app.get("/api/audit")
    async def audit(request: Request) -> list[dict]:
        require_trusted(request)
        return atlas.audit()

    @app.get("/api/stix/{ring_id}")
    async def stix(ring_id: str) -> JSONResponse:
        ring = views.find_ring(atlas.engine, ring_id)
        if ring is None:
            raise HTTPException(404, "ring not found")
        bundle, digest = ring_bundle(ring, views.ring_members(atlas.engine, ring_id))
        return JSONResponse(
            bundle,
            headers={
                "X-Bundle-SHA256": digest,
                "Content-Disposition": f'attachment; filename="fraudwave-{ring_id}.stix.json"',
            },
        )

    @app.get("/api/metrics")
    async def metrics() -> dict:
        if atlas.metrics is None:
            atlas.metrics = await asyncio.to_thread(_measure)
        return atlas.metrics

    # -- Case Lab -----------------------------------------------------------------------------
    @app.get("/api/lab/samples")
    async def samples() -> list[dict]:
        return [{"id": s.id, "title": s.title, "teaches": s.teaches, "text": s.text} for s in SAMPLES]

    @app.post("/api/lab/analyze")
    async def analyze(msg: LabMessage) -> dict:
        parsed = lab.parse(msg.text, atlas.key, atlas.registry)
        if not parsed.indicators:
            # nothing to link to, so nothing to fold in
            return {"case_id": None, "chips": [], "skipped": parsed.skipped, "engine": "regex"}
        tier, scam, reader = 1, None, "regex"
        if cfg.guardians.configured:
            with contextlib.suppress(ServiceError, KeyError, TypeError, ValueError):
                res = await asyncio.to_thread(screen_message, cfg.guardians, msg.text, "lab-screen")
                tier, scam, reader = int(res["tier"]), res.get("scam_type"), "guardians"
                claim = (res.get("claim_context") or {}).get("claimed_org_id")
                parsed.claimed_org = atlas.registry.org_name(claim) or parsed.claimed_org
        case = atlas.lab.open(atlas.engine, parsed, tier, scam)
        return {**lab.describe(atlas.engine, case), "engine": reader, "tier": tier, "skipped": parsed.skipped}

    @app.post("/api/lab/check")
    async def check(msg: LabMessage) -> dict:
        case = atlas.lab.get(msg.case_id)
        if case is None:
            raise HTTPException(404, "case expired: analyse the message again")
        parsed = lab.parse(msg.text, atlas.key, atlas.registry)
        accounts = [a for a in parsed.accounts if a[0] in case.node_ids]
        if not accounts:
            return {"available": False, "message": "Tin nhắn này không có số tài khoản để kiểm tra."}
        nid, bank, number = accounts[0]
        claim = parsed.claimed_org if msg.include_claim else None
        out = {
            "account": f"{bank} {keys.mask_account(number)}",
            "claim": claim,
            "graph": atlas.watch(nid.split(":", 1)[1], "demo", case.id),
        }
        now = time.monotonic()
        while atlas.lab_calls and atlas.lab_calls[0] < now - 60:
            atlas.lab_calls.popleft()
        if len(atlas.lab_calls) >= LAB_CHECKS_PER_MIN:
            raise HTTPException(429, "too many checks, wait a minute")
        atlas.lab_calls.append(now)
        st = cfg.safetransfer
        if not st.configured:
            return {**out, "available": False, "message": "Chưa nối SafeTransfer — không kiểm tra được."}
        try:
            without = await asyncio.to_thread(transfer_check, st, bank, number, claim, case.id, False)
            with_graph = await asyncio.to_thread(transfer_check, st, bank, number, claim, case.id, True)
        except ServiceError as e:
            return {**out, "available": False, "message": f"Không kiểm tra được ({e}). Đừng coi đây là an toàn."}
        a, b = _verdict(without), _verdict(with_graph)
        # the graph had a lead but SafeTransfer answered as if it had none: not wired to this Atlas
        unwired = out["graph"]["lead"] and b["verdict"] == "grey"
        return {**out, "available": True, "without": a, "with": b, "unwired": bool(unwired)}

    @app.post("/api/lab/handoff")
    async def handoff(ref: CaseRef) -> dict:
        case = atlas.lab.get(ref.case_id)
        if case is None:
            raise HTTPException(404, "case expired: analyse the message again")
        order = sorted(case.node_ids, key=lambda n: (not n.startswith("account:"), n))
        nid = next(n for n in order if case.engine.store.g.nodes[n]["type"] in INDICATOR_TYPES)
        doc = views.dossier(case.engine, nid)
        bundle = digest = None
        if doc["ring"]:
            bundle, digest = ring_bundle(doc["ring"], doc["ring_members"])
        return {"dossier": doc, "stix": bundle, "sha256": digest, "letter": lab.letter(doc, digest)}

    @app.get("/api/stream")
    async def stream(request: Request) -> StreamingResponse:
        q: asyncio.Queue = asyncio.Queue()
        atlas.hub.queues.add(q)

        async def gen():
            try:
                yield "retry: 2000\n\n"
                while True:
                    if await request.is_disconnected():
                        break
                    try:
                        data = await asyncio.wait_for(q.get(), timeout=15)
                        yield f"data: {data}\n\n"
                    except TimeoutError:
                        yield ": ping\n\n"
            finally:
                atlas.hub.queues.discard(q)

        return StreamingResponse(
            gen(), media_type="text/event-stream", headers={"Cache-Control": "no-store", "X-Accel-Buffering": "no"}
        )

    @app.get("/api/trending")
    async def trending() -> dict:
        out = atlas.chat.corpus.trending()
        warn = out["provinces"] and atlas.chat.corpus.provinces.unverified
        return {**out, "province_warning": UNVERIFIED_PROVINCES if warn else None}

    # all three pages sit at the top level, so their relative links work from any of them
    for route, name in (("/", "home.html"), ("/atlas", "index.html"), ("/dang-nhap", "login.html")):
        app.add_api_route(route, lambda name=name: FileResponse(WEB_DIR / name), include_in_schema=False)

    with contextlib.suppress(RuntimeError):
        app.mount("/", StaticFiles(directory=WEB_DIR), name="web")
    return app


app = create_app()
