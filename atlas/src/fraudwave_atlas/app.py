"""FraudWave Atlas API + console.

    uv run uvicorn fraudwave_atlas.app:app --port 8800      ->  http://localhost:8800

Event in (POST /api/ingest or the simulator) -> append to log -> fold into graph -> recompute
analytics -> push one `update` over Server-Sent Events to every open console.
"""

import asyncio
import contextlib
import json
import os
import random
from collections.abc import AsyncIterator
from contextlib import asynccontextmanager
from datetime import UTC, datetime
from pathlib import Path

import networkx as nx
from fastapi import FastAPI, HTTPException, Query, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import FileResponse, JSONResponse, StreamingResponse
from fastapi.staticfiles import StaticFiles

from fraudwave_atlas import __version__
from fraudwave_atlas.analytics import SCAM_TYPE_VI, Engine, WaveDetector, risk_tier
from fraudwave_atlas.contracts import AtlasEvent, SimCommand
from fraudwave_atlas.graph import INDICATOR_TYPES, GraphStore, event_summary
from fraudwave_atlas.world import World

WEB_DIR = Path(__file__).resolve().parents[2] / "web"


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
    def __init__(self, seed: int = 7, history: bool = True) -> None:
        self.store = GraphStore()
        self.engine = Engine(self.store)
        self.waves = WaveDetector()
        self.hub = Hub()
        self.world = World(seed)
        self.sim_running = False
        self.sim_speed = 1.0
        self.recent: list[dict] = []
        if history:
            for ev in self.world.history():
                self._fold(ev)
        self.engine.recompute()

    def _fold(self, ev: AtlasEvent):
        delta = self.store.ingest(ev)
        if delta is None:
            return None, None
        wave = None
        if ev.kind not in ("official_account",):
            wave = self.waves.observe(ev.claimed_org, ev.ts.timestamp(), ev.group, [i.display for i in ev.indicators])
        self.recent.insert(0, event_summary(ev))
        del self.recent[60:]
        return delta, wave

    def process(self, ev: AtlasEvent) -> dict | None:
        delta, wave = self._fold(ev)
        if delta is None:
            return None
        self.engine.recompute()
        msg = {
            "type": "update",
            "event": event_summary(ev),
            "nodes": [self.node_json(n) for n in delta.nodes],
            "links": [self.link_json(u, v) for u, v in delta.links],
            "scores": self.scores(),
            "rings": self.engine.analysis.rings,
            "stats": self.engine.analysis.stats,
            "waves": self.waves.snapshot(),
            "new_wave": wave,
        }
        self.hub.publish(msg)
        return msg

    # -- serialisation ------------------------------------------------------------------------
    def node_json(self, nid: str) -> dict:
        a = self.store.g.nodes[nid]
        an = self.engine.analysis
        r = an.risk.get(nid, 0.0)
        return {
            "id": nid,
            "type": a["type"],
            "label": a["label"],
            "bank": a["bank"],
            "status": self.store.status(nid),
            "risk": round(r, 3),
            "tier": risk_tier(r) if a["type"] in INDICATOR_TYPES else None,
            "ring": an.ring_of.get(nid),
            "bridge": nid in an.bridges,
            "hits": a["hits"],
            "first_seen": a["first_seen"],
            "last_seen": a["last_seen"],
            "official_of": a["official_of"],
            "degree": self.store.g.degree(nid),
        }

    def link_json(self, u: str, v: str) -> dict:
        e = self.store.g.edges[u, v]
        return {
            "source": u,
            "target": v,
            "rel": e["rel"],
            "weight": e["weight"],
            "first_seen": e["first_seen"],
            "last_seen": e["last_seen"],
        }

    def scores(self) -> dict:
        an = self.engine.analysis
        return {n: [round(an.risk.get(n, 0), 3), an.ring_of.get(n), n in an.bridges] for n in self.store.g}

    def graph_json(self) -> dict:
        g = self.store.g
        an = self.engine.analysis
        return {
            "nodes": [self.node_json(n) for n in g.nodes],
            "links": [self.link_json(u, v) for u, v in g.edges],
            "rings": an.rings,
            "stats": an.stats,
            "waves": self.waves.snapshot(),
            "events": self.recent[:40],
            "sim": {"running": self.sim_running, "speed": self.sim_speed},
            "version": __version__,
        }

    def node_detail(self, nid: str) -> dict:
        g = self.store.g
        if nid not in g:
            raise KeyError(nid)
        a = g.nodes[nid]
        an = self.engine.analysis
        path = self.engine.explain(nid)
        neighbours = sorted(
            (
                {**self.node_json(m), "rel": g.edges[nid, m]["rel"], "w": g.edges[nid, m]["weight"]}
                for m in g.neighbors(nid)
            ),
            key=lambda x: (-x["risk"], -x["w"]),
        )
        why = []
        base = an.base.get(nid, 0)
        st = self.store.status(nid)
        if st == "official":
            why.append(f"Tài khoản chính thức của {a['official_of']} (registry): không nhận rủi ro lan truyền")
        if st == "conflict":
            why.append("XUNG ĐỘT: vừa là tài khoản chính thức vừa có bằng chứng lừa đảo → cần người duyệt")
        if a["kinds"]["public_warning"]:
            why.append("Có trong cảnh báo công khai của cơ quan chức năng (đã xác minh)")
        if a["kinds"]["mod_confirm"]:
            why.append("Moderator đã /confirm (bằng chứng đã xác minh)")
        if a["verdicts"]["red"]:
            why.append(f"SafeTransfer trả ĐỎ {a['verdicts']['red']} lần (claim–payee mismatch)")
        if a["max_tier"] >= 2:
            why.append(f"Guardians cảnh báo cấp {a['max_tier']}")
        if a["kinds"]["user_report"]:
            why.append(f"{a['kinds']['user_report']} báo cáo chưa xác minh (trần {0.3:.0%}, chống đầu độc)")
        if len(path) > 1 and an.risk.get(nid, 0) > base:
            why.append(f"Liên đới hạ tầng: cách nguồn bằng chứng {len(path) - 1} bước (×0.7/bước, trần 70%)")
        if nid in an.bridges:
            why.append("Cầu nối giữa nhiều đường dây (nghi tài khoản trung chuyển / money mule)")
        return {
            **self.node_json(nid),
            "base_risk": round(base, 3),
            "centrality": round(an.centrality.get(nid, 0), 4),
            "bridge_score": an.bridges.get(nid),
            "scam_types": {SCAM_TYPE_VI.get(k, k): v for k, v in a["scam_types"].most_common()},
            "verdicts": dict(a["verdicts"]),
            "kinds": dict(a["kinds"]),
            "max_tier": a["max_tier"],
            "groups": sorted(a["groups"]),
            "authorities": sorted(x for x in a["authorities"] if x),
            "source_urls": sorted(x for x in a["source_urls"] if x),
            "timeline": list(a["timeline"]),
            "explain_path": [self.node_json(p) for p in path],
            "why": why,
            "neighbours": neighbours[:40],
        }

    def dossier(self, nid: str) -> dict:
        d = self.node_detail(nid)
        ring = next((r for r in self.engine.analysis.rings if r["id"] == d["ring"]), None)
        members = []
        if ring:
            members = sorted(
                (self.node_json(n) for n, rid in self.engine.analysis.ring_of.items() if rid == ring["id"]),
                key=lambda x: -x["risk"],
            )
        return {
            "title": f"Hồ sơ truy vết · {d['label']}",
            "generated_at": datetime.now(UTC).isoformat(),
            "subject": {k: d[k] for k in ("id", "type", "label", "bank", "status", "risk", "tier")},
            "why": d["why"],
            "explain_path": [p["label"] for p in d["explain_path"]],
            "ring": ring,
            "ring_members": members,
            "timeline": d["timeline"],
            "provenance": {"authorities": d["authorities"], "source_urls": d["source_urls"]},
            "groups_affected": d["groups"],
            "disclaimer": (
                "Tài liệu hỗ trợ điều tra, không phải kết luận pháp lý. Điểm liên đới là manh mối, "
                "chỉ bằng chứng đã xác minh mới được coi là bằng chứng. Dữ liệu Zero-PII: STK chỉ ở "
                "dạng che + recipient_key (HMAC); tra cứu STK đầy đủ cần quy trình của cơ quan chức năng."
            ),
            "synthetic": True,
        }

    def path(self, src: str, dst: str) -> dict:
        g = self.store.g
        if src not in g or dst not in g:
            raise KeyError("node")
        try:
            p = nx.shortest_path(g, src, dst)
        except nx.NetworkXNoPath:
            return {"path": [], "links": []}
        return {
            "path": [self.node_json(n) for n in p],
            "links": [{"source": u, "target": v, "rel": g.edges[u, v]["rel"]} for u, v in zip(p, p[1:], strict=False)],
        }

    # -- simulator ----------------------------------------------------------------------------
    async def run_sim(self) -> None:
        while True:
            await asyncio.sleep(random.uniform(1.4, 3.2) / self.sim_speed)
            if self.sim_running:
                self.process(self.world.live_event())

    async def wave(self, org: str | None) -> None:
        for ev in self.world.wave_events(org):
            self.process(ev)
            await asyncio.sleep(random.uniform(0.6, 1.6))

    async def new_ring(self) -> None:
        ring = self.world.spawn_ring()
        for _ in range(8):
            self.process(self.world.ring_event(ring, datetime.now(UTC), grow=0.5))
            await asyncio.sleep(random.uniform(0.8, 1.8))


def create_app(seed: int = 7, history: bool = True, sim: bool | None = None) -> FastAPI:
    atlas = Atlas(seed=seed, history=history)
    sim_on = sim if sim is not None else os.environ.get("ATLAS_SIM", "1") != "0"
    atlas.sim_running = sim_on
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

    def spawn(coro) -> None:
        t = asyncio.create_task(coro)
        tasks.add(t)
        t.add_done_callback(tasks.discard)

    @app.get("/api/graph")
    def graph() -> dict:
        return atlas.graph_json()

    @app.get("/api/node/{nid:path}")
    def node(nid: str) -> dict:
        try:
            return atlas.node_detail(nid)
        except KeyError as e:
            raise HTTPException(404, "node not found") from e

    @app.get("/api/dossier/{nid:path}")
    def dossier(nid: str) -> dict:
        try:
            return atlas.dossier(nid)
        except KeyError as e:
            raise HTTPException(404, "node not found") from e

    @app.get("/api/path")
    def path(src: str = Query(...), dst: str = Query(...)) -> dict:
        try:
            return atlas.path(src, dst)
        except KeyError as e:
            raise HTTPException(404, "node not found") from e

    @app.get("/api/search")
    def search(q: str = Query(..., min_length=1)) -> list[dict]:
        ql = q.lower()
        hits = [
            atlas.node_json(n)
            for n, a in atlas.store.g.nodes(data=True)
            if ql in a["label"].lower() or ql in (a["bank"] or "").lower() or ql in n.lower()
        ]
        return sorted(hits, key=lambda x: -x["risk"])[:20]

    @app.post("/api/ingest")
    async def ingest(ev: AtlasEvent) -> dict:  # same thread as the simulator: no races on the graph
        msg = atlas.process(ev)
        return {"accepted": msg is not None, "event_id": ev.event_id}

    @app.post("/api/sim")
    async def sim_ctl(cmd: SimCommand) -> dict:  # async: spawn() needs the running loop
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

    @app.get("/")
    def index() -> FileResponse:
        return FileResponse(WEB_DIR / "index.html")

    with contextlib.suppress(RuntimeError):
        app.mount("/", StaticFiles(directory=WEB_DIR), name="web")
    return app


app = create_app()
