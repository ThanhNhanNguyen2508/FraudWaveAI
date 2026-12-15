"""Record a running console into web/recording.js, so the demo still plays with no server.

    uv run python scripts/record_demo.py [--url http://127.0.0.1:8800]

Record against a server with real data switched off (ATLAS_WARNINGS_FILE pointing nowhere): the
recording is committed to Git, so the script refuses to run if any real entity is loaded. With
SafeTransfer connected, the Case Lab verdicts in the recording are its real answers.
"""

import argparse
import json
import os
import sys
import threading
import time
import urllib.request
from pathlib import Path
from urllib.parse import quote

OUT = Path(__file__).resolve().parents[1] / "web" / "recording.js"
LOOKUPS = ["MB 9990007701001", "evn-hoantien.demo", "evn-chinhthuc.demo", "MB 9990001112223"]


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default="http://127.0.0.1:8800")
    parser.add_argument("--updates", type=int, default=30)
    base = parser.parse_args()

    def call(path: str, body: dict | None = None):
        data = None if body is None else json.dumps(body).encode()
        headers = {"Content-Type": "application/json"}
        if key := os.environ.get("ATLAS_API_KEY"):
            headers["X-API-Key"] = key
        request = urllib.request.Request(f"{base.url}/{path}", data=data, headers=headers)
        with urllib.request.urlopen(request, timeout=60) as response:  # noqa: S310
            return json.load(response)

    graph = call("api/graph")
    if graph["stats"]["real_entities"]:
        sys.exit("real data is loaded: restart the server with ATLAS_WARNINGS_FILE pointing nowhere")

    def walk(sample: dict) -> dict:
        analyze = call("api/lab/analyze", {"text": sample["text"]})
        ref = {"text": sample["text"], "case_id": analyze["case_id"]}
        check = {
            "plain": call("api/lab/check", {**ref, "include_claim": False}),
            "claim": call("api/lab/check", {**ref, "include_claim": True}),
        }
        handoff = call("api/lab/handoff", {"case_id": analyze["case_id"]})
        return {"analyze": analyze, "check": check, "handoff": handoff}

    nodes = {n["id"]: call(f"api/node/{quote(n['id'], safe=':')}") for n in graph["nodes"]}
    samples = call("api/lab/samples")
    lab = {sample["id"]: walk(sample) for sample in samples}
    suggestions = call("api/chat/suggestions")
    chat = {q.lower(): call("api/chat", {"text": q, "role": role}) for role, qs in suggestions.items() for q in qs}
    recording = {
        "trending": call("api/trending"),
        "chat_suggestions": suggestions,
        "chat": chat,
        "graph": graph,
        "nodes": nodes,
        "samples": samples,
        "lab": lab,
        "lookups": {q.lower(): call("api/lookup", {"q": q}) for q in LOOKUPS},
        "metrics": call("api/metrics"),
        "queue": call("api/queue"),
        "updates": _capture(base.url, call, base.updates),
    }
    # Last, because it changes the graph: confirm the script-only lead and walk that message again.
    for sample in samples:
        first = lab[sample["id"]]["analyze"]
        account = next((c["node"]["id"] for c in first["chips"] if c["node"]["type"] == "account"), None)
        if first.get("dna") and account:
            lead = f"dna_candidate|{account}"
            call("api/queue/decide", {"lead_id": lead, "decision": "confirm", "analyst": "dtv-demo"})
            lab[sample["id"]]["after"] = {**walk(sample), "lead": lead}
    text = json.dumps(recording, ensure_ascii=False, separators=(",", ":"))
    OUT.write_text(f"window.ATLAS_RECORDING={text};\n", encoding="utf-8", newline="\n")
    print(f"wrote {OUT} ({len(text) // 1024} KiB, {len(recording['updates'])} updates)")


def _capture(url: str, call, wanted: int) -> list[dict]:
    """Listen to the live stream while a wave and a new ring are simulated."""
    updates: list[dict] = []

    def listen() -> None:
        with urllib.request.urlopen(f"{url}/api/stream", timeout=60) as stream:  # noqa: S310
            for line in stream:
                if line.startswith(b"data: "):
                    message = json.loads(line[6:])
                    if message["type"] == "update":
                        updates.append(message)
                if len(updates) >= wanted:
                    return

    listener = threading.Thread(target=listen, daemon=True)
    listener.start()
    time.sleep(1)
    call("api/sim", {"action": "start"})
    call("api/sim", {"action": "wave", "org": "BHXH-demo"})
    listener.join(timeout=90)
    call("api/sim", {"action": "stop"})
    return updates[:wanted]


if __name__ == "__main__":
    main()
