"""STIX 2.1 export of one ring: the hand-off format CERTs and police cyber units already read.

Accounts and phones stay hashed (custom `x-fraudwave-*` observables); domains and links are
standard patterns. Ids are uuid5, so the same ring gives the same bytes and its SHA-256 can be
quoted in a request letter as a fingerprint of what was handed over.
"""

import hashlib
import json
from datetime import UTC, datetime
from uuid import NAMESPACE_URL, uuid5

NS = uuid5(NAMESPACE_URL, "https://fraudwave.anh2english.com/atlas")
IDENTITY = f"identity--{uuid5(NS, 'fraudwave-atlas')}"
EPOCH = "2026-12-01T00:00:00.000Z"


def _ts(millis: int) -> str:
    return datetime.fromtimestamp(millis / 1000, UTC).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _pattern(node_id: str) -> str | None:
    kind, value = node_id.split(":", 1)
    if kind == "account":
        return f"[x-fraudwave-account:recipient_key = '{value}']"
    if kind == "phone":
        return f"[x-fraudwave-phone:key_hash = '{value}']"
    if kind == "domain":
        return f"[domain-name:value = '{value}']"
    if kind == "url":
        return f"[url:value = 'https://{value}']"
    return None


def ring_bundle(ring: dict, members: list[dict]) -> tuple[dict, str]:
    """`ring` is a ring summary, `members` its node views; returns (bundle, sha256)."""
    # named after the earliest member, so it survives ring renumbering across restarts
    anchor = min(members, key=lambda n: (n["first_seen"], n["id"]))["id"]
    campaign = f"campaign--{uuid5(NS, anchor)}"
    objects = [
        {
            "type": "identity",
            "spec_version": "2.1",
            "id": IDENTITY,
            "created": EPOCH,
            "modified": EPOCH,
            "name": "FraudWave Atlas",
            "identity_class": "system",
        },
        {
            "type": "campaign",
            "spec_version": "2.1",
            "id": campaign,
            "created_by_ref": IDENTITY,
            "created": _ts(ring["first_seen"]),
            "modified": _ts(ring["last_seen"]),
            "name": f"{ring['id']} {ring['name']}",
            "first_seen": _ts(ring["first_seen"]),
            "last_seen": _ts(ring["last_seen"]),
            "x_fraudwave_impersonates": ring["orgs"],
            "x_fraudwave_synthetic": ring["synthetic"],
        },
    ]
    for node in sorted(members, key=lambda n: n["id"]):
        pattern = _pattern(node["id"])
        if not pattern:
            continue
        indicator = f"indicator--{uuid5(NS, node['id'])}"
        verified = node["status"] in ("verified", "conflict")
        objects.append(
            {
                "type": "indicator",
                "spec_version": "2.1",
                "id": indicator,
                "created_by_ref": IDENTITY,
                "created": _ts(node["first_seen"]),
                "modified": _ts(node["last_seen"]),
                "name": node["label"],
                # association alone is a lead: it is not labelled as confirmed malicious
                "indicator_types": ["malicious-activity" if verified else "anomalous-activity"],
                "pattern": pattern,
                "pattern_type": "stix",
                "valid_from": _ts(node["first_seen"]),
                "confidence": 90 if verified else round(node["risk"] * 70),
                "x_fraudwave_status": node["status"],
                "x_fraudwave_synthetic": node["synthetic"],
            }
        )
        objects.append(
            {
                "type": "relationship",
                "spec_version": "2.1",
                "id": f"relationship--{uuid5(NS, node['id'] + anchor)}",
                "created_by_ref": IDENTITY,
                "created": _ts(node["first_seen"]),
                "modified": _ts(node["last_seen"]),
                "relationship_type": "indicates",
                "source_ref": indicator,
                "target_ref": campaign,
            }
        )
    bundle = {"type": "bundle", "id": f"bundle--{uuid5(NS, anchor + str(ring['last_seen']))}", "objects": objects}
    canonical = json.dumps(bundle, sort_keys=True, ensure_ascii=False, separators=(",", ":"))
    return bundle, hashlib.sha256(canonical.encode()).hexdigest()
