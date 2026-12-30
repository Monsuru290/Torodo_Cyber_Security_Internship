"""Load the two advisory feeds into one shape.

Every advisory becomes a dict:
    {"id", "source": "OPA"|"SEC", "ecosystem", "package", "aliases": [..],
     "withdrawn": bool, "vector": str|None,
     "ranges": [{"introduced", "fixed", "last_affected"}, ...],   # fixed / last_affected may be None
     "versions": [..]}
"""
from __future__ import annotations

import csv
import json
from pathlib import Path


def load_opa(path: Path) -> list[dict]:
    doc = json.loads(Path(path).read_text(encoding="utf-8"))
    out = []
    for rec in doc["advisories"]:
        for aff in rec["affected"]:
            ranges = []
            for rg in aff.get("ranges", []):
                r = {"introduced": "0", "fixed": None, "last_affected": None}
                for event in rg["events"]:
                    r.update(event)
                ranges.append(r)
            vector = None
            for sev in rec.get("severity", []):
                if sev.get("type") == "CVSS_V3":
                    vector = sev["score"]
            out.append({
                "id": rec["id"],
                "source": "OPA",
                "ecosystem": aff["package"]["ecosystem"],
                "package": aff["package"]["name"],
                "aliases": list(rec.get("aliases", [])),
                "withdrawn": bool(rec.get("withdrawn")),
                "vector": vector,
                "ranges": ranges,
                "versions": list(aff.get("versions", [])),
            })
    return out


def load_sec(path: Path) -> list[dict]:
    """sec-bulletins.csv: one row per range; a bulletin can have several rows."""
    by_id: dict[str, dict] = {}
    with open(path, newline="", encoding="utf-8") as f:
        for row in csv.DictReader(f):
            bid = row["bulletin_id"].strip()
            aliases = [a.strip() for a in (row.get("aliases") or "").split(";") if a.strip()]
            vector = (row.get("cvss_vector") or "").strip() or None
            withdrawn = (row.get("status") or "").strip().lower() == "withdrawn"
            intro = (row.get("introduced") or "").strip() or "0"
            fixed = (row.get("fixed") or "").strip() or None
            last_aff = (row.get("last_affected") or "").strip() or None
            rng = {"introduced": intro, "fixed": fixed, "last_affected": last_aff}
            if bid not in by_id:
                by_id[bid] = {
                    "id": bid,
                    "source": "SEC",
                    "ecosystem": row["ecosystem"].strip(),
                    "package": row["package"].strip(),
                    "aliases": aliases,
                    "withdrawn": withdrawn,
                    "vector": vector,
                    "ranges": [rng],
                    "versions": [],
                }
            else:
                rec = by_id[bid]
                rec["ranges"].append(rng)
                for a in aliases:
                    if a not in rec["aliases"]:
                        rec["aliases"].append(a)
                if withdrawn:
                    rec["withdrawn"] = True
                if not rec["vector"] and vector:
                    rec["vector"] = vector
    return list(by_id.values())


def _choose_primary(ids: list[str]) -> str:
    opa = sorted(i for i in ids if i.startswith("OPA-"))
    if opa:
        return opa[0]
    sec = sorted(i for i in ids if i.startswith("SEC-"))
    if sec:
        return sec[0]
    return sorted(ids)[0]


def alias_groups(advisories: list[dict]) -> dict[str, list[str]]:
    """Return {primary_id: [every id in the group]} (VULN-POLICY.md section 3).

    Remember: groups can be chains, and can contain IDs that have no record.
    """
    parent: dict[str, str] = {}

    def find(x: str) -> str:
        parent.setdefault(x, x)
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a: str, b: str) -> None:
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    for adv in advisories:
        aid = adv["id"]
        find(aid)
        for al in adv.get("aliases", []):
            union(aid, al)

    comps: dict[str, set[str]] = {}
    for node in parent:
        comps.setdefault(find(node), set()).add(node)

    out: dict[str, list[str]] = {}
    for members in comps.values():
        sorted_members = sorted(members)
        primary = _choose_primary(sorted_members)
        out[primary] = sorted_members
    return out
