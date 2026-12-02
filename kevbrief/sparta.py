"""SPARTA techniques, countermeasures, and the v0 CWE crosswalk.

The Aerospace Corporation publishes SPARTA as a STIX 2.1 bundle
(https://sparta.aerospace.org/download/STIX?f=latest). This module reads a
slim extract of that bundle checked into the repo, and applies a small
hand-curated CWE mapping. The mapping is kevbrief-space v0. It is not an
Aerospace, CISA, or FIRST product.

Nothing here imports Streamlit.
"""

from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Dict, Iterable, List, Optional, Sequence

import yaml

ROOT = Path(__file__).resolve().parents[1]
CATALOG_PATH = ROOT / "data" / "sparta" / "catalog.json"
MAPPING_PATH = ROOT / "data" / "cwe_sparta_v0.yaml"

_TECH_ID = re.compile(r"^[A-Z]{2,4}-\d{4}(?:\.\d+)?$")
_CM_ID = re.compile(r"^CM\d{4}$")

SOURCE_URL = "https://sparta.aerospace.org/download/STIX?f=latest"


def extract_stix(bundle: Dict[str, Any]) -> Dict[str, Any]:
    """Turn a SPARTA STIX bundle into techniques, countermeasures, and links.

    Attack patterns whose SPARTA id is not a technique id (the bundle also
    carries SV-* threat identifiers) are left out. Descriptions are shortened.
    Countermeasure links are the STIX ``related-to`` relationships whose
    source is a countermeasure and whose target is a technique.
    """
    objects = bundle.get("objects") or []
    by_stix: Dict[str, Dict[str, Any]] = {}
    techniques: Dict[str, Dict[str, Any]] = {}
    countermeasures: Dict[str, Dict[str, Any]] = {}
    version = ""
    modified = ""
    for obj in objects:
        if obj.get("type") == "x-sparta-collection":
            version = str(obj.get("x_sparta_version") or "")
            modified = str(obj.get("modified") or obj.get("created") or "")
        sid = _sparta_id(obj)
        if not sid:
            continue
        by_stix[obj["id"]] = obj
        if obj.get("type") == "attack-pattern" and _TECH_ID.match(sid):
            techniques[obj["id"]] = _technique_record(obj, sid)
        elif obj.get("type") == "course-of-action" and _CM_ID.match(sid):
            countermeasures[obj["id"]] = _countermeasure_record(obj, sid)

    links: Dict[str, List[str]] = {rec["id"]: [] for rec in techniques.values()}
    for obj in objects:
        if obj.get("type") != "relationship" or obj.get("relationship_type") != "related-to":
            continue
        src = techniques.get(obj.get("source_ref")) or countermeasures.get(obj.get("source_ref"))
        dst = techniques.get(obj.get("target_ref")) or countermeasures.get(obj.get("target_ref"))
        # Published bundles point countermeasure → technique.
        if src and dst and src["id"].startswith("CM") and not dst["id"].startswith("CM"):
            links.setdefault(dst["id"], [])
            if src["id"] not in links[dst["id"]]:
                links[dst["id"]].append(src["id"])

    tech_out = {}
    for rec in techniques.values():
        rec = dict(rec)
        rec["countermeasures"] = sorted(links.get(rec["id"], []))
        tech_out[rec["id"]] = rec
    cm_out = {rec["id"]: rec for rec in countermeasures.values()}
    return {
        "source_url": SOURCE_URL,
        "sparta_version": version,
        "stix_modified": modified,
        "note": (
            "Slim extract of the published SPARTA STIX 2.1 bundle: technique and "
            "countermeasure ids, names, tactics, shortened descriptions, and "
            "countermeasure-to-technique links. Not a second source of truth."
        ),
        "technique_count": len(tech_out),
        "countermeasure_count": len(cm_out),
        "techniques": dict(sorted(tech_out.items())),
        "countermeasures": dict(sorted(cm_out.items())),
    }


def load_catalog(path: Optional[Path] = None) -> Dict[str, Any]:
    path = path or CATALOG_PATH
    with open(path, encoding="utf-8") as fh:
        data = json.load(fh)
    if not isinstance(data.get("techniques"), dict) or not isinstance(data.get("countermeasures"), dict):
        raise ValueError(f"{path} is not a SPARTA catalog extract")
    return data


def load_mapping(path: Optional[Path] = None) -> Dict[str, Any]:
    path = path or MAPPING_PATH
    with open(path, encoding="utf-8") as fh:
        data = yaml.safe_load(fh)
    if not isinstance(data, dict) or not isinstance(data.get("groups"), list):
        raise ValueError(f"{path} is not a CWE→SPARTA mapping")
    return data


def mapping_index(mapping: Dict[str, Any]) -> Dict[str, Dict[str, Any]]:
    """cwe id → the group that names it. The first group wins if a CWE is repeated."""
    index: Dict[str, Dict[str, Any]] = {}
    for group in mapping.get("groups") or []:
        for cwe in group.get("cwes") or []:
            cid = str(cwe.get("id") or "").upper()
            index.setdefault(cid, group)
    return index


def apply_mapping(cwes: Iterable[str], mapping: Dict[str, Any], catalog: Dict[str, Any]) -> Dict[str, Any]:
    """Attach SPARTA techniques and countermeasures to a list of CWE ids.

    CWEs that v0 does not list come back under ``unmapped``. Nothing is inferred
    from a parent CWE.
    """
    index = mapping_index(mapping)
    techniques: List[Dict[str, Any]] = []
    countermeasures: List[Dict[str, Any]] = []
    seen_t: set = set()
    seen_c: set = set()
    spd5: List[str] = []
    groups: List[str] = []
    mapped: List[str] = []
    unmapped: List[str] = []
    for raw in cwes:
        cid = normalize_cwe(raw)
        if not cid:
            continue
        group = index.get(cid)
        if not group:
            if cid not in unmapped:
                unmapped.append(cid)
            continue
        if cid not in mapped:
            mapped.append(cid)
        gid = str(group.get("id") or "")
        if gid and gid not in groups:
            groups.append(gid)
        for ref in str(group.get("spd5") or "").split(";"):
            ref = ref.strip()
            if ref and ref not in spd5:
                spd5.append(ref)
        for tid in group.get("techniques") or []:
            if tid in seen_t:
                continue
            seen_t.add(tid)
            rec = (catalog.get("techniques") or {}).get(tid) or {}
            techniques.append({
                "id": tid,
                "name": rec.get("name", ""),
                "tactic": rec.get("tactic", ""),
                "url": rec.get("url", ""),
            })
        for cmid in group.get("countermeasures") or []:
            if cmid in seen_c:
                continue
            seen_c.add(cmid)
            rec = (catalog.get("countermeasures") or {}).get(cmid) or {}
            countermeasures.append({
                "id": cmid,
                "name": rec.get("name", ""),
                "url": rec.get("url", ""),
            })
    return {
        "version": str(mapping.get("version") or "v0"),
        "cwes": mapped,
        "unmapped": unmapped,
        "groups": groups,
        "spd5": spd5,
        "techniques": techniques,
        "countermeasures": countermeasures,
    }


def normalize_cwe(value: str) -> str:
    text = (value or "").strip().upper()
    match = re.search(r"CWE-\d+", text)
    return match.group(0) if match else ""


def countermeasure_supports(catalog: Dict[str, Any], cmid: str, technique_ids: Sequence[str]) -> bool:
    """True when the published bundle links this countermeasure to one of the techniques."""
    techniques = catalog.get("techniques") or {}
    for tid in technique_ids:
        if cmid in (techniques.get(tid) or {}).get("countermeasures") or []:
            return True
    return False


def _sparta_id(obj: Dict[str, Any]) -> str:
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") == "sparta":
            eid = str(ref.get("external_id") or "")
            if _TECH_ID.match(eid) or _CM_ID.match(eid):
                return eid
    xid = str(obj.get("x_mitre_id") or "")
    if _TECH_ID.match(xid) or _CM_ID.match(xid):
        return xid
    return ""


def _official_url(obj: Dict[str, Any], sid: str) -> str:
    for ref in obj.get("external_references") or []:
        if ref.get("source_name") == "sparta" and ref.get("external_id") == sid and ref.get("url"):
            return str(ref["url"])
    return ""


def _technique_record(obj: Dict[str, Any], sid: str) -> Dict[str, Any]:
    phases = obj.get("kill_chain_phases") or []
    tactic = ""
    for phase in phases:
        if phase.get("kill_chain_name") == "sparta" and phase.get("phase_name"):
            tactic = str(phase["phase_name"])
            break
    parent = sid.split(".", 1)[0] if "." in sid else ""
    return {
        "id": sid,
        "name": str(obj.get("name") or ""),
        "tactic": tactic,
        "parent": parent,
        "url": _official_url(obj, sid),
        "summary": _short(obj.get("description") or ""),
    }


def _countermeasure_record(obj: Dict[str, Any], sid: str) -> Dict[str, Any]:
    return {
        "id": sid,
        "name": str(obj.get("name") or "").strip(),
        "url": _official_url(obj, sid),
        "summary": _short(obj.get("description") or ""),
    }


def _short(text: str, limit: int = 420) -> str:
    collapsed = re.sub(r"\s+", " ", text or "").strip()
    if len(collapsed) <= limit:
        return collapsed
    cut = collapsed[:limit].rsplit(" ", 1)[0].rstrip(" ,;:.")
    return cut + "…"
