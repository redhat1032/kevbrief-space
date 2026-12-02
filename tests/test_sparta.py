import json

from kevbrief.sparta import (
    CATALOG_PATH,
    MAPPING_PATH,
    apply_mapping,
    countermeasure_supports,
    extract_stix,
    load_catalog,
    load_mapping,
)

TINY = {
    "type": "bundle",
    "objects": [
        {"type": "x-sparta-collection", "id": "x-sparta-collection--1", "x_sparta_version": "v9.9.9",
         "modified": "2026-01-01T00:00:00Z"},
        {"type": "attack-pattern", "id": "attack-pattern--ground", "name": "Compromise Ground System",
         "x_mitre_id": "IA-0007",
         "description": "Take the ground system.  " + ("detail " * 80),
         "kill_chain_phases": [{"kill_chain_name": "sparta", "phase_name": "Initial Access"}],
         "external_references": [{"source_name": "sparta", "external_id": "IA-0007",
                                  "url": "https://sparta.aerospace.org/technique/IA-0007/"}]},
        {"type": "attack-pattern", "id": "attack-pattern--threat", "name": "SV-AC-1",
         "external_references": [{"source_name": "sparta", "external_id": "SV-AC-1"}]},
        {"type": "course-of-action", "id": "course-of-action--patch", "name": "Update Software",
         "external_references": [{"source_name": "sparta", "external_id": "CM0010",
                                  "url": "https://sparta.aerospace.org/countermeasures/CM0010"}]},
        {"type": "relationship", "id": "relationship--1", "relationship_type": "related-to",
         "source_ref": "course-of-action--patch", "target_ref": "attack-pattern--ground"},
    ],
}


def test_extract_keeps_techniques_and_links_and_drops_threat_ids():
    catalog = extract_stix(TINY)
    assert catalog["sparta_version"] == "v9.9.9"
    assert list(catalog["techniques"]) == ["IA-0007"]
    assert "SV-AC-1" not in catalog["techniques"]
    tech = catalog["techniques"]["IA-0007"]
    assert tech["tactic"] == "Initial Access"
    assert tech["countermeasures"] == ["CM0010"]
    assert tech["url"].endswith("/IA-0007/")
    assert len(tech["summary"]) < 500 and tech["summary"].endswith("…")
    assert catalog["countermeasures"]["CM0010"]["name"] == "Update Software"


def test_cached_catalog_is_the_published_bundle():
    catalog = load_catalog()
    raw = json.loads(CATALOG_PATH.read_text(encoding="utf-8"))
    assert catalog["sparta_version"] == "v4.0.1"
    assert catalog["source_url"].endswith("/download/STIX?f=latest")
    assert catalog["retrieved"] == "2026-12-02"
    assert len(catalog["source_sha256"]) == 64
    assert catalog["technique_count"] == len(catalog["techniques"]) == raw["technique_count"]
    assert catalog["technique_count"] > 200
    assert catalog["countermeasure_count"] == len(catalog["countermeasures"]) > 80
    ground = catalog["techniques"]["IA-0007"]
    assert ground["name"] == "Compromise Ground System"
    assert "CM0005" in ground["countermeasures"]
    assert catalog["techniques"]["EX-0009.03"]["name"].startswith("Known Vulnerability")
    assert catalog["countermeasures"]["CM0010"]["name"] == "Update Software"
    assert catalog["countermeasures"]["CM0012"]["name"] == "Software Bill of Materials"


def test_v0_mapping_only_uses_ids_the_bundle_actually_links():
    mapping = load_mapping()
    catalog = load_catalog()
    assert mapping["version"] == "v0"
    assert "hand-curated" in mapping["status"]
    seen = set()
    for group in mapping["groups"]:
        techniques = group["techniques"]
        assert techniques, group["id"]
        for tid in techniques:
            assert tid in catalog["techniques"], tid
        for cmid in group["countermeasures"]:
            assert cmid in catalog["countermeasures"], cmid
            assert countermeasure_supports(catalog, cmid, techniques), (group["id"], cmid, techniques)
        for cwe in group["cwes"]:
            assert cwe["id"].startswith("CWE-")
            assert cwe["id"] not in seen, cwe["id"]
            seen.add(cwe["id"])
        assert group.get("spd5") and group.get("rationale")
    # Classes the public sample actually returns, plus the four extras v0 calls out.
    for required in ("CWE-78", "CWE-94", "CWE-787", "CWE-862", "CWE-617", "CWE-22", "CWE-79",
                     "CWE-1104", "CWE-798", "CWE-319", "CWE-287", "CWE-770", "CWE-30",
                     "CWE-416", "CWE-680"):
        assert required in seen
    assert MAPPING_PATH.name == "cwe_sparta_v0.yaml"


def test_apply_mapping_does_not_guess_unlisted_cwes():
    mapped = apply_mapping(["CWE-78", "cwe-79", "CWE-9999"], load_mapping(), load_catalog())
    ids = [item["id"] for item in mapped["techniques"]]
    assert "EX-0009" in ids and "IA-0007.02" in ids and "IA-0007" in ids
    assert mapped["unmapped"] == ["CWE-9999"]
    assert "4(b)(i)" in mapped["spd5"] and "4(b)(iv)" in mapped["spd5"]
    assert apply_mapping(["not a cwe"], load_mapping(), load_catalog())["techniques"] == []
