import requests

from kevbrief.demo import DEMO_DIR, check, load_snapshot, replay

MD = DEMO_DIR / "kevbrief-space-patch-brief.md"
HTML = DEMO_DIR / "kevbrief-space-patch-brief.html"
PDF = DEMO_DIR / "kevbrief-space-patch-brief.pdf"


def test_replay_is_offline_and_matches_the_committed_brief(monkeypatch):
    def offline(*_args, **_kwargs):
        raise AssertionError("the pinned demo must not use the network")

    monkeypatch.setattr(requests, "get", offline)
    monkeypatch.setattr(requests, "post", offline)
    assert check() == []
    rendered = replay()
    assert rendered["markdown"] == MD.read_text(encoding="utf-8")
    assert rendered["html"] == HTML.read_text(encoding="utf-8")
    assert PDF.read_bytes()[:5] == b"%PDF-"


def test_snapshot_is_dated_public_data_and_does_not_invent_cves():
    match, kev, epss, manifest = load_snapshot()
    assert manifest["fetched"].startswith("2026-12-02")
    assert manifest["kev_catalog_version"] == "2026.11.30"
    assert manifest["kev_count"] == len(kev) == 1810
    assert len(manifest["kev_sha256"]) == 64
    assert manifest["kev_intersection"] == []
    assert "sample inventory" in manifest["inventory_label"]
    assert "Not an operator" in manifest["public_label"]
    advisory_cves = {row["cve"] for row in match["advisories"] if row.get("cve")}
    assert manifest["cve_count"] == len(advisory_cves) == 82
    assert advisory_cves.isdisjoint(kev)
    assert set(epss) == advisory_cves
    text = MD.read_text(encoding="utf-8")
    assert "public sample inventory" in text
    assert "Not an operator assessment" in text
    # Exposure score: COSMOS unauthenticated RCE is third, above the Redis EPSS leader.
    lines = text.splitlines()
    assert any(line.startswith("| 3 |") and "CVE-2025-68271" in line for line in lines)
    assert any(line.startswith("| 4 |") and "CVE-2025-49844" in line for line in lines)


def test_readme_labels_the_folder():
    readme = (DEMO_DIR / "README.md").read_text(encoding="utf-8")
    assert "Public vulnerability data" in readme
    assert "make demo" in readme
    assert "2026-12-02" in readme
