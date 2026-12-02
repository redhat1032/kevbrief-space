import hashlib
import json

import requests

from kevbrief.demo import DEMO_DIR, check, load_snapshot, parse_kev_download, replay, write_outputs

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


def test_kev_pin_parses_the_same_bytes_it_hashes():
    raw = json.dumps({
        "catalogVersion": "2026.11.30",
        "dateReleased": "2026-11-30T00:00:00Z",
        "count": 1,
        "vulnerabilities": [{
            "cveID": "CVE-2099-0001", "dateAdded": "2026-01-01", "dueDate": "2026-01-22",
            "vendorProject": "Acme", "product": "Ground", "vulnerabilityName": "RCE",
            "knownRansomwareCampaignUse": "Unknown", "requiredAction": "Apply updates",
        }],
    }).encode()
    payload, parsed, digest = parse_kev_download(raw)
    assert digest == hashlib.sha256(raw).hexdigest()
    assert payload["catalogVersion"] == "2026.11.30"
    assert parsed["CVE-2099-0001"]["date_added"] == "2026-01-01"
    other = raw.replace(b"CVE-2099-0001", b"CVE-2099-0002")
    assert parse_kev_download(other)[2] != digest
    assert "CVE-2099-0002" in parse_kev_download(other)[1]


def test_a_failed_pdf_is_removed_when_the_html_changed(tmp_path, monkeypatch):
    html = tmp_path / "kevbrief-space-patch-brief.html"
    html.write_text("<html>previous</html>", encoding="utf-8")
    pdf = tmp_path / "kevbrief-space-patch-brief.pdf"
    pdf.write_bytes(b"%PDF-stale")
    monkeypatch.setattr("kevbrief.demo._write_pdf", lambda *_args, **_kwargs: False)
    write_outputs({"markdown": "# brief\n", "html": "<html>current</html>"}, tmp_path, pdf=True)
    assert not pdf.exists()
    assert html.read_text(encoding="utf-8") == "<html>current</html>"


def test_a_failed_pdf_stays_when_the_html_did_not_change(tmp_path, monkeypatch):
    html = "<html>same</html>"
    (tmp_path / "kevbrief-space-patch-brief.html").write_text(html, encoding="utf-8")
    pdf = tmp_path / "kevbrief-space-patch-brief.pdf"
    pdf.write_bytes(b"%PDF-still-good")
    monkeypatch.setattr("kevbrief.demo._write_pdf", lambda *_args, **_kwargs: False)
    write_outputs({"markdown": "# brief\n", "html": html}, tmp_path, pdf=True)
    assert pdf.read_bytes().startswith(b"%PDF-")


def test_readme_labels_the_folder():
    readme = (DEMO_DIR / "README.md").read_text(encoding="utf-8")
    assert "Public vulnerability data" in readme
    assert "make demo" in readme
    assert "2026-12-02" in readme
