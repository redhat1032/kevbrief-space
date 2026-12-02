from kevbrief.brief import build_brief, render_text
from kevbrief.sparta import load_catalog, load_mapping

KEV = {"CVE-2099-0002": {"date_added": "2026-10-01", "due_date": "2026-10-22", "vendor": "Acme",
                         "product": "Ground", "name": "Acme ground RCE", "ransomware": "Known",
                         "required_action": "Apply updates"}}
EPSS = {"CVE-2099-0001": {"epss": 0.9, "percentile": 0.99},
        "CVE-2099-0002": {"epss": 0.01, "percentile": 0.2}}


def test_inventory_cves_reuse_kev_epss_order_and_the_v0_crosswalk():
    match = {"components": [{"name": "OpenC3 COSMOS", "status": "matched"}], "advisories": [
        {"cve": "CVE-2099-0001", "ids": ["GHSA-aaaa"], "summary": "high epss, not exploited",
         "cwes": ["CWE-78"], "sources": ["osv"], "components": ["OpenC3 COSMOS"], "cvss": None},
        {"cve": "CVE-2099-0002", "ids": ["GHSA-bbbb"], "summary": "known exploited",
         "cwes": ["CWE-787"], "sources": ["osv", "ghsa"], "components": ["F Prime"], "cvss": 9.8},
        {"cve": "", "ids": ["GHSA-no-cve"], "summary": "no cve alias",
         "cwes": ["CWE-79"], "sources": ["ghsa"], "components": ["Yamcs"], "cvss": None},
    ]}
    brief = build_brief(match, KEV, EPSS, mapping=load_mapping(), catalog=load_catalog())
    assert [row["cve"] for row in brief["rows"]] == ["CVE-2099-0002", "CVE-2099-0001"]
    assert brief["rows"][0]["in_kev"] and brief["rows"][0]["ransomware_use"] == "Known"
    assert brief["rows"][1]["epss"] == 0.9 and not brief["rows"][1]["in_kev"]
    injection = brief["rows"][1]["sparta"]
    assert "EX-0009" in [item["id"] for item in injection["techniques"]]
    assert injection["version"] == "v0"
    assert [item["ids"] for item in brief["without_cve"]] == [["GHSA-no-cve"]]
    text = render_text(brief)
    assert "CVE-2099-0002" in text and "GHSA-no-cve" in text
    assert "invented CVE" in text
    # The unranked advisory is not promoted into the CVE list.
    assert text.index("CVE-2099-0002") < text.index("CVE-2099-0001")
    assert "CVE-2099-0003" not in text


def test_advisory_cvss_breaks_epss_ties_and_nvd_still_wins():
    mapping, catalog = load_mapping(), load_catalog()
    match = {"components": [], "advisories": [
        {"cve": "CVE-2099-0001", "ids": ["GHSA-low"], "summary": "lower score",
         "cwes": [], "sources": ["ghsa"], "components": ["Yamcs"], "cvss": 4.0},
        {"cve": "CVE-2099-0002", "ids": ["GHSA-high"], "summary": "higher score",
         "cwes": [], "sources": ["ghsa"], "components": ["Yamcs"], "cvss": 9.8},
    ]}
    tied = {"CVE-2099-0001": {"epss": 0.1, "percentile": 0.5},
            "CVE-2099-0002": {"epss": 0.1, "percentile": 0.5}}
    brief = build_brief(match, {}, tied, nvd={}, mapping=mapping, catalog=catalog)
    assert [row["cve"] for row in brief["rows"]] == ["CVE-2099-0002", "CVE-2099-0001"]
    assert brief["rows"][0]["cvss"] == 9.8
    nvd = {"CVE-2099-0001": {"cvss": 9.9, "severity": "CRITICAL"}}
    brief = build_brief(match, {}, tied, nvd=nvd, mapping=mapping, catalog=catalog)
    assert [row["cve"] for row in brief["rows"]] == ["CVE-2099-0001", "CVE-2099-0002"]
    assert brief["rows"][0]["cvss"] == 9.9
