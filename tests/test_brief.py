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


def test_kev_still_beats_a_command_path_unauthenticated_rce():
    mapping, catalog = load_mapping(), load_catalog()
    match = _exposure_match()
    # The internal bug is in KEV. The command-path RCE is not.
    kev = {"CVE-2099-0002": {"date_added": "2026-10-01", "due_date": "2026-10-22", "vendor": "Redis",
                             "product": "Redis", "name": "internal", "ransomware": "Unknown",
                             "required_action": "Apply updates"}}
    epss = {"CVE-2099-0001": {"epss": 0.006, "percentile": 0.4},
            "CVE-2099-0002": {"epss": 0.01, "percentile": 0.5}}
    brief = build_brief(match, kev, epss, mapping=mapping, catalog=catalog)
    assert [row["cve"] for row in brief["rows"]] == ["CVE-2099-0002", "CVE-2099-0001"]
    assert "In CISA KEV" in brief["rows"][0]["rank_reason"]


def test_command_path_critical_unauth_rce_beats_high_epss_on_an_internal_component():
    """The week-1 sample put COSMOS CVE-2025-68271 at rank 28 because EPSS was 0.6%."""
    mapping, catalog = load_mapping(), load_catalog()
    match = _exposure_match()
    epss = {"CVE-2099-0001": {"epss": 0.006, "percentile": 0.4},
            "CVE-2099-0002": {"epss": 0.832, "percentile": 0.99}}
    brief = build_brief(match, {}, epss, mapping=mapping, catalog=catalog)
    assert [row["cve"] for row in brief["rows"]] == ["CVE-2099-0001", "CVE-2099-0002"]
    top = brief["rows"][0]
    assert top["command_path"] is True and top["score"] > brief["rows"][1]["score"]
    assert "On the command path (+40)" in top["rank_reason"]
    assert "Unauthenticated (+20)" in top["rank_reason"]
    assert "Remote code execution (+15)" in top["rank_reason"]
    assert "CVSS 10.0 is critical (+25)" in top["rank_reason"]
    assert "No exposure flag" in brief["rows"][1]["rank_reason"]


def test_authenticated_is_not_unauthenticated_and_the_word_does_not_leak():
    from kevbrief.rank import score_row
    row = {"epss": 0.01, "cvss": 9.8, "cwes": ["CWE-94"],
           "summary": "Authenticated remote code execution via the admin API", "in_kev": False}
    result = score_row(row, {"command_path": True, "internet_facing": False})
    assert "Unauthenticated" not in result["reason"]
    assert "Remote code execution (+15)" in result["reason"]
    # Privileges required none still counts, even when the summary says authenticated.
    row["cvss_vector"] = "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
    result = score_row(row, {"command_path": True, "internet_facing": False})
    assert "CVSS privileges required none" in result["reason"]


def _exposure_match():
    return {
        "components": [
            {"name": "OpenC3 COSMOS", "command_path": "true", "internet_facing": "false"},
            {"name": "Redis", "command_path": "false", "internet_facing": "false"},
        ],
        "advisories": [
            {"cve": "CVE-2099-0001", "ids": ["GHSA-cmd"], "cvss": 10.0, "cvss_vector": "",
             "summary": "Unauthenticated remote code execution in the command API",
             "cwes": ["CWE-95"], "sources": ["ghsa"], "components": ["OpenC3 COSMOS"]},
            {"cve": "CVE-2099-0002", "ids": ["GHSA-int"], "cvss": None, "cvss_vector": "",
             "summary": "Lua use-after-free may lead to remote code execution",
             "cwes": ["CWE-416"], "sources": ["osv"], "components": ["Redis"]},
        ],
    }
