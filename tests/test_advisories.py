from kevbrief.advisories import (
    compare_versions,
    dedupe_advisories,
    ghsa_range_contains,
    match_inventory,
    osv_affects,
)

OPENC3 = {
    "name": "OpenC3 COSMOS", "version": "6.6.0", "ecosystem": "RubyGems", "package": "openc3",
    "cpe": "", "role": "ground-framework", "notes": "",
}
RADIO = {
    "name": "GNU Radio", "version": "v3.10.12.0", "ecosystem": "GIT",
    "package": "github.com/gnuradio/gnuradio",
    "cpe": "cpe:2.3:a:gnuradio:gnuradio:3.10.12.0:*:*:*:*:*:*:*",
    "role": "ground-station", "notes": "",
}


def test_version_order_used_by_osv_and_ghsa_ranges():
    assert compare_versions("6.6.0", "6.10.2") < 0
    assert compare_versions("v4.1.1", "4.1.1") == 0
    assert compare_versions("3.3.5", "3.0.0-beta1") > 0
    assert compare_versions("3.7.0-rc.2", "3.7.0") < 0
    assert compare_versions("3.3.5", "0") > 0
    assert compare_versions("RELEASE.2025-06-13T11-33-47Z", "1.0.0") is None
    assert ghsa_range_contains("6.6.0", ">= 5.1.0, <= 7.2.1") is True
    assert ghsa_range_contains("7.3.0", ">= 5.1.0, <= 7.2.1") is False
    assert ghsa_range_contains("6.10.2", "< 6.10.2") is False
    assert ghsa_range_contains("6.6.0", ">= 5.12.0, < 7.3.0") is True
    assert ghsa_range_contains("3.3.5", "not a range") is None


def _osv(introduced, fixed, *, versions=None, ecosystem="Go", name="github.com/traefik/traefik/v3"):
    entry = {"package": {"ecosystem": ecosystem, "name": name},
             "ranges": [{"type": "SEMVER", "events": [{"introduced": introduced}, {"fixed": fixed}]}]}
    if versions is not None:
        entry["versions"] = versions
    return {"id": "GHSA-test", "aliases": ["CVE-2099-0001"], "affected": [entry]}


def test_git_cve_records_without_a_package_use_the_tag_list():
    vuln = {
        "id": "CVE-2099-4001",
        "aliases": [],
        "affected": [{
            "ranges": [{"type": "GIT", "repo": "https://github.com/nasa/fprime",
                        "events": [{"introduced": "a" * 40}, {"fixed": "b" * 40}]}],
            "versions": ["4.1.1", "v4.1.1"],
        }],
    }
    assert osv_affects(vuln, "GIT", "github.com/nasa/fprime", "v4.1.1")
    assert not osv_affects(vuln, "GIT", "github.com/nasa/fprime", "v9.9.9")


def test_osv_range_keeps_the_queried_version_and_drops_the_others():
    vuln = _osv("0", "3.6.24")
    assert osv_affects(vuln, "Go", "github.com/traefik/traefik/v3", "3.3.5")
    assert not osv_affects(vuln, "Go", "github.com/traefik/traefik/v3", "3.6.24")
    # A second range that starts later must not hide the one that matches, and a
    # query for a different module must not inherit this module's ranges.
    both = {"id": "GHSA-test", "affected": _osv("0", "3.6.24")["affected"] + _osv("3.7.0", "3.7.9")["affected"]}
    assert osv_affects(both, "Go", "github.com/traefik/traefik/v3", "3.3.5")
    assert not osv_affects(vuln, "Go", "github.com/traefik/traefik", "3.3.5")
    listed = _osv("9.0.0", "9.1.0", versions=["7.2.7"])
    assert osv_affects(listed, "Go", "github.com/traefik/traefik/v3", "7.2.7")


def test_match_merges_osv_and_ghsa_and_does_not_invent_a_cve():
    def osv(_body):
        return {"vulns": [{
            "id": "GHSA-vp3w-52v9-q57f",
            "aliases": ["CVE-2099-1001"],
            "summary": "command injection in the ground API",
            "database_specific": {"cwe_ids": ["CWE-78"]},
            "affected": [{"package": {"ecosystem": "RubyGems", "name": "openc3"},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "5.12.0"}, {"fixed": "7.3.0"}]}]}],
        }, {
            "id": "GHSA-no-cve-here",
            "summary": "an advisory that was never assigned a CVE",
            "affected": [{"package": {"ecosystem": "RubyGems", "name": "openc3"},
                          "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "9.0.0"}]}]}],
        }]}

    def ghsa(_eco, _pkg):
        return [{
            "ghsa_id": "GHSA-vp3w-52v9-q57f",
            "cve_id": "CVE-2099-1001",
            "summary": "command injection in the ground API",
            "cwes": [{"cwe_id": "CWE-78", "name": "OS Command Injection"}],
            "vulnerabilities": [{"package": {"ecosystem": "rubygems", "name": "openc3"},
                                 "vulnerable_version_range": ">= 5.12.0, < 7.3.0"}],
        }, {
            "ghsa_id": "GHSA-out-of-range",
            "cve_id": "CVE-2099-1999",
            "summary": "fixed before this version",
            "cwes": [{"cwe_id": "CWE-79"}],
            "vulnerabilities": [{"package": {"ecosystem": "rubygems", "name": "openc3"},
                                 "vulnerable_version_range": "< 6.0.0"}],
        }]

    def nvd(*_a, **_k):
        raise AssertionError("NVD is a fallback and must not run when OSV matched")

    result = match_inventory([OPENC3], osv=osv, ghsa=ghsa, nvd=nvd)
    by_cve = {row["cve"]: row for row in result["advisories"] if row["cve"]}
    assert set(by_cve) == {"CVE-2099-1001"}
    assert by_cve["CVE-2099-1001"]["sources"] == ["osv", "ghsa"]
    assert by_cve["CVE-2099-1001"]["cwes"] == ["CWE-78"]
    assert by_cve["CVE-2099-1001"]["components"] == ["OpenC3 COSMOS"]
    no_cve = [row for row in result["advisories"] if not row["cve"]]
    assert len(no_cve) == 1 and no_cve[0]["ids"] == ["GHSA-no-cve-here"]
    assert result["components"][0]["status"] == "matched"
    assert result["components"][0]["cve_count"] == 1


def test_nvd_fallback_runs_only_when_package_sources_are_empty():
    calls = []

    def osv(_body):
        return {"vulns": []}

    def ghsa_repo(_owner, _repo):
        return []

    def nvd(cpe, start):
        calls.append((cpe, start))
        return {"totalResults": 1, "vulnerabilities": [{"cve": {
            "id": "CVE-2099-3001",
            "descriptions": [{"lang": "en", "value": "A published GNU Radio defect."}],
            "weaknesses": [{"description": [{"lang": "en", "value": "CWE-787"}, {"lang": "en", "value": "NVD-CWE-noinfo"}]}],
            "metrics": {"cvssMetricV31": [{"cvssData": {"baseScore": 7.5, "baseSeverity": "HIGH", "version": "3.1"}}]},
        }}]}

    result = match_inventory([RADIO], osv=osv, ghsa_repo=ghsa_repo, nvd=nvd)
    assert calls and calls[0][0].startswith("cpe:2.3:a:gnuradio:gnuradio")
    row = result["advisories"][0]
    assert row["cve"] == "CVE-2099-3001" and row["sources"] == ["nvd"]
    assert row["cwes"] == ["CWE-787"] and row["cvss"] == 7.5
    assert result["components"][0]["queried"] == ["osv", "ghsa-repo", "nvd"]

    def boom(_body):
        raise TimeoutError("osv down")

    blocked = match_inventory([RADIO], osv=boom, ghsa_repo=ghsa_repo, nvd=nvd)
    assert blocked["components"][0]["status"] == "error"
    assert all(row["sources"] != ["nvd"] or row["cve"] != "CVE-2099-3001" for row in blocked["advisories"][1:])
    # The first call above already recorded one NVD hit; the error path must not add another.
    assert len(calls) == 1


def test_an_advisory_id_already_on_a_cve_is_not_listed_as_cve_less():
    rows = dedupe_advisories([
        {"cve": "CVE-2099-1001", "ids": ["GHSA-aaaa"], "cwes": ["CWE-78"], "sources": ["osv"],
         "components": ["OpenC3 COSMOS"], "summary": "one", "cvss": None},
        {"cve": "", "ids": ["GHSA-aaaa"], "cwes": [], "sources": ["ghsa"],
         "components": ["OpenC3 COSMOS"], "summary": "", "cvss": None},
        {"cve": "", "ids": ["GO-1", "GHSA-bbbb"], "cwes": [], "sources": ["osv"],
         "components": ["Traefik"], "summary": "go", "cvss": None},
        {"cve": "", "ids": ["GHSA-bbbb", "GO-1"], "cwes": [], "sources": ["ghsa"],
         "components": ["Traefik"], "summary": "", "cvss": None},
    ])
    assert len(rows) == 2
    assert rows[0]["cve"] == "CVE-2099-1001" and rows[0]["sources"] == ["osv", "ghsa"]
    assert rows[1]["cve"] == "" and rows[1]["ids"] == ["GO-1", "GHSA-bbbb"]
    assert rows[1]["sources"] == ["osv", "ghsa"]


def test_dedupe_is_by_cve_not_by_advisory_id():
    rows = dedupe_advisories([
        {"cve": "CVE-2099-1001", "ids": ["GHSA-aaaa"], "cwes": ["CWE-78"], "sources": ["osv"],
         "components": ["OpenC3 COSMOS"], "summary": "one", "cvss": None},
        {"cve": "CVE-2099-1001", "ids": ["GHSA-aaaa"], "cwes": ["CWE-94"], "sources": ["ghsa"],
         "components": ["Yamcs"], "summary": "", "cvss": 9.8},
    ])
    assert len(rows) == 1
    assert rows[0]["components"] == ["OpenC3 COSMOS", "Yamcs"]
    assert rows[0]["cwes"] == ["CWE-78", "CWE-94"]
    assert rows[0]["cvss"] == 9.8
