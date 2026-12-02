from kevbrief.report import PUBLIC_BANNER, render_report_html, render_report_markdown

BRIEF = {
    "sparta_version": "v4.0.1",
    "mapping_version": "v0",
    "components": [{"name": "OpenC3 COSMOS"}, {"name": "Redis"}],
    "rows": [{
        "cve": "CVE-2099-0001",
        "mentioned_by": "OpenC3 COSMOS",
        "in_kev": False,
        "epss": 0.006,
        "cvss": 10.0,
        "score": 100.6,
        "command_path": True,
        "internet_facing": False,
        "summary": "Unauthenticated remote code execution",
        "rank_reason": "Not in CISA KEV. On the command path (+40). CVSS 10.0 is critical (+25). "
                       "Unauthenticated (+20), advisory summary. Remote code execution (+15), CWE-95. Score 100.6.",
        "sparta": {
            "techniques": [{"id": "EX-0009", "name": "Exploit Code Flaws", "url": "https://sparta.aerospace.org/technique/EX-0009/"}],
            "countermeasures": [{"id": "CM0010", "name": "Update Software", "url": "https://sparta.aerospace.org/countermeasures/CM0010"}],
            "spd5": ["4(b)(i)", "4(b)(iv)"],
        },
    }],
}


def test_markdown_brief_is_the_top_10_with_the_reason_and_sparta():
    text = render_report_markdown(BRIEF, generated="2026-12-02 23:00 UTC",
                                  inventory_label="the public sample inventory")
    assert PUBLIC_BANNER.split(".")[0] in text
    assert "the public sample inventory" in text
    assert "CVE-2099-0001" in text
    assert "On the command path (+40)" in text
    assert "EX-0009 Exploit Code Flaws" in text
    assert "CM0010 Update Software" in text
    assert "4(b)(i)" in text
    assert "not an official crosswalk" in text
    assert text.count("CVE-2099-0001") >= 2  # table and the detail section


def test_html_brief_is_two_pages_and_escapes_values():
    poisoned = dict(BRIEF)
    poisoned["rows"] = [dict(BRIEF["rows"][0], mentioned_by="<img src=x onerror=alert(1)>")]
    html = render_report_html(poisoned, generated="2026-12-02 23:00 UTC",
                              inventory_label="the public sample inventory")
    assert html.count('class="page"') == 2
    assert "@page" in html and "page-break-after" in html
    assert "<img" not in html and "&lt;img" in html
    assert "EX-0009" in html and "CM0010" in html
    assert "public vulnerability data" in html
