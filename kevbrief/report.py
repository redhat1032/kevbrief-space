"""Two-page ground-segment patch brief.

Markdown is the readable copy. The HTML file is print-ready: page one is the
summary and the top 10, page two is the reason and the SPARTA mapping for
each of those ten. Both say they were built from public data.

Nothing in this module imports Streamlit.
"""

from __future__ import annotations

from typing import Any, Dict, List

from .display import DASH, esc, fmt_cvss, fmt_epss
from .rank import (
    BOTH_EXPOSURE_POINTS,
    COMMAND_PATH_POINTS,
    CRITICAL_CVSS,
    CRITICAL_POINTS,
    INTERNET_FACING_POINTS,
    RCE_POINTS,
    UNAUTHENTICATED_POINTS,
)

TOP_N = 10

PUBLIC_BANNER = (
    "Built only from public vulnerability data (OSV.dev, GitHub Security Advisories, "
    "NVD, CISA KEV, FIRST EPSS) and the kevbrief-space v0 SPARTA crosswalk. "
    "Not an operator assessment, and not a scan of a real ground segment."
)


def render_report_markdown(brief: Dict[str, Any], *, generated: str, inventory_label: str) -> str:
    rows = list(brief.get("rows") or [])[:TOP_N]
    lines = [
        "# kevbrief-space ground-segment patch brief",
        "",
        PUBLIC_BANNER,
        "",
        f"Inventory: {inventory_label}.",
        "",
        f"Generated {generated}. SPARTA {brief.get('sparta_version') or 'unknown'}. "
        f"CWE crosswalk {brief.get('mapping_version') or 'v0'}.",
        "",
        "## Executive summary",
        "",
        _summary(brief, rows),
        "",
        "## How a row earned its place",
        "",
        _method(),
        "",
        f"## Top {len(rows)} to patch first",
        "",
    ]
    if not rows:
        lines.append("No CVE matched this inventory.")
    else:
        lines += [
            "| # | CVE | In the inventory | KEV | EPSS | CVSS | Score | Why |",
            "|---|---|---|---|---|---|---|---|",
        ]
        for index, row in enumerate(rows, 1):
            why = _cell(row.get("rank_reason") or "")
            lines.append(
                "| " + " | ".join([
                    str(index),
                    row["cve"],
                    _cell(row.get("mentioned_by") or ""),
                    "yes" if row.get("in_kev") else "no",
                    fmt_epss(row.get("epss")),
                    fmt_cvss(row.get("cvss")),
                    f"{row.get('score', 0):.1f}",
                    why,
                ]) + " |"
            )
        lines += ["", "## Each of those, with the SPARTA v0 crosswalk", ""]
        for index, row in enumerate(rows, 1):
            lines += _item_markdown(index, row)
    lines += [
        "",
        "---",
        "",
        PUBLIC_BANNER + " The crosswalk is not an Aerospace Corporation product. "
        "A blank SPARTA line means the CWE is not in the v0 file.",
        "",
    ]
    return "\n".join(lines)


def render_report_html(brief: Dict[str, Any], *, generated: str, inventory_label: str) -> str:
    """Print-ready HTML. Page one is the summary and the table. Page two is the ten items."""
    rows = list(brief.get("rows") or [])[:TOP_N]
    table_rows = []
    for index, row in enumerate(rows, 1):
        table_rows.append(
            "<tr>"
            f"<td>{index}</td>"
            f"<td>{esc(row['cve'])}</td>"
            f"<td>{esc(row.get('mentioned_by') or '')}</td>"
            f"<td>{'yes' if row.get('in_kev') else 'no'}</td>"
            f"<td>{esc(fmt_epss(row.get('epss')))}</td>"
            f"<td>{esc(fmt_cvss(row.get('cvss')))}</td>"
            f"<td>{row.get('score', 0):.1f}</td>"
            "</tr>"
        )
    details = []
    for index, row in enumerate(rows, 1):
        sparta = row.get("sparta") or {}
        techniques = _html_ids(sparta.get("techniques") or [])
        countermeasures = _html_ids(sparta.get("countermeasures") or [])
        spd5 = ", ".join(sparta.get("spd5") or []) or DASH
        flags = _flags(row)
        details.append(
            f'<article><h3>{index}. {esc(row["cve"])}</h3>'
            f"<p><strong>{esc(row.get('mentioned_by') or DASH)}</strong> · {esc(flags)}</p>"
            f"<p>{esc(row.get('rank_reason') or '')}</p>"
            f"<p>SPARTA techniques: {techniques}</p>"
            f"<p>Countermeasures: {countermeasures}</p>"
            f"<p>SPD-5 (kevbrief-space reading): {esc(spd5)}</p></article>"
        )
    empty = "<p>No CVE matched this inventory.</p>" if not rows else ""
    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<title>kevbrief-space ground-segment patch brief</title>
<style>
@page {{ size: letter; margin: 0.55in; }}
* {{ box-sizing: border-box; }}
html, body {{ margin: 0; padding: 0; color: #142033; background: #fff;
  font: 10.5pt/1.35 Georgia, "Iowan Old Style", "Palatino Linotype", Palatino, serif; }}
.page {{ page-break-after: always; }}
.page:last-child {{ page-break-after: auto; }}
h1 {{ font-size: 16.5pt; line-height: 1.2; margin: 0 0 6px; letter-spacing: -0.01em; }}
h2 {{ font-size: 12pt; margin: 14px 0 6px; }}
h3 {{ font-size: 10.5pt; margin: 0 0 2px; }}
p {{ margin: 0 0 6px; }}
.banner {{ font-size: 9pt; color: #3d4d63; border-left: 3px solid #1f6f8b; padding-left: 8px; }}
.meta {{ font-size: 9pt; color: #3d4d63; margin-top: 6px; }}
table {{ width: 100%; border-collapse: collapse; font-size: 8pt; line-height: 1.25; }}
th, td {{ text-align: left; vertical-align: top; border-bottom: 1px solid #d5dde6; padding: 3px 4px; }}
th {{ font-size: 7.5pt; letter-spacing: 0.04em; text-transform: uppercase; color: #3d4d63; }}
.grid {{ columns: 2; column-gap: 16px; }}
article {{ break-inside: avoid; margin: 0 0 8px; }}
article p {{ font-size: 8.5pt; margin: 0 0 2px; }}
footer {{ margin-top: 10px; font-size: 8pt; color: #3d4d63; }}
</style>
</head>
<body>
<section class="page">
<h1>Ground-segment patch brief</h1>
<p class="banner">{esc(PUBLIC_BANNER)}</p>
<p class="meta">Inventory: {esc(inventory_label)}.<br>
Generated {esc(generated)}. SPARTA {esc(brief.get('sparta_version') or 'unknown')}. CWE crosswalk {esc(brief.get('mapping_version') or 'v0')}.</p>
<h2>Executive summary</h2>
<p>{esc(_summary(brief, rows))}</p>
<h2>How a row earned its place</h2>
<p>{esc(_method())}</p>
<h2>Top {len(rows)} to patch first</h2>
{empty or '<table><thead><tr><th>#</th><th>CVE</th><th>In the inventory</th><th>KEV</th><th>EPSS</th><th>CVSS</th><th>Score</th></tr></thead><tbody>' + ''.join(table_rows) + '</tbody></table>'}
<p class="meta">The reason for each rank, and the SPARTA technique and countermeasure, are on the next page.</p>
</section>
<section class="page">
<h2>Each of those, with the SPARTA v0 crosswalk</h2>
<div class="grid">{''.join(details) or '<p>No CVE matched this inventory.</p>'}</div>
<footer>{esc(PUBLIC_BANNER)} The crosswalk is not an Aerospace Corporation product. A blank SPARTA line means the CWE is not in the v0 file.</footer>
</section>
</body>
</html>
"""


def _summary(brief: Dict[str, Any], rows: List[Dict[str, Any]]) -> str:
    components = brief.get("components") or []
    all_rows = brief.get("rows") or []
    kev = sum(1 for row in all_rows if row.get("in_kev"))
    lead = (
        f"{len(components)} components in the inventory, {len(all_rows)} matched CVEs, "
        f"{kev} in CISA KEV."
    )
    if not rows:
        return lead + " Nothing in this inventory matched a public CVE."
    first = rows[0]
    where = first.get("mentioned_by") or "the inventory"
    if first.get("in_kev"):
        why = "it is in CISA KEV, which sorts above every score"
    elif first.get("command_path") and _looks_like_critical_unauth_rce(first):
        why = "it is a critical unauthenticated remote code execution on the command path, which outranks EPSS alone"
    else:
        why = "that is where the score put it"
    return f"{lead} Patch {first['cve']} on {where} first: {why}."


def _looks_like_critical_unauth_rce(row: Dict[str, Any]) -> bool:
    text = row.get("rank_reason") or ""
    return "critical" in text and "Unauthenticated" in text and "Remote code execution" in text


def _method() -> str:
    return (
        f"CISA KEV comes first: known ransomware use, then the newest addition. "
        f"Every other CVE is ordered by score = EPSS × 100 + exposure + severity. "
        f"Exposure is +{COMMAND_PATH_POINTS} on the command path, +{INTERNET_FACING_POINTS} if internet-facing, "
        f"and +{BOTH_EXPOSURE_POINTS} if both. Severity is added only on an exposed component: "
        f"+{CRITICAL_POINTS} when CVSS is {CRITICAL_CVSS:.0f} or higher, +{UNAUTHENTICATED_POINTS} if unauthenticated, "
        f"+{RCE_POINTS} for remote code execution or command injection. "
        f"The flags are declared in the inventory. The tool does not discover them. "
        f"A KEV entry stays above this score."
    )


def _item_markdown(index: int, row: Dict[str, Any]) -> List[str]:
    sparta = row.get("sparta") or {}
    techniques = _md_ids(sparta.get("techniques") or [])
    countermeasures = _md_ids(sparta.get("countermeasures") or [])
    spd5 = ", ".join(sparta.get("spd5") or []) or DASH
    summary = (row.get("summary") or "").strip()
    lines = [
        f"### {index}. {row['cve']}",
        "",
        f"- Inventory: {row.get('mentioned_by') or DASH} ({_flags(row)})",
        f"- Why: {row.get('rank_reason') or DASH}",
    ]
    if summary:
        lines.append(f"- Advisory: {summary}")
    lines += [
        f"- SPARTA techniques: {techniques}",
        f"- Countermeasures: {countermeasures}",
        f"- SPD-5, as read by kevbrief-space, not an official crosswalk: {spd5}",
        "",
    ]
    return lines


def _flags(row: Dict[str, Any]) -> str:
    command = bool(row.get("command_path"))
    internet = bool(row.get("internet_facing"))
    if command and internet:
        return "command path and internet-facing"
    if command:
        return "command path"
    if internet:
        return "internet-facing"
    return "not flagged as exposed"


def _md_ids(items: List[Dict[str, Any]]) -> str:
    if not items:
        return DASH
    parts = []
    for item in items:
        name = item.get("name") or ""
        label = item["id"] + (f" {name}" if name else "")
        parts.append(label)
    return "; ".join(parts)


def _html_ids(items: List[Dict[str, Any]]) -> str:
    if not items:
        return esc(DASH)
    return "; ".join(esc((item.get("id") or "") + ((" " + item["name"]) if item.get("name") else "")) for item in items)


def _cell(value: str) -> str:
    return str(value).replace("|", "/").replace("\n", " ")
