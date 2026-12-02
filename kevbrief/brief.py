"""Build a ground-segment patch brief from an inventory match.

CISA KEV still sorts first. After that, rank.score_row applies the exposure
flags declared on the inventory. SPARTA techniques come from the v0 CWE
crosswalk. Advisories with no CVE id are listed separately and are not given
a placeholder CVE.

Nothing in this module imports Streamlit.
"""

from __future__ import annotations

import argparse
import json
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence

from . import enrich
from .advisories import match_inventory
from .display import DASH, fmt_cvss, fmt_epss
from .inventory import SAMPLE_PATH, load_inventory
from .rank import apply_rank
from .report import render_report_html, render_report_markdown
from .sparta import apply_mapping, load_catalog, load_mapping


def build_brief(
    match: Dict[str, Any],
    kev: Dict[str, Dict[str, Any]],
    epss: Dict[str, Dict[str, float]],
    nvd: Optional[Dict[str, Dict[str, Any]]] = None,
    mapping: Optional[Dict[str, Any]] = None,
    catalog: Optional[Dict[str, Any]] = None,
) -> Dict[str, Any]:
    mapping = mapping if mapping is not None else load_mapping()
    catalog = catalog if catalog is not None else load_catalog()
    by_cve: Dict[str, Dict[str, Any]] = {}
    items: List[Dict[str, Any]] = []
    without_cve: List[Dict[str, Any]] = []
    for advisory in match.get("advisories") or []:
        cve = (advisory.get("cve") or "").upper()
        if not cve:
            without_cve.append(advisory)
            continue
        by_cve[cve] = advisory
        items.append({"cves": [cve], "sources": list(advisory.get("components") or [])})
    # GHSA records often carry a numeric CVSS when NVD does not. The ranker
    # reads CVSS from this dict, so the score has to be there before the sort.
    scores: Dict[str, Dict[str, Any]] = {cve: dict(info) for cve, info in (nvd or {}).items()}
    for cve, advisory in by_cve.items():
        if (scores.get(cve) or {}).get("cvss") is None and advisory.get("cvss") is not None:
            slot = dict(scores.get(cve) or {})
            slot["cvss"] = advisory["cvss"]
            scores[cve] = slot
    rows = enrich.build_patch_table(items, kev, epss, scores)
    for row in rows:
        advisory = by_cve.get(row["cve"]) or {}
        if row.get("cvss") is None and advisory.get("cvss") is not None:
            row["cvss"] = advisory["cvss"]
        row["cvss_vector"] = advisory.get("cvss_vector") or ""
        row["components"] = list(advisory.get("components") or [])
        row["advisory_ids"] = list(advisory.get("ids") or [])
        row["cwes"] = list(advisory.get("cwes") or [])
        row["match_sources"] = list(advisory.get("sources") or [])
        row["summary"] = advisory.get("summary") or ""
        row["sparta"] = apply_mapping(row["cwes"], mapping, catalog)
        # The patch table's "mentioned by" column is the inventory, not a news feed.
        row["mentioned_by"] = ", ".join(row["components"])
    rows = apply_rank(rows, match.get("components") or [])
    return {
        "rows": rows,
        "without_cve": without_cve,
        "components": list(match.get("components") or []),
        "mapping_version": str(mapping.get("version") or "v0"),
        "sparta_version": str(catalog.get("sparta_version") or ""),
    }


def render_text(brief: Dict[str, Any], *, kev_error: str = "", epss_error: str = "",
                parse_errors: Optional[Sequence[str]] = None) -> str:
    rows = brief.get("rows") or []
    components = brief.get("components") or []
    kev_rows = [row for row in rows if row.get("in_kev")]
    lines = [
        "kevbrief-space inventory brief",
        f"SPARTA {brief.get('sparta_version') or 'unknown'} · CWE crosswalk {brief.get('mapping_version') or 'v0'}",
        f"components: {len(components)} · CVEs: {len(rows)} · in KEV: {len(kev_rows)} · "
        f"advisories without a CVE id: {len(brief.get('without_cve') or [])}",
    ]
    if parse_errors:
        lines.append("inventory warnings: " + "; ".join(parse_errors))
    if kev_error:
        lines.append("KEV: " + kev_error)
    if epss_error:
        lines.append("EPSS: " + epss_error)
    lines += ["", "Components"]
    for component in components:
        err = "; ".join(component.get("errors") or [])
        lines.append(
            f"- {component.get('name')} {component.get('version')} "
            f"[{component.get('role') or 'unspecified'}] {component.get('status')} "
            f"via {','.join(component.get('queried') or []) or 'nothing'} "
            f"· {component.get('cve_count', 0)} CVEs"
            + (f" · {err}" if err else "")
        )
    lines += ["", "Patch these first"]
    if not rows:
        lines.append("No CVE matched this inventory.")
    for index, row in enumerate(rows, 1):
        sparta = row.get("sparta") or {}
        techniques = ", ".join(item["id"] for item in sparta.get("techniques") or []) or DASH
        cwes = ", ".join(row.get("cwes") or []) or DASH
        lines.append(
            f"{index:>3}. {row['cve']}  KEV={'yes' if row.get('in_kev') else 'no'}  "
            f"EPSS={fmt_epss(row.get('epss'))}  CVSS={fmt_cvss(row.get('cvss'))}  "
            f"score={row.get('score', 0):.1f}  CWE={cwes}"
        )
        lines.append(f"     inventory: {row.get('mentioned_by') or DASH}")
        lines.append(f"     why: {row.get('rank_reason') or DASH}")
        lines.append(f"     sources: {', '.join(row.get('match_sources') or []) or DASH}  "
                     f"advisories: {', '.join(row.get('advisory_ids') or []) or DASH}")
        lines.append(f"     SPARTA {sparta.get('version', 'v0')}: {techniques}")
        if row.get("summary"):
            lines.append(f"     {row['summary']}")
    without = brief.get("without_cve") or []
    if without:
        lines += ["", "Advisories with no CVE id (not KEV/EPSS ranked, and not given an invented CVE)"]
        for advisory in without:
            lines.append(
                f"- {', '.join(advisory.get('ids') or [])}  "
                f"{', '.join(advisory.get('components') or [])}  "
                f"{advisory.get('summary') or ''}".rstrip()
            )
    lines += ["", "CISA KEV sorts first. After that the score is EPSS plus exposure flags "
              "plus a severity boost on internet-facing or command-path components.",
              "The SPARTA column is the v0 crosswalk, not an Aerospace Corporation mapping."]
    return "\n".join(lines) + "\n"


def run(inventory_path: str, *, with_kev: bool = True, with_epss: bool = True) -> Dict[str, Any]:
    components, parse_errors = load_inventory(inventory_path)
    match = match_inventory(components) if components else {"advisories": [], "components": []}
    kev: Dict[str, Dict[str, Any]] = {}
    kev_error = ""
    if with_kev:
        kev, err = enrich.load_kev()
        kev_error = err or ""
    epss: Dict[str, Dict[str, float]] = {}
    epss_error = ""
    cves = [advisory["cve"] for advisory in match.get("advisories") or [] if advisory.get("cve")]
    if with_epss and cves:
        epss, err = enrich.fetch_epss(cves)
        epss_error = err or ""
    brief = build_brief(match, kev, epss)
    brief["parse_errors"] = list(parse_errors)
    brief["kev_error"] = kev_error
    brief["epss_error"] = epss_error
    brief["inventory_path"] = inventory_path
    return brief


def main(argv: Optional[Sequence[str]] = None) -> int:
    parser = argparse.ArgumentParser(
        prog="python -m kevbrief.brief",
        description="Match a ground-segment inventory to public advisories and rank the CVEs.",
    )
    parser.add_argument("inventory", nargs="?", default=str(SAMPLE_PATH),
                        help="YAML or CSV inventory (default: the public sample)")
    parser.add_argument("--no-kev", action="store_true", help="skip the CISA KEV catalog")
    parser.add_argument("--no-epss", action="store_true", help="skip FIRST EPSS")
    parser.add_argument("--json", action="store_true", help="print the brief as JSON")
    parser.add_argument("--report", metavar="DIR",
                        help="write the two-page patch brief as Markdown and print-ready HTML into DIR")
    args = parser.parse_args(list(argv) if argv is not None else None)
    try:
        brief = run(args.inventory, with_kev=not args.no_kev, with_epss=not args.no_epss)
    except Exception as exc:
        print(f"error: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1
    if args.report:
        written = write_report(brief, args.report, inventory_path=args.inventory)
        print("\n".join(written), file=sys.stderr)
    if args.json:
        print(json.dumps(brief, indent=2, default=str))
    else:
        print(render_text(brief, kev_error=brief.get("kev_error") or "",
                          epss_error=brief.get("epss_error") or "",
                          parse_errors=brief.get("parse_errors") or []), end="")
    return 0


def write_report(brief: Dict[str, Any], directory: str, *, inventory_path: str = "",
                 generated: str = "") -> List[str]:
    """Write the two-page Markdown brief and the print-ready HTML next to it."""
    out = Path(directory)
    out.mkdir(parents=True, exist_ok=True)
    generated = generated or datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    try:
        sample = Path(inventory_path).resolve() == SAMPLE_PATH.resolve()
    except OSError:
        sample = False
    if sample:
        label = "the public sample inventory shipped with kevbrief-space (not an operator's network)"
    elif inventory_path:
        label = inventory_path
    else:
        label = "the loaded inventory"
    markdown = render_report_markdown(brief, generated=generated, inventory_label=label)
    html = render_report_html(brief, generated=generated, inventory_label=label)
    md_path = out / "kevbrief-space-patch-brief.md"
    html_path = out / "kevbrief-space-patch-brief.html"
    md_path.write_text(markdown, encoding="utf-8")
    html_path.write_text(html, encoding="utf-8")
    return [str(md_path), str(html_path)]


if __name__ == "__main__":
    raise SystemExit(main())
