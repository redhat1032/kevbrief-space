"""Pinned, offline demo of the sample ground-segment brief.

``make demo`` replays examples/2026-12-02. It does not touch the network.
``python -m kevbrief.demo --refresh`` re-fetches public KEV, EPSS, and
advisory data and rewrites that snapshot. The committed files are the demo.

Nothing in this module imports Streamlit.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import subprocess
import sys
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

from . import enrich
from .advisories import match_inventory
from .brief import build_brief
from .inventory import SAMPLE_PATH, load_inventory
from .report import render_report_html, render_report_markdown

ROOT = Path(__file__).resolve().parents[1]
DEMO_DIR = ROOT / "examples" / "2026-12-02"
INPUTS = DEMO_DIR / "inputs"

INVENTORY_LABEL = (
    "the public sample inventory shipped with kevbrief-space (not an operator's network)"
)
PUBLIC_LABEL = (
    "Public vulnerability data and the sample inventory only. "
    "Not an operator's network, and not a scan."
)


def load_snapshot(directory: Optional[Path] = None) -> Tuple[Dict[str, Any], Dict[str, Any], Dict[str, Any], Dict[str, Any]]:
    """Load the pinned match, KEV entries, EPSS scores, and manifest. No network."""
    inputs = (directory or DEMO_DIR) / "inputs"
    manifest = _read_json(inputs / "manifest.json")
    advisories = _read_json(inputs / "advisories.json")
    kev_doc = _read_json(inputs / "kev.json")
    epss_doc = _read_json(inputs / "epss.json")
    match = {
        "advisories": advisories["advisories"],
        "components": advisories["components"],
    }
    return match, kev_doc["entries"], epss_doc["scores"], manifest


def replay(directory: Optional[Path] = None) -> Dict[str, Any]:
    """Rebuild the brief and the two report texts from the pinned inputs."""
    directory = directory or DEMO_DIR
    match, kev, epss, manifest = load_snapshot(directory)
    brief = build_brief(match, kev, epss)
    generated = str(manifest["generated"])
    label = str(manifest.get("inventory_label") or INVENTORY_LABEL)
    return {
        "brief": brief,
        "manifest": manifest,
        "markdown": render_report_markdown(brief, generated=generated, inventory_label=label),
        "html": render_report_html(brief, generated=generated, inventory_label=label),
    }


def write_outputs(rendered: Dict[str, Any], directory: Optional[Path] = None, *, pdf: bool = True) -> List[Path]:
    directory = directory or DEMO_DIR
    directory.mkdir(parents=True, exist_ok=True)
    md_path = directory / "kevbrief-space-patch-brief.md"
    html_path = directory / "kevbrief-space-patch-brief.html"
    previous_html = html_path.read_text(encoding="utf-8") if html_path.is_file() else None
    md_path.write_text(rendered["markdown"], encoding="utf-8")
    html_path.write_text(rendered["html"], encoding="utf-8")
    written = [md_path, html_path]
    if pdf:
        pdf_path = directory / "kevbrief-space-patch-brief.pdf"
        fresh = _write_pdf(html_path, pdf_path)
        html_changed = previous_html != rendered["html"]
        if fresh:
            written.append(pdf_path)
        elif pdf_path.is_file() and html_changed:
            # The HTML moved and this run did not print it. Drop the old PDF
            # so the folder cannot claim the previous print still matches.
            pdf_path.unlink()
        elif pdf_path.is_file():
            written.append(pdf_path)
    return written


def check(directory: Optional[Path] = None) -> List[str]:
    """Replay and report any difference from the committed Markdown and HTML."""
    directory = directory or DEMO_DIR
    rendered = replay(directory)
    problems = []
    for name, text in (("kevbrief-space-patch-brief.md", rendered["markdown"]),
                       ("kevbrief-space-patch-brief.html", rendered["html"])):
        path = directory / name
        if not path.is_file():
            problems.append(f"missing {path}")
            continue
        current = path.read_text(encoding="utf-8")
        if current != text:
            problems.append(f"{name} does not match a replay of the pinned inputs")
    return problems


def capture(directory: Optional[Path] = None) -> Dict[str, Any]:
    """Fetch public KEV, EPSS, and advisory data and write a new snapshot.

    This is the only path that uses the network. ``make demo`` does not call it.
    """
    directory = directory or DEMO_DIR
    inputs = directory / "inputs"
    inputs.mkdir(parents=True, exist_ok=True)
    fetched = datetime.now(timezone.utc).replace(microsecond=0).isoformat().replace("+00:00", "Z")
    generated = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")

    components, parse_errors = load_inventory(str(SAMPLE_PATH))
    if parse_errors:
        raise SystemExit("sample inventory failed to parse: " + "; ".join(parse_errors))
    match = match_inventory(components)
    # One download. The hash, catalog version, and parsed entries all come from these bytes.
    raw_kev = _download_kev()
    payload, kev, kev_sha256 = parse_kev_download(raw_kev)
    if not kev:
        raise SystemExit("KEV catalog was empty")
    cves = [advisory["cve"] for advisory in match.get("advisories") or [] if advisory.get("cve")]
    epss, epss_error = enrich.fetch_epss(cves)
    if epss_error:
        raise SystemExit(f"EPSS failed: {epss_error}")
    manifest = {
        "fetched": fetched,
        "generated": generated,
        "inventory": "data/sample_inventory.yaml",
        "inventory_label": INVENTORY_LABEL,
        "public_label": PUBLIC_LABEL,
        "kev_source": enrich.KEV_URL,
        "kev_catalog_version": payload.get("catalogVersion"),
        "kev_date_released": payload.get("dateReleased"),
        "kev_count": payload.get("count"),
        "kev_sha256": kev_sha256,
        "epss_source": enrich.EPSS_URL,
        "advisory_sources": "OSV.dev and the GitHub Advisory Database, version-filtered; NVD CPE only when those returned nothing",
        "cve_count": len(cves),
        "kev_intersection": sorted(set(cves) & set(kev)),
    }
    _write_json(inputs / "manifest.json", manifest)
    _write_json(inputs / "advisories.json", {
        "note": PUBLIC_LABEL,
        "advisories": match.get("advisories") or [],
        "components": match.get("components") or [],
    })
    _write_json(inputs / "epss.json", {
        "source": enrich.EPSS_URL,
        "fetched": fetched,
        "scores": epss,
    })
    _write_json(inputs / "kev.json", {
        "source": enrich.KEV_URL,
        "catalogVersion": payload.get("catalogVersion"),
        "dateReleased": payload.get("dateReleased"),
        "count": payload.get("count"),
        "sha256": manifest["kev_sha256"],
        "note": "Parsed fields used by the ranker, for every CVE in the catalog downloaded at fetched.",
        "entries": kev,
    })
    rendered = replay(directory)
    write_outputs(rendered, directory, pdf=True)
    _write_readme(directory, manifest, pdf=(directory / "kevbrief-space-patch-brief.pdf").is_file())
    return manifest


def _download_kev() -> bytes:
    import requests
    response = requests.get(enrich.KEV_URL, timeout=30, headers={"User-Agent": "kevbrief-space demo"})
    response.raise_for_status()
    return response.content


def parse_kev_download(raw: bytes) -> Tuple[Dict[str, Any], Dict[str, Any], str]:
    """Parse and hash one catalog body. The entries are whatever these bytes say."""
    payload = json.loads(raw)
    if not isinstance(payload, dict):
        raise ValueError("KEV catalog was not a JSON object")
    return payload, enrich.parse_kev(payload), hashlib.sha256(raw).hexdigest()


def _write_readme(directory: Path, manifest: Dict[str, Any], *, pdf: bool) -> None:
    text = "\n".join([
        "# Pinned sample run, " + manifest["fetched"][:10],
        "",
        manifest["public_label"],
        "",
        "Inputs in `inputs/` are the KEV catalog, FIRST EPSS scores, and version-filtered",
        "advisories fetched for `data/sample_inventory.yaml` at the time above.",
        "Nothing in this folder was typed in as a CVE. `make demo` rebuilds the brief",
        "from these files and does not use the network.",
        "",
        f"- KEV catalog {manifest.get('kev_catalog_version')} "
        f"({manifest.get('kev_count')} entries, released {manifest.get('kev_date_released')})",
        f"- KEV sha256 `{manifest.get('kev_sha256')}`",
        f"- CVEs matched: {manifest.get('cve_count')}",
        f"- Of those, in KEV: {len(manifest.get('kev_intersection') or [])}",
        "",
        "The Markdown and HTML briefs are the replay. "
        + ("The PDF is a print of that HTML." if pdf else "No PDF was produced for this snapshot."),
        "",
    ])
    (directory / "README.md").write_text(text, encoding="utf-8")


def _write_pdf(html_path: Path, pdf_path: Path) -> bool:
    chrome = shutil.which("google-chrome") or shutil.which("google-chrome-stable") or shutil.which("chromium")
    if not chrome:
        print("pdf skipped: no Chrome or Chromium on PATH", file=sys.stderr)
        return False
    # Headless Chrome writes the PDF and then often sits on the DevTools port.
    # A finished file is success even if the process has to be killed.
    proc = subprocess.Popen(
        [chrome, "--headless", "--disable-gpu", "--no-sandbox", "--no-pdf-header-footer",
         f"--print-to-pdf={pdf_path}", html_path.resolve().as_uri()],
        stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
    )
    try:
        proc.wait(timeout=25)
    except subprocess.TimeoutExpired:
        proc.kill()
        proc.wait(timeout=5)
    header = pdf_path.read_bytes()[:5] if pdf_path.is_file() else b""
    return header == b"%PDF-" and pdf_path.stat().st_size > 1000


def _read_json(path: Path) -> Dict[str, Any]:
    with path.open(encoding="utf-8") as handle:
        data = json.load(handle)
    if not isinstance(data, dict):
        raise ValueError(f"{path} is not a JSON object")
    return data


def _write_json(path: Path, payload: Dict[str, Any]) -> None:
    path.write_text(json.dumps(payload, indent=2, sort_keys=True) + "\n", encoding="utf-8")


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(prog="python -m kevbrief.demo",
                                    description="Replay or refresh the pinned public sample brief.")
    parser.add_argument("--refresh", action="store_true",
                        help="re-fetch public data and rewrite examples/2026-12-02")
    parser.add_argument("--check", action="store_true",
                        help="replay offline and exit 1 if Markdown or HTML drifted")
    args = parser.parse_args(argv)
    if args.refresh:
        manifest = capture()
        print(f"refreshed {DEMO_DIR} at {manifest['fetched']}", file=sys.stderr)
        return 0
    if not (INPUTS / "manifest.json").is_file():
        print("no pinned snapshot; run python -m kevbrief.demo --refresh once", file=sys.stderr)
        return 1
    if args.check:
        problems = check()
        if problems:
            print("\n".join(problems), file=sys.stderr)
            return 1
        print("pinned demo matches the replay", file=sys.stderr)
        return 0
    rendered = replay()
    written = write_outputs(rendered, pdf=True)
    print("\n".join(str(path.relative_to(ROOT)) for path in written))
    rows = rendered["brief"]["rows"][:10]
    for index, row in enumerate(rows, 1):
        print(f"{index:>2}. {row['cve']}  score={row.get('score')}  {row.get('mentioned_by')}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
