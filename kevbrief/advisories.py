"""Match an inventory to public package and product advisories.

Order, per component:

1. OSV.dev, queried by ecosystem, package, and version. OSV is the primary
   source because NVD no longer attaches a CPE to many CVEs, so a CPE search
   misses them.
2. GitHub Security Advisories for the same package (or the GitHub repository,
   when the ecosystem is GIT). A GHSA row counts only when its published
   version range includes the inventory version. Ranges we cannot parse are
   skipped, not guessed.
3. NVD CPE search, only when the component has a CPE and steps 1 and 2
   succeeded and returned nothing.

OSV's query is already version-scoped. The response still lists every affected
range, including ranges for other versions, so each vulnerability is checked
again against the requested version. That drops a row the query should not
have returned. When the range is a git commit interval and there is no
enumerated version list, the versioned query result is kept.

Advisories that have no CVE id are returned as themselves. A CVE id is never
invented from a GHSA or OSV id. KEV and EPSS ranking is applied later, and
only to real CVE ids.

Nothing in this module imports Streamlit.
"""

from __future__ import annotations

import re
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

import requests

from .enrich import parse_nvd
from .feeds import USER_AGENT
from .sparta import normalize_cwe

OSV_URL = "https://api.osv.dev/v1/query"
GHSA_URL = "https://api.github.com/advisories"
NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"

# OSV ecosystem name → GitHub Advisory Database ecosystem query value.
GHSA_ECOSYSTEM = {
    "PyPI": "pip",
    "RubyGems": "rubygems",
    "Maven": "maven",
    "Go": "go",
    "npm": "npm",
    "crates.io": "rust",
    "Packagist": "composer",
    "NuGet": "nuget",
}

_HEADERS = {"User-Agent": USER_AGENT, "Accept": "application/vnd.github+json"}
_CVE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.IGNORECASE)
_COMMIT = re.compile(r"^[0-9a-fA-F]{7,40}$")
_GHSA_CLAUSE = re.compile(r"^(>=|<=|>|<|=)\s*(\S+)$")
_GIT_PKG = re.compile(r"^github\.com/([^/\s]+)/([^/\s]+)$")


OsvQuery = Callable[[Dict[str, Any]], Dict[str, Any]]
GhsaQuery = Callable[[str, str], List[Dict[str, Any]]]
GhsaRepoQuery = Callable[[str, str], List[Dict[str, Any]]]
NvdQuery = Callable[[str, int], Dict[str, Any]]


def match_inventory(
    components: Sequence[Dict[str, str]],
    *,
    osv: Optional[OsvQuery] = None,
    ghsa: Optional[GhsaQuery] = None,
    ghsa_repo: Optional[GhsaRepoQuery] = None,
    nvd: Optional[NvdQuery] = None,
    nvd_pages: int = 2,
) -> Dict[str, Any]:
    """Match each component. Network calls go through the injected query functions."""
    osv = osv or query_osv
    ghsa = ghsa or query_ghsa
    ghsa_repo = ghsa_repo or query_ghsa_repo
    nvd = nvd or query_nvd
    found: List[Dict[str, Any]] = []
    reports: List[Dict[str, Any]] = []
    for component in components:
        rows, report = _match_one(component, osv, ghsa, ghsa_repo, nvd, nvd_pages)
        found.extend(rows)
        reports.append(report)
    return {"advisories": dedupe_advisories(found), "components": reports}


def _match_one(component, osv, ghsa, ghsa_repo, nvd, nvd_pages) -> Tuple[List[Dict[str, Any]], Dict[str, Any]]:
    name = component.get("name", "")
    version = component.get("version", "")
    ecosystem = component.get("ecosystem", "")
    package = component.get("package", "")
    cpe = component.get("cpe", "")
    rows: List[Dict[str, Any]] = []
    errors: List[str] = []
    queried: List[str] = []
    package_failed = False

    if ecosystem and package:
        queried.append("osv")
        try:
            rows.extend(_from_osv(osv({"package": {"ecosystem": ecosystem, "name": package}, "version": version}),
                                  ecosystem, package, version, name))
        except Exception as exc:
            package_failed = True
            errors.append(f"osv: {_short_err(exc)}")
        ghsa_eco = GHSA_ECOSYSTEM.get(ecosystem)
        if ghsa_eco:
            queried.append("ghsa")
            try:
                rows.extend(_from_ghsa(ghsa(ghsa_eco, package), package, version, name))
            except Exception as exc:
                errors.append(f"ghsa: {_short_err(exc)}")
        else:
            repo = _GIT_PKG.match(package) if ecosystem == "GIT" else None
            if repo:
                queried.append("ghsa-repo")
                try:
                    rows.extend(_from_ghsa(ghsa_repo(repo.group(1), repo.group(2)), package, version, name))
                except Exception as exc:
                    errors.append(f"ghsa-repo: {_short_err(exc)}")

    # NVD is the fallback: only when a CPE is present and the package sources
    # that were attempted all succeeded and still produced nothing.
    if cpe and not rows and not package_failed:
        queried.append("nvd")
        try:
            payload_rows = _from_nvd(nvd, cpe, name, nvd_pages)
            rows.extend(payload_rows)
        except Exception as exc:
            errors.append(f"nvd: {_short_err(exc)}")

    if rows:
        status = "matched"
    elif not package and not cpe:
        status = "unresolved"
    elif errors and not rows:
        status = "error"
    else:
        status = "none"
    return rows, {
        "name": name,
        "version": version,
        "ecosystem": ecosystem,
        "package": package,
        "cpe": cpe,
        "role": component.get("role", ""),
        "internet_facing": component.get("internet_facing", "false"),
        "command_path": component.get("command_path", "false"),
        "notes": component.get("notes", ""),
        "status": status,
        "queried": queried,
        "errors": errors,
        "advisory_count": len({_key(row) for row in rows}),
        "cve_count": len({row["cve"] for row in rows if row.get("cve")}),
    }


def dedupe_advisories(rows: Iterable[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """One row per CVE, or per advisory id when there is no CVE.

    The same GHSA is sometimes returned twice, once with its CVE alias and once
    without. The copy without a CVE is folded into the CVE row. Two id-only
    rows that share an id are one advisory. A CVE id is still never invented.
    """
    merged: Dict[Tuple[str, str], Dict[str, Any]] = {}
    order: List[Tuple[str, str]] = []
    for row in rows:
        key = _key(row)
        current = merged.get(key)
        if current is None:
            current = _blank_advisory(row)
            merged[key] = current
            order.append(key)
        _merge_into(current, row)
    cve_rows = [merged[key] for key in order if merged[key]["cve"]]
    id_rows = [merged[key] for key in order if not merged[key]["cve"]]
    claimed = {}
    for row in cve_rows:
        for advisory_id in row["ids"]:
            claimed.setdefault(advisory_id, row)
    id_index: Dict[str, Dict[str, Any]] = {}
    kept_ids: List[Dict[str, Any]] = []
    for row in id_rows:
        targets = [claimed[i] for i in row["ids"] if i in claimed]
        if targets:
            seen_targets: List[Dict[str, Any]] = []
            for target in targets:
                if target not in seen_targets:
                    seen_targets.append(target)
            for target in seen_targets:
                _merge_into(target, row)
            continue
        prior = next((id_index[i] for i in row["ids"] if i in id_index), None)
        if prior is not None:
            _merge_into(prior, row)
            for advisory_id in row["ids"]:
                id_index.setdefault(advisory_id, prior)
            continue
        kept_ids.append(row)
        for advisory_id in row["ids"]:
            id_index[advisory_id] = row
    return cve_rows + kept_ids


def _blank_advisory(row: Dict[str, Any]) -> Dict[str, Any]:
    return {
        "cve": row.get("cve") or "",
        "ids": [],
        "summary": "",
        "cwes": [],
        "sources": [],
        "components": [],
        "cvss": None,
        "cvss_vector": "",
    }


def _merge_into(current: Dict[str, Any], row: Dict[str, Any]) -> None:
    for value in row.get("ids") or []:
        if value and value not in current["ids"]:
            current["ids"].append(value)
    for value in row.get("cwes") or []:
        if value and value not in current["cwes"]:
            current["cwes"].append(value)
    for value in row.get("sources") or []:
        if value and value not in current["sources"]:
            current["sources"].append(value)
    for value in row.get("components") or []:
        if value and value not in current["components"]:
            current["components"].append(value)
    if current.get("cvss") is None and row.get("cvss") is not None:
        current["cvss"] = row["cvss"]
    if not current.get("cvss_vector") and row.get("cvss_vector"):
        current["cvss_vector"] = row["cvss_vector"]
    if not current["summary"] and row.get("summary"):
        current["summary"] = row["summary"]


def _key(row: Dict[str, Any]) -> Tuple[str, str]:
    if row.get("cve"):
        return ("cve", row["cve"].upper())
    ids = row.get("ids") or []
    return ("id", ids[0] if ids else "")


# ─────────────────────────────────────────────
#   OSV
# ─────────────────────────────────────────────
def query_osv(body: Dict[str, Any], timeout: float = 25) -> Dict[str, Any]:
    response = requests.post(OSV_URL, json=body, timeout=timeout, headers={"User-Agent": USER_AGENT})
    response.raise_for_status()
    return response.json()


def _from_osv(payload: Dict[str, Any], ecosystem: str, package: str, version: str, component: str) -> List[Dict[str, Any]]:
    rows = []
    for vuln in payload.get("vulns") or []:
        if not osv_affects(vuln, ecosystem, package, version):
            continue
        rows.extend(_rows_for_vuln(
            vuln_id=str(vuln.get("id") or ""),
            aliases=list(vuln.get("aliases") or []),
            summary=str(vuln.get("summary") or ""),
            cwes=_osv_cwes(vuln),
            source="osv",
            component=component,
            cvss_vector=_osv_vector(vuln),
        ))
    return rows


def osv_affects(vuln: Dict[str, Any], ecosystem: str, package: str, version: str) -> bool:
    """Re-check an OSV vulnerability against one package version.

    A versioned OSV query should already have done this. Checking again drops
    rows whose affected ranges do not include the version. If the payload has
    no affected block at all, the versioned query is trusted.
    """
    affected = vuln.get("affected")
    if not affected:
        return True
    entries = []
    for entry in affected:
        pkg = entry.get("package") or {}
        if pkg.get("name") or pkg.get("ecosystem"):
            # Named entries have to be the package we asked for. A versioned
            # query can still return a record that also describes other packages.
            if _package_is(entry, ecosystem, package):
                entries.append(entry)
        else:
            # CVE-converted GIT records often omit the package and put the
            # repository on the range instead. The query was already scoped to
            # one repository; the version list is what says this tag is affected.
            entries.append(entry)
    if not entries:
        return False
    decisions = [_entry_affects(entry, version) for entry in entries]
    if any(decision is True for decision in decisions):
        return True
    if any(decision is None for decision in decisions):
        return True
    return False


def _package_is(entry: Dict[str, Any], ecosystem: str, package: str) -> bool:
    pkg = entry.get("package") or {}
    eco = str(pkg.get("ecosystem") or "")
    name = str(pkg.get("name") or "")
    if eco != ecosystem:
        return False
    if ecosystem in ("PyPI", "RubyGems"):
        return name.lower() == package.lower()
    return name == package


def _entry_affects(entry: Dict[str, Any], version: str) -> Optional[bool]:
    """True, False, or None when this affected-entry cannot be re-checked."""
    listed = entry.get("versions") or []
    if listed and _version_in_list(version, listed):
        return True
    comparable = False
    for block in entry.get("ranges") or []:
        if str(block.get("type") or "").upper() == "GIT":
            continue
        events = block.get("events") or []
        if not events or _events_are_commits(events):
            continue
        decision = _range_affects(version, events)
        if decision is None:
            # A comparable-looking range we still cannot evaluate.
            return None if not listed else False
        comparable = True
        if decision:
            return True
    if comparable or listed:
        return False
    return None


def _events_are_commits(events: Sequence[Dict[str, str]]) -> bool:
    values = []
    for event in events:
        for key in ("introduced", "fixed", "last_affected"):
            if key in event and event[key] not in ("", "0"):
                values.append(str(event[key]))
    return bool(values) and all(_COMMIT.match(value) for value in values)


def _range_affects(version: str, events: Sequence[Dict[str, Any]]) -> Optional[bool]:
    """OSV range events: introduced turns on, fixed and last_affected turn off."""
    affected = False
    for event in events:
        if "introduced" in event:
            bound = event.get("introduced") or "0"
            cmp = compare_versions(version, "0" if bound in ("", "0") else str(bound))
            if cmp is None:
                return None
            if cmp >= 0:
                affected = True
        elif "fixed" in event:
            cmp = compare_versions(version, str(event.get("fixed") or ""))
            if cmp is None:
                return None
            if cmp >= 0:
                affected = False
        elif "last_affected" in event:
            cmp = compare_versions(version, str(event.get("last_affected") or ""))
            if cmp is None:
                return None
            if cmp > 0:
                affected = False
    return affected


def _version_in_list(version: str, listed: Sequence[str]) -> bool:
    wanted = {version, version.lstrip("v")}
    if version and version[0].isdigit():
        wanted.add("v" + version)
    for item in listed:
        if str(item) in wanted:
            return True
    return False


def _osv_cwes(vuln: Dict[str, Any]) -> List[str]:
    specific = vuln.get("database_specific") or {}
    raw = list(specific.get("cwe_ids") or [])
    if isinstance(specific.get("cwe"), str):
        raw.append(specific["cwe"])
    return _clean_cwes(raw)


# ─────────────────────────────────────────────
#   GitHub Security Advisories
# ─────────────────────────────────────────────
def query_ghsa(ecosystem: str, package: str, timeout: float = 25, pages: int = 5) -> List[Dict[str, Any]]:
    return _ghsa_pages(GHSA_URL, {"ecosystem": ecosystem, "affects": package, "per_page": "100"}, timeout, pages)


def query_ghsa_repo(owner: str, repo: str, timeout: float = 25, pages: int = 5) -> List[Dict[str, Any]]:
    url = f"https://api.github.com/repos/{owner}/{repo}/security-advisories"
    try:
        return _ghsa_pages(url, {"state": "published", "per_page": "100"}, timeout, pages)
    except requests.HTTPError as exc:
        status = exc.response.status_code if exc.response is not None else 0
        # A repository with advisories disabled, or with none published, is an empty result.
        if status in (404, 403):
            return []
        raise


def _ghsa_pages(url: str, params: Dict[str, str], timeout: float, pages: int) -> List[Dict[str, Any]]:
    found: List[Dict[str, Any]] = []
    next_url: Optional[str] = url
    query: Optional[Dict[str, str]] = params
    for _ in range(pages):
        if not next_url:
            break
        response = requests.get(next_url, params=query, timeout=timeout, headers=_HEADERS)
        response.raise_for_status()
        payload = response.json()
        if isinstance(payload, dict):
            # An error document, not a list of advisories.
            if payload.get("message"):
                raise requests.HTTPError(payload["message"], response=response)
            break
        found.extend(payload)
        next_url = _next_link(response.headers.get("Link", ""))
        query = None
    return found


def _from_ghsa(advisories: Sequence[Dict[str, Any]], package: str, version: str, component: str) -> List[Dict[str, Any]]:
    rows = []
    for advisory in advisories:
        if not ghsa_affects(advisory, package, version):
            continue
        rows.extend(_rows_for_vuln(
            vuln_id=str(advisory.get("ghsa_id") or ""),
            aliases=[advisory.get("cve_id") or ""],
            summary=str(advisory.get("summary") or ""),
            cwes=[(item.get("cwe_id") if isinstance(item, dict) else item) for item in (advisory.get("cwes") or [])],
            source="ghsa",
            component=component,
            cvss=_ghsa_cvss(advisory),
            cvss_vector=_ghsa_vector(advisory),
        ))
    return rows


def ghsa_affects(advisory: Dict[str, Any], package: str, version: str) -> bool:
    """True only when a vulnerabilities entry names this package and the range includes the version.

    An unparsed range is not a match. GitHub's version grammar is ecosystem
    specific; v0 understands comma-separated comparator clauses of dotted versions.
    """
    entries = advisory.get("vulnerabilities") or []
    named = [entry for entry in entries if _ghsa_package_is(entry, package)]
    if not named:
        return False
    saw_range = False
    for entry in named:
        spec = str(entry.get("vulnerable_version_range") or "").strip()
        if not spec:
            continue
        saw_range = True
        decision = ghsa_range_contains(version, spec)
        if decision is True:
            return True
    return False


def _ghsa_package_is(entry: Dict[str, Any], package: str) -> bool:
    pkg = entry.get("package") or {}
    name = str(pkg.get("name") or "")
    if name.lower() == package.lower():
        return True
    # Go module advisories sometimes omit the major-version suffix.
    if package.startswith(name + "/"):
        return False
    return False


def ghsa_range_contains(version: str, spec: str) -> Optional[bool]:
    """Evaluate ``>= 1.2.0, < 1.5.0``. None means the spec is not one we parse."""
    clauses = [part.strip() for part in spec.split(",") if part.strip()]
    if not clauses:
        return None
    for clause in clauses:
        match = _GHSA_CLAUSE.match(clause)
        if not match:
            return None
        op, bound = match.group(1), match.group(2)
        cmp = compare_versions(version, bound)
        if cmp is None:
            return None
        if op == ">=" and cmp < 0:
            return False
        if op == ">" and cmp <= 0:
            return False
        if op == "<=" and cmp > 0:
            return False
        if op == "<" and cmp >= 0:
            return False
        if op == "=" and cmp != 0:
            return False
    return True


def _ghsa_cvss(advisory: Dict[str, Any]) -> Optional[float]:
    score = (advisory.get("cvss") or {}).get("score") if isinstance(advisory.get("cvss"), dict) else None
    # The REST score field is sometimes the vector string. Only keep a number.
    try:
        if score is None or isinstance(score, str):
            return None
        return float(score)
    except (TypeError, ValueError):
        return None


def _next_link(header: str) -> Optional[str]:
    for part in header.split(","):
        if 'rel="next"' in part:
            match = re.search(r"<([^>]+)>", part)
            if match:
                return match.group(1)
    return None


# ─────────────────────────────────────────────
#   NVD CPE fallback
# ─────────────────────────────────────────────
def query_nvd(cpe: str, start: int = 0, timeout: float = 25, api_key: str = "") -> Dict[str, Any]:
    headers = {"User-Agent": USER_AGENT}
    if api_key:
        headers["apiKey"] = api_key
    response = requests.get(
        NVD_URL,
        params={"virtualMatchString": cpe, "resultsPerPage": 50, "startIndex": start},
        timeout=timeout,
        headers=headers,
    )
    response.raise_for_status()
    return response.json()


def _from_nvd(nvd: NvdQuery, cpe: str, component: str, pages: int) -> List[Dict[str, Any]]:
    rows: List[Dict[str, Any]] = []
    start = 0
    for _ in range(pages):
        payload = nvd(cpe, start)
        vulns = payload.get("vulnerabilities") or []
        for item in vulns:
            cve = (item.get("cve") or {})
            cve_id = str(cve.get("id") or "")
            if not _CVE.match(cve_id):
                continue
            summary = ""
            for desc in cve.get("descriptions") or []:
                if desc.get("lang") == "en" and desc.get("value"):
                    summary = str(desc["value"])
                    break
            cvss = parse_nvd({"vulnerabilities": [item]}).get("cvss")
            rows.extend(_rows_for_vuln(
                vuln_id=cve_id,
                aliases=[],
                summary=summary,
                cwes=_nvd_cwes(cve),
                source="nvd",
                component=component,
                cvss=cvss,
                cvss_vector=_nvd_vector(cve),
            ))
        total = int(payload.get("totalResults") or 0)
        start += len(vulns)
        if not vulns or start >= total:
            break
    return rows


def _nvd_cwes(cve: Dict[str, Any]) -> List[str]:
    found = []
    for weakness in cve.get("weaknesses") or []:
        for desc in weakness.get("description") or []:
            found.append(str(desc.get("value") or ""))
    return _clean_cwes(found)


# ─────────────────────────────────────────────
#   Shared row shape and versions
# ─────────────────────────────────────────────
def _osv_vector(vuln: Dict[str, Any]) -> str:
    for item in vuln.get("severity") or []:
        score = str(item.get("score") or "")
        if score.startswith("CVSS:"):
            return score
    return ""


def _ghsa_vector(advisory: Dict[str, Any]) -> str:
    cvss = advisory.get("cvss")
    if isinstance(cvss, dict):
        return str(cvss.get("vector_string") or "")
    return ""


def _nvd_vector(cve: Dict[str, Any]) -> str:
    metrics = cve.get("metrics") or {}
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        block = metrics.get(key) or []
        if block:
            return str((block[0].get("cvssData") or {}).get("vectorString") or "")
    return ""


def _rows_for_vuln(*, vuln_id: str, aliases: Sequence[str], summary: str, cwes: Sequence[str],
                   source: str, component: str, cvss: Optional[float] = None,
                   cvss_vector: str = "") -> List[Dict[str, Any]]:
    """One row per real CVE id. If there is none, one row keyed by the advisory id."""
    cve_ids = []
    ids = []
    if _CVE.match(vuln_id):
        cve_ids.append(vuln_id.upper())
    elif vuln_id:
        ids.append(vuln_id)
    for alias in aliases:
        alias = str(alias or "").strip()
        if not alias:
            continue
        if _CVE.match(alias):
            if alias.upper() not in cve_ids:
                cve_ids.append(alias.upper())
        elif alias not in ids and alias != vuln_id:
            ids.append(alias)
    cwes = _clean_cwes(cwes)
    summary = re.sub(r"\s+", " ", summary).strip()
    if len(summary) > 320:
        summary = summary[:320].rsplit(" ", 1)[0].rstrip(" ,;:.") + "…"
    base_ids = ([vuln_id] if vuln_id and vuln_id not in cve_ids else []) + [i for i in ids if i not in cve_ids]
    if not cve_ids:
        if not base_ids:
            return []
        return [{
            "cve": "",
            "ids": base_ids,
            "summary": summary,
            "cwes": list(cwes),
            "sources": [source],
            "components": [component],
            "cvss": cvss,
            "cvss_vector": cvss_vector,
        }]
    rows = []
    for cve in cve_ids:
        rows.append({
            "cve": cve,
            "ids": [i for i in base_ids if i and i != cve],
            "summary": summary,
            "cwes": list(cwes),
            "sources": [source],
            "components": [component],
            "cvss": cvss,
            "cvss_vector": cvss_vector,
        })
    return rows


def _clean_cwes(values: Iterable[Any]) -> List[str]:
    found = []
    for value in values:
        cid = normalize_cwe(str(value or ""))
        if cid and cid not in found:
            found.append(cid)
    return found


def compare_versions(left: str, right: str) -> Optional[int]:
    """Compare dotted versions. -1, 0, 1, or None when either side is not a dotted version.

    A leading ``v`` is ignored. ``1.2.3-rc.1`` is less than ``1.2.3``. ``0`` is
    the OSV "introduced at the beginning" sentinel. Non-numeric schemes such as
    MinIO ``RELEASE.2025-...`` return None so the caller does not guess.
    """
    a, b = _parse_version(left), _parse_version(right)
    if a is None or b is None:
        return None
    nums = _cmp_seq(a[0], b[0], numeric=True)
    if nums:
        return nums
    return _cmp_pre(a[1], b[1])


def _parse_version(raw: str) -> Optional[Tuple[Tuple[int, ...], Optional[Tuple[str, ...]]]]:
    text = (raw or "").strip()
    if text.startswith("v") and len(text) > 1 and text[1].isdigit():
        text = text[1:]
    prerelease: Optional[Tuple[str, ...]] = None
    if "-" in text:
        left, right = text.split("-", 1)
        if right and all(part.isdigit() for part in left.split(".")) and left[:1].isdigit():
            text = left
            prerelease = tuple(right.split("."))
        else:
            return None
    parts = text.split(".")
    if not parts or not all(part.isdigit() for part in parts):
        return None
    return tuple(int(part) for part in parts), prerelease


def _cmp_seq(left: Sequence, right: Sequence, numeric: bool) -> int:
    width = max(len(left), len(right))
    for i in range(width):
        a = left[i] if i < len(left) else (0 if numeric else "")
        b = right[i] if i < len(right) else (0 if numeric else "")
        if a == b:
            continue
        return 1 if a > b else -1
    return 0


def _cmp_pre(left: Optional[Tuple[str, ...]], right: Optional[Tuple[str, ...]]) -> int:
    # A release (no prerelease) is newer than any prerelease of the same numbers.
    if left is None and right is None:
        return 0
    if left is None:
        return 1
    if right is None:
        return -1
    width = min(len(left), len(right))
    for i in range(width):
        a, b = left[i], right[i]
        a_num, b_num = a.isdigit(), b.isdigit()
        if a_num and b_num:
            if int(a) != int(b):
                return 1 if int(a) > int(b) else -1
            continue
        if a_num != b_num:
            return -1 if a_num else 1
        if a != b:
            return 1 if a > b else -1
    return _cmp_seq(left, right, numeric=False) if len(left) != len(right) else 0


def _short_err(exc: BaseException) -> str:
    return f"{type(exc).__name__}: {exc}"[:180]
