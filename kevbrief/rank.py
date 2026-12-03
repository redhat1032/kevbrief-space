"""Exposure-aware rank for inventory CVEs.

KEV still comes first: known ransomware use, then the newest KEV addition.
Every other CVE is ordered by a score you can read off the row.

    score = EPSS × 100
          + exposure
          + severity, and only when the CVE touches an exposed component

Exposure, from the inventory flags (the tool does not discover them):

    command path only                         +40
    internet-facing only                      +30
    both                                      +50

Severity, added only when exposure is not zero:

    CVSS >= 9                                 +25
    unauthenticated                           +20
    remote code execution or command injection +15

Unauthenticated means a CVSS vector with privileges required none (``PR:N``
or ``Au:N``), CWE-306, or the words "unauthenticated", "pre-authentication",
"without authentication", or "no authentication" in the advisory summary.
"Authenticated" does not match. Remote code execution is CWE-77, 78, 94, 95,
502, or 917, or those words in the summary.

A critical unauthenticated remote code execution on the command path scores
about 100 from exposure and severity plus a small EPSS term, which puts it
above an internal component whose only signal is a high EPSS. A KEV entry
still sorts above that score.

Nothing in this module imports Streamlit.
"""

from __future__ import annotations

import re
from typing import Any, Dict, List, Optional, Sequence

from .enrich import _neg_date

COMMAND_PATH_POINTS = 40
INTERNET_FACING_POINTS = 30
# One exposed component, not two risks: both flags are +50, not 40+30.
BOTH_EXPOSURE_POINTS = 50
CRITICAL_POINTS = 25
UNAUTHENTICATED_POINTS = 20
RCE_POINTS = 15
CRITICAL_CVSS = 9.0

RCE_CWES = {"CWE-77", "CWE-78", "CWE-94", "CWE-95", "CWE-502", "CWE-917"}

_UNAUTH_RE = re.compile(
    r"\b(?:unauthenticated|pre-authentication|without authentication|no authentication)\b",
    re.IGNORECASE,
)
_RCE_RE = re.compile(
    r"\b(?:remote code execution|arbitrary code execution|command injection|code injection|os command|rce)\b",
    re.IGNORECASE,
)


def flag_on(component: Dict[str, Any], name: str) -> bool:
    return str(component.get(name, "")).strip().lower() == "true"


def exposure_for(component_names: Iterable[str], by_name: Dict[str, Dict[str, Any]]) -> Dict[str, bool]:
    """True if any affected component carries the flag. Missing names are not exposed."""
    command = False
    internet = False
    for name in component_names:
        component = by_name.get(name) or {}
        command = command or flag_on(component, "command_path")
        internet = internet or flag_on(component, "internet_facing")
    return {"command_path": command, "internet_facing": internet}


def score_row(row: Dict[str, Any], exposure: Dict[str, bool]) -> Dict[str, Any]:
    """Return score, factor lines, and one sentence that states why."""
    factors: List[str] = []
    epss = row.get("epss")
    if epss is None:
        epss_points = 0.0
        factors.append("EPSS unavailable (+0)")
    else:
        epss_points = float(epss) * 100
        factors.append(f"EPSS {epss_points:.1f}% (+{epss_points:.1f})")

    command = bool(exposure.get("command_path"))
    internet = bool(exposure.get("internet_facing"))
    if command and internet:
        exposure_points = BOTH_EXPOSURE_POINTS
        factors.append(f"Internet-facing and on the command path (+{BOTH_EXPOSURE_POINTS})")
    elif command:
        exposure_points = COMMAND_PATH_POINTS
        factors.append(f"On the command path (+{COMMAND_PATH_POINTS})")
    elif internet:
        exposure_points = INTERNET_FACING_POINTS
        factors.append(f"Internet-facing (+{INTERNET_FACING_POINTS})")
    else:
        exposure_points = 0
        factors.append("No exposure flag on the affected components (+0)")

    severity_points = 0
    if exposure_points:
        cvss = _cvss(row)
        if cvss is not None and cvss >= CRITICAL_CVSS:
            severity_points += CRITICAL_POINTS
            factors.append(f"CVSS {cvss:.1f} is critical (+{CRITICAL_POINTS})")
        unauth = _unauthenticated(row)
        if unauth:
            severity_points += UNAUTHENTICATED_POINTS
            factors.append(f"Unauthenticated (+{UNAUTHENTICATED_POINTS}), {unauth}")
        rce = _rce(row)
        if rce:
            severity_points += RCE_POINTS
            factors.append(f"Remote code execution (+{RCE_POINTS}), {rce}")
    elif _cvss(row) is not None or _unauthenticated(row) or _rce(row):
        factors.append("Severity boost applies only on an internet-facing or command-path component (+0)")

    total = epss_points + exposure_points + severity_points
    if row.get("in_kev"):
        if row.get("ransomware_use") == "Known":
            lead = "In CISA KEV with known ransomware use, so it sorts above other KEV entries and above every CVE that is not in KEV"
        else:
            lead = "In CISA KEV, so it sorts above every CVE that is not in KEV"
        if row.get("kev_date_added"):
            lead += f", added {row['kev_date_added']}"
    else:
        lead = "Not in CISA KEV"
    reason = f"{lead}. " + ". ".join(factors) + f". Score {total:.1f}."
    return {
        "score": round(total, 1),
        "factors": factors,
        "reason": reason,
        "internet_facing": internet,
        "command_path": command,
    }


def sort_key(row: Dict[str, Any]) -> tuple:
    """KEV (ransomware, then newest), then score, then EPSS, then CVSS, then CVE id."""
    epss = row.get("epss")
    cvss = _cvss(row)
    return (
        0 if row.get("in_kev") else 1,
        0 if row.get("in_kev") and row.get("ransomware_use") == "Known" else 1,
        _neg_date(row.get("kev_date_added") or "") if row.get("in_kev") else "",
        -(row.get("score") if row.get("score") is not None else 0),
        -(float(epss) if epss is not None else -1.0),
        -(cvss if cvss is not None else -1.0),
        row.get("cve") or "",
    )


def apply_rank(rows: Sequence[Dict[str, Any]], components: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """Attach the score and the reason, then sort. Returns a new list."""
    by_name = {str(component.get("name") or ""): component for component in components}
    ranked: List[Dict[str, Any]] = []
    for row in rows:
        exposure = exposure_for(row.get("components") or _split_names(row.get("mentioned_by")), by_name)
        result = score_row(row, exposure)
        updated = dict(row)
        updated["score"] = result["score"]
        updated["rank_reason"] = result["reason"]
        updated["rank_factors"] = result["factors"]
        updated["internet_facing"] = result["internet_facing"]
        updated["command_path"] = result["command_path"]
        ranked.append(updated)
    ranked.sort(key=sort_key)
    return ranked


def _cvss(row: Dict[str, Any]) -> Optional[float]:
    value = row.get("cvss")
    if value is None or value == "":
        return None
    try:
        return float(value)
    except (TypeError, ValueError):
        return None


def _unauthenticated(row: Dict[str, Any]) -> str:
    vector = str(row.get("cvss_vector") or "")
    if "/PR:N" in vector or "/Au:N" in vector:
        return "CVSS privileges required none"
    cwes = {str(item).upper() for item in (row.get("cwes") or [])}
    if "CWE-306" in cwes:
        return "CWE-306"
    if _UNAUTH_RE.search(str(row.get("summary") or "")):
        return "advisory summary"
    return ""


def _rce(row: Dict[str, Any]) -> str:
    cwes = [str(item).upper() for item in (row.get("cwes") or [])]
    matched = [cwe for cwe in cwes if cwe in RCE_CWES]
    if matched:
        return matched[0]
    if _RCE_RE.search(str(row.get("summary") or "")):
        return "advisory summary"
    return ""


def _split_names(value: Any) -> List[str]:
    if not value:
        return []
    if isinstance(value, (list, tuple)):
        return [str(item) for item in value if item]
    return [part.strip() for part in str(value).split(",") if part.strip()]
