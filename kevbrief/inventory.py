"""Ground-segment software inventory (YAML or CSV).

Nothing in this module imports Streamlit. An inventory names software the
operator runs. It is the input kevbrief never had: news mentions are not a
bill of materials.

Week 1 records name, version, and a package coordinate (ecosystem + package)
and/or an NVD CPE. Week 2 adds two declared exposure flags, `internet_facing`
and `command_path`. Both default to false. The tool does not discover them.
Unknown columns are rejected so a typo is not silently dropped.
"""

from __future__ import annotations

import csv
import io
import re
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

import yaml

SCHEMA = "kevbrief-space/inventory/v1"
SAMPLE_PATH = Path(__file__).resolve().parents[1] / "data" / "sample_inventory.yaml"

# Ecosystems OSV.dev queries by package name. GIT is an OSV ecosystem too:
# package is "github.com/owner/repo" and version is a tag.
ECOSYSTEMS = (
    "PyPI",
    "RubyGems",
    "Maven",
    "Go",
    "npm",
    "crates.io",
    "Packagist",
    "NuGet",
    "Debian",
    "Ubuntu",
    "Alpine",
    "GIT",
    "Hex",
    "Pub",
)

FIELDS = ("name", "version", "ecosystem", "package", "cpe", "role",
          "internet_facing", "command_path", "notes")
REQUIRED = ("name", "version")
FLAGS = ("internet_facing", "command_path")
_TRUE = {"true", "yes", "y", "1"}
_FALSE = {"false", "no", "n", "0", ""}

_GIT_PKG = re.compile(r"^github\.com/[^/\s]+/[^/\s]+$")
_CPE = re.compile(r"^cpe:2\.3:[aho]:[^:]+:[^:]+:[^:]+(?::[^:]*){7,}$", re.IGNORECASE)


class InventoryError(ValueError):
    """The inventory text could not be read as YAML or CSV."""


def parse_inventory(text: str, kind: str) -> Tuple[List[Dict[str, str]], List[str]]:
    """Parse an inventory document.

    Returns (components, row errors). A document that is not YAML/CSV at all
    raises InventoryError. A row that fails validation is omitted and named
    in the error list; the other rows are kept.
    """
    kind = (kind or "").lower().lstrip(".")
    if kind in ("yml", "yaml"):
        raw_rows = _rows_from_yaml(text)
    elif kind == "csv":
        raw_rows = _rows_from_csv(text)
    else:
        raise InventoryError(f"unsupported inventory type {kind!r}; use yaml or csv")
    components: List[Dict[str, str]] = []
    errors: List[str] = []
    for i, raw in enumerate(raw_rows, 1):
        component, err = _normalize_row(raw, i)
        if err:
            errors.append(err)
            continue
        components.append(component)
    if not components and not errors:
        errors.append("inventory has no components")
    return components, errors


def load_inventory(path: str) -> Tuple[List[Dict[str, str]], List[str]]:
    with open(path, encoding="utf-8") as fh:
        text = fh.read()
    kind = "csv" if path.lower().endswith(".csv") else "yaml"
    return parse_inventory(text, kind)


def read_inventory(text: str, kind: str) -> Tuple[List[Dict[str, str]], List[str]]:
    """Parse an inventory for the UI. A broken document is an error, not a crash."""
    try:
        return parse_inventory(text, kind)
    except InventoryError as exc:
        return [], [str(exc)]


def components_to_csv(components: Sequence[Dict[str, str]]) -> str:
    buf = io.StringIO()
    writer = csv.DictWriter(buf, fieldnames=list(FIELDS), lineterminator="\n")
    writer.writeheader()
    for component in components:
        writer.writerow({field: component.get(field, "") for field in FIELDS})
    return buf.getvalue()


def _rows_from_yaml(text: str) -> List[Any]:
    try:
        data = yaml.safe_load(text)
    except yaml.YAMLError as exc:
        raise InventoryError(f"YAML parse error: {exc}") from exc
    if data is None:
        return []
    if isinstance(data, list):
        return data
    if isinstance(data, dict):
        rows = data.get("components")
        if isinstance(rows, list):
            return rows
        raise InventoryError("YAML inventory needs a top-level 'components' list")
    raise InventoryError("YAML inventory must be a mapping or a list")


def _rows_from_csv(text: str) -> List[Dict[str, str]]:
    try:
        reader = csv.DictReader(io.StringIO(text.lstrip("\ufeff")))
    except csv.Error as exc:
        raise InventoryError(f"CSV parse error: {exc}") from exc
    if reader.fieldnames is None:
        return []
    missing = [field for field in REQUIRED if field not in reader.fieldnames]
    if missing:
        raise InventoryError("CSV inventory is missing columns: " + ", ".join(missing))
    rows = []
    for raw in reader:
        if raw is None or not any((v or "").strip() for v in raw.values()):
            continue
        rows.append(raw)
    return rows


def _normalize_row(raw: Any, index: int) -> Tuple[Optional[Dict[str, str]], Optional[str]]:
    label = f"row {index}"
    if not isinstance(raw, dict):
        return None, f"{label}: expected a mapping of name, version, and a package or CPE"
    unknown = sorted(set(raw) - set(FIELDS))
    if unknown:
        return None, f"{label}: unknown columns: {', '.join(unknown)}"
    name = _as_text(raw.get("name"))
    if not name:
        return None, f"{label}: name is required"
    label = f"row {index} ({name})"
    version, verr = _version_text(raw.get("version"))
    if verr:
        return None, f"{label}: {verr}"
    ecosystem = _as_text(raw.get("ecosystem"))
    package = _as_text(raw.get("package"))
    cpe = _as_text(raw.get("cpe"))
    role = _as_text(raw.get("role"))
    notes = _as_text(raw.get("notes"))
    flags = {}
    for flag in FLAGS:
        parsed, ferr = _flag_text(raw.get(flag) if flag in raw else False)
        if ferr:
            return None, f"{label}: {flag} {ferr}"
        flags[flag] = parsed
    if ecosystem and ecosystem not in ECOSYSTEMS:
        return None, f"{label}: ecosystem {ecosystem!r} is not one of {', '.join(ECOSYSTEMS)}"
    if package and not ecosystem:
        return None, f"{label}: package is set without an ecosystem"
    if ecosystem and not package:
        return None, f"{label}: ecosystem is set without a package name"
    if ecosystem == "GIT" and not _GIT_PKG.match(package):
        return None, f"{label}: GIT package must look like github.com/owner/repo"
    if cpe and not _CPE.match(cpe):
        return None, f"{label}: cpe must be a CPE 2.3 string (cpe:2.3:...)"
    if not package and not cpe:
        return None, f"{label}: needs an ecosystem and package, or a CPE, so it can be matched"
    return {
        "name": name,
        "version": version or "",
        "ecosystem": ecosystem,
        "package": package,
        "cpe": cpe,
        "role": role,
        "internet_facing": flags["internet_facing"],
        "command_path": flags["command_path"],
        "notes": notes,
    }, None


def _as_text(value: Any) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return ""
    if isinstance(value, float):
        return ""
    return str(value).strip()


def _flag_text(value: Any) -> Tuple[str, Optional[str]]:
    """Missing means false. YAML booleans and CSV yes/no are accepted."""
    if isinstance(value, bool):
        return ("true" if value else "false"), None
    if value is None:
        return "false", None
    if isinstance(value, float):
        return "", "must be true or false, not a number"
    text = str(value).strip().lower()
    if text in _TRUE:
        return "true", None
    if text in _FALSE:
        return "false", None
    return "", "must be true or false"


def _version_text(value: Any) -> Tuple[Optional[str], Optional[str]]:
    """Versions stay strings. A bare YAML number would turn 1.10 into 1.1."""
    if value is None or value is False or value == "":
        return None, "version is required and must be quoted text"
    if isinstance(value, bool) or isinstance(value, float):
        return None, "version must be quoted text so YAML does not turn it into a number"
    text = str(value).strip()
    if not text:
        return None, "version is required and must be quoted text"
    return text, None
