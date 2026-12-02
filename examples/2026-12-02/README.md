# Pinned sample run, 2026-12-02

Public vulnerability data and the sample inventory only. Not an operator's network, and not a scan.

Inputs in `inputs/` are the KEV catalog, FIRST EPSS scores, and version-filtered
advisories fetched for `data/sample_inventory.yaml` at the time above.
Nothing in this folder was typed in as a CVE. `make demo` rebuilds the brief
from these files and does not use the network.

- KEV catalog 2026.11.30 (1810 entries, released 2026-11-30T19:44:39.2733Z)
- KEV sha256 `c376a07bbfb5b1b9e59210b4836b47fa7bd3008671f74b925a62e5821538f69f`
- CVEs matched: 82
- Of those, in KEV: 0

The Markdown and HTML briefs are the replay. The PDF is a print of the HTML.
