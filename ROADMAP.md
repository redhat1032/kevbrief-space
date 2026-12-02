# Roadmap

## Week 1 — done

Inventory of ground-segment software, package advisory matching (OSV, GitHub Security Advisories, NVD CPE fallback), KEV and EPSS, and the v0 CWE-to-SPARTA crosswalk.

## Week 2 — done

`internet_facing` and `command_path` on each inventory row. The operator sets them; the tool does not discover them. CISA KEV still sorts first. After that, the score is EPSS plus an exposure boost, and a severity boost only when the CVE is on an internet-facing or command-path component. A critical unauthenticated remote code execution on the command path therefore sorts above a high-EPSS CVE on an internal component. Each row carries the sentence that shows the arithmetic.

The two-page patch brief shipped in this week as well (it had been written down as week 3). Markdown plus print-ready HTML: top 10, the reason for each rank, and the SPARTA technique and countermeasure. CLI `--report`, and download buttons in the app. Public data and the sample inventory are labeled on the brief.

## Week 3 — done

The frozen demo that had been written down as week 4. `examples/2026-12-02/` pins the KEV catalog, EPSS scores, and version-filtered advisories from the 2 December 2026 sample run, plus the two-page brief rebuilt from those files (Markdown, print-ready HTML, and PDF). `make demo` replays that snapshot and does not use the network. The live query is still `python -m kevbrief.brief`.

## Week 4

No further scope was set. The pinned demo is the week 3 release.
