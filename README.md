# kevbrief-space

**A patch-priority brief for small-satellite ground-segment software.**

kevbrief reads security news, pulls out the CVE ids, and ranks them with the
[CISA Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
and [FIRST EPSS](https://www.first.org/epss/). It cannot know what software a
ground segment runs. News mentions are not an inventory.

kevbrief-space starts from that inventory. You list the ground and flight
software and the versions, and it matches public advisories to those
packages. CISA KEV still sorts first. After that, an exposure score can put
a critical unauthenticated remote code execution on the command path above a
high-EPSS CVE on an internal component. A small hand-curated crosswalk, marked v0, points the
weakness class at a technique and a countermeasure in the Aerospace
Corporation's [SPARTA](https://sparta.aerospace.org) framework, and notes
which principle in [Space Policy Directive-5](https://www.presidency.ucsb.edu/documents/memorandum-cybersecurity-principles-for-space-systems)
that class bears on.

Week 1 is the inventory and the match. Week 2 adds the exposure flags and a
two-page patch brief. The original news briefing is still on the page, under
the inventory. What is left is in [ROADMAP.md](ROADMAP.md).

It is a Streamlit app. No account, database, or API key is required. The
sample data is public open-source software, not an operator's network.

## What week 1 does

1. **Inventory.** A YAML or CSV file, or the uploader in the sidebar, with
   software name, version, and either an OSV package coordinate or an NVD CPE.
   The repo ships a sample.
2. **Advisory match, by package.** [OSV.dev](https://osv.dev) is queried with
   the ecosystem, package, and version. [GitHub Security Advisories](https://github.com/advisories)
   are queried for the same package, and a row counts only when the published
   version range includes the inventory version. Ranges this version of the
   tool cannot parse are skipped, not guessed.
3. **NVD CPE is the fallback**, used when the package sources succeeded and
   returned nothing. NVD no longer attaches a CPE configuration to many CVEs,
   so a CPE search on its own misses them. KEV and EPSS never depended on
   NVD, and they still do not.
4. **Ranking.** Described under [How the rank works](#how-the-rank-works).
   The news section under the inventory still uses KEV, then EPSS, then CVSS.
5. **SPARTA v0.** Techniques and countermeasures are a slim extract of the
   published STIX 2.1 bundle, cached in the repo. The CWE crosswalk is
   hand-curated and checked against that extract: a countermeasure is listed
   only when the bundle relates it to one of the techniques in the same row.
   CWEs that are not in the file are left blank. v0 does not walk up the CWE
   parent tree, and it does not invent a technique id.

An advisory that has no CVE id is shown as that advisory. It is not given a
made-up CVE, and it is not ranked with KEV or EPSS.

## What week 2 adds

Two optional inventory fields, both defaulting to false. The operator sets
them. The tool does not infer them.

- `command_path`: the component can cause a command to be sent to the
  spacecraft, or can drop one. In the sample that is OpenC3 COSMOS, Yamcs,
  NASA cFS, and F Prime.
- `internet_facing`: reachable off the mission network. In the sample that is
  Traefik, because the COSMOS v6.6.0 compose file puts it on the HTTP edge.
  Redis, MinIO, and GNU Radio are neither.

The two-page brief is Markdown plus print-ready HTML (page one is the summary
and the top 10, page two is the reason and the SPARTA mapping). The app has
download buttons. The CLI is `--report DIR`.

## How the rank works

CISA KEV comes first: known ransomware use, then the newest addition. A KEV
entry stays above every score below.

Every other CVE is ordered by

```
score = EPSS × 100 + exposure + severity
```

Exposure comes only from the flags:

| Flags | Points |
|---|---|
| Command path | +40 |
| Internet-facing | +30 |
| Both | +50 |
| Neither | +0 |

These are not stacked. Command path and internet-facing are two flags on one
component, and an internet-facing command path is one exposed box, not two
separate risks, so the boost is +50 rather than +70. That is still more than
either flag alone.

Severity is added only when exposure is not zero:

| Signal | Points |
|---|---|
| CVSS 9.0 or higher | +25 |
| Unauthenticated | +20 |
| Remote code execution or command injection | +15 |

Unauthenticated means the CVSS vector says privileges required none (`PR:N`
or `Au:N`), or CWE-306, or the advisory summary says unauthenticated,
pre-authentication, without authentication, or no authentication. The word
"authenticated" does not count. Remote code execution is CWE-77, 78, 94, 95,
502, or 917, or those words in the summary.

Each row stores the arithmetic in `rank_reason`. That sentence is the Why
column in the app and the "Why" line in the brief.

## Sample inventory

`data/sample_inventory.yaml` (and the same rows in `data/sample_inventory.csv`)
is public software only:

| Component | Version | Flags | Why this row |
|---|---|---|---|
| OpenC3 COSMOS | RubyGems `openc3` 6.6.0 | command path | Published gem (2025-07-08). The API sends commands. Traefik is the edge, so this row is not marked internet-facing |
| Yamcs | Maven `org.yamcs:yamcs-core` 5.10.0 | command path | Published mission-control framework |
| NASA cFS | git tag `v7.0.1` | command path | Flight software and the ground tools that command it |
| F Prime | git tag `v4.1.1` | command path | Flight software and its ground data system |
| GNU Radio | git tag `v3.10.12.0` | neither | Ground-station signal processing. This sample does not assert that the radio is the uplink. No PyPI, Debian, or Ubuntu OSV package under this name |
| Redis | git tag `7.2.7` | neither | Internal datastore. COSMOS v6.6.0 pins `redis:7.2-alpine`; 7.2.7 is one published release on that line |
| MinIO | `RELEASE.2025-06-13T11-33-47Z` | neither | Internal object store. The image tag in `openc3-minio/Dockerfile` at COSMOS v6.6.0 |
| Traefik | Go module `github.com/traefik/traefik/v3` 3.3.5 | internet-facing | The HTTP edge in the COSMOS v6.6.0 compose file. Not the command protocol |

## Sample run (2 December 2026)

```bash
python -m kevbrief.brief data/sample_inventory.yaml
make demo
```

The first command queries OSV, the GitHub Advisory Database, and (for GNU
Radio) NVD, then the CISA KEV catalog and FIRST EPSS. Advisories move, and
EPSS is recomputed, so a later live run will differ.

`make demo` does not use the network. It replays
[`examples/2026-12-02/`](examples/2026-12-02/), a snapshot fetched at
2026-12-02T23:35:41Z: KEV catalog 2026.11.30 (1,810 entries, sha256 pinned in
`inputs/manifest.json`), EPSS scores for the 82 matched CVEs, and the
version-filtered advisories. The Markdown, HTML, and PDF briefs in that
folder are the replay of those files. None of the 82 CVEs were in that KEV
catalog. The top 10 below is that replay, not a hand-built table.

| Component | Result |
|---|---|
| OpenC3 COSMOS 6.6.0 | 7 CVEs, from OSV and GitHub advisories |
| Yamcs 5.10.0 | 15 CVEs, from OSV and GitHub advisories |
| F Prime v4.1.1 | 12 CVEs, from OSV. The records include the GitHub advisory ids |
| Redis 7.2.7 | 8 CVEs, from OSV |
| MinIO `RELEASE.2025-06-13T11-33-47Z` | 2 CVEs, from OSV |
| Traefik 3.3.5 | 38 CVEs, from OSV and GitHub advisories |
| NASA cFS v7.0.1 | no public advisory matched |
| GNU Radio v3.10.12.0 | no public advisory matched, including the NVD CPE fallback |

82 CVEs in total. **None of them were in the KEV catalog** on this run. The
catalog downloaded; the intersection was empty. Five GitHub advisories had no
CVE id (`GHSA-3wqc-mwfx-672p`, `GHSA-46wh-3698-f2cx`, `GHSA-4hjq-9h5c-252j`,
`GHSA-5423-jcjm-2gpv`, `GHSA-gv8r-9rw9-9697`). They are listed and not ranked.

Nothing in this set is in KEV, so the exposure score decided the order.
Under the week 1 rule (EPSS only), OpenC3 `CVE-2025-68271` (CVSS 10.0, EPSS
0.6%, unauthenticated remote code execution) was 28th, behind Redis
`CVE-2025-49844` at EPSS 83.2%. With COSMOS marked on the command path, that
CVE is 3rd. The two above it are the same class of bug on Yamcs, which is
also on the command path. Redis stays 4th: the use-after-free is real and
the EPSS is high, and the sample does not flag Redis as exposed, so it gets
no severity boost.

| Rank | CVE | Score | EPSS | CVSS | Where | Why this score | SPARTA v0 |
|---|---|---|---|---|---|---|---|
| 1 | CVE-2026-46562 | 100.9 | 0.9% | 9.8 | Yamcs | Command path +40, critical +25, unauthenticated (`PR:N`) +20, RCE (CWE-94) +15 | EX-0009, EX-0010, IA-0007.02 |
| 2 | CVE-2026-55559 | 100.8 | 0.8% | 9.8 | Yamcs | Same shape: command-path critical unauthenticated RCE (CWE-94) | EX-0009, EX-0010, IA-0007.02 |
| 3 | CVE-2025-68271 | 100.6 | 0.6% | 10.0 | OpenC3 COSMOS | Command path +40, critical +25, unauthenticated (`PR:N`) +20, RCE (CWE-95) +15 | EX-0009, EX-0010, IA-0007.02 |
| 4 | CVE-2025-49844 | 83.2 | 83.2% | — | Redis | EPSS only. Internal datastore, no exposure flag | EX-0009, EX-0009.03 |
| 5 | CVE-2026-44632 | 81.2 | 1.2% | 9.1 | Yamcs | Command path, critical, RCE. The CVSS vector is not `PR:N`, so no unauthenticated points | EX-0009, EX-0010, IA-0007.02 |
| 6 | CVE-2026-46621 | 81.0 | 1.0% | 9.1 | Yamcs | Same as rank 5 | EX-0009, EX-0010, IA-0007.02 |
| 7 | CVE-2026-77602 | 80.7 | 0.7% | 9.9 | OpenC3 COSMOS | Command path, critical, RCE. Summary says authenticated; vector is `PR:L` | EX-0009, EX-0010, IA-0007.02 |
| 8 | CVE-2026-55511 | 80.7 | 0.7% | 9.1 | Yamcs | Command path, critical, RCE, not unauthenticated | EX-0009, EX-0010, IA-0007.02 |
| 9 | CVE-2026-55565 | 80.6 | 0.6% | 9.9 | Yamcs | Command path, critical, RCE, not unauthenticated | EX-0009, EX-0010, IA-0007.02 |
| 10 | CVE-2026-65600 | 76.3 | 1.3% | 9.1 | Traefik | Internet-facing +30, critical +25, unauthenticated +20. Not classed as RCE | EX-0009, IA-0007 |

Ranks 5 through 9 share the code-injection crosswalk because their CWE is
CWE-94. Rank 10 is path traversal (CWE-22) on the internet-facing proxy, so
the crosswalk is EX-0009 and IA-0007, without the command-injection countermeasure
row's IA-0007.02. The full sentence for each rank is in the brief.

F Prime v4.1.1's 12 CVEs are the 2026 flight-software advisories (file
uplink, hub, sequencer), not the older PyPI `fprime` 3.4.3 command-injection
records. Those were fixed before this tag, and the matcher did not pull them
in.

22 of the 82 CVEs had only weakness ids outside the v0 list, so the SPARTA
column is blank for them. That is deliberate.

The sample run did not do a second NVD lookup per CVE, so some rows have no
CVSS. The app can fill CVSS from NVD under the same rate limit as kevbrief.
KEV and EPSS do not wait on it.

## SPARTA and SPD-5

SPARTA's working-with page publishes the knowledge base as STIX 2.1. The
bundle used here is `https://sparta.aerospace.org/download/STIX?f=latest`,
retrieved 2 December 2026, SPARTA **v4.0.1** (bundle modified 5 October 2026).
`data/sparta/catalog.json` is a slim extract: technique and countermeasure
ids, names, tactics, a shortened description, the official URL, and the
countermeasure-to-technique links. It is not a second copy of the prose.

`data/cwe_sparta_v0.yaml` is the crosswalk. It is hand-curated for this
project. It is not published by The Aerospace Corporation, CISA, or FIRST.
The SPD-5 strings cite section 4 of the 4 September 2020 memorandum
(positive control and link protection in 4(b)(i), ground-system practice and
patching in 4(b)(iv), intrusion detection in 4(b)(v), supply chain in
4(b)(vi)). They are a reading of which principle the weakness class most
directly bears on, not an official crosswalk.

## Run it locally

Requires Python 3.11 or newer.

```bash
git clone https://github.com/redhat1032/kevbrief-space.git
cd kevbrief-space
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\activate
pip install -r requirements.txt
streamlit run app.py
```

The page loads the sample inventory and matches it. Upload a YAML or CSV file
to use a different one. The news section underneath is the original kevbrief
briefing.

Optional: an [NVD API key](https://nvd.nist.gov/developers/request-an-api-key)
raises the CVSS lookup budget.

```bash
export NVD_API_KEY=your-key
```

On Streamlit Community Cloud, put `NVD_API_KEY = "your-key"` in the app's
Secrets. Top-level secrets are exposed as environment variables.

The text brief, without the news feeds:

```bash
python -m kevbrief.brief data/sample_inventory.yaml
python -m kevbrief.brief data/sample_inventory.yaml --report ./brief
python -m kevbrief.brief path/to/inventory.csv --json
```

`--report DIR` writes `kevbrief-space-patch-brief.md` and
`kevbrief-space-patch-brief.html`. The HTML file is what you print: page one
is the summary and the top 10, page two is the reason and the SPARTA mapping.

## Tests

```bash
pip install -r requirements-dev.txt
pytest -q
```

The tests run offline. `tests/test_demo.py` replays the pinned snapshot with
the network blocked and checks that the committed brief matches. Feed fixtures
cover the news path. Inventory, advisory
matching, the version-range check, the NVD fallback, and the SPARTA crosswalk
have their own tests, including a check that every countermeasure in v0 is
actually linked to one of its techniques in the cached bundle. GitHub Actions
runs them on Python 3.11, 3.12, and 3.13.

## Project layout

| Path | Purpose |
|---|---|
| `app.py` | Streamlit UI |
| `kevbrief/inventory.py` | YAML and CSV inventory |
| `kevbrief/advisories.py` | OSV, GitHub Security Advisories, NVD CPE fallback |
| `kevbrief/rank.py` | Exposure score and the sentence that explains it |
| `kevbrief/report.py` | Two-page Markdown brief and print-ready HTML |
| `kevbrief/sparta.py` | SPARTA extract and the v0 crosswalk |
| `kevbrief/brief.py` | Assemble the brief and the CLI, including `--report` |
| `kevbrief/demo.py` | Replay or refresh the pinned sample in `examples/2026-12-02/` |
| `examples/2026-12-02/` | Dated public snapshot: KEV, EPSS, advisories, and the two-page brief |
| `kevbrief/enrich.py` | KEV, EPSS, paced NVD lookups, patch-priority ordering |
| `kevbrief/feeds.py` | News feeds |
| `kevbrief/display.py` | Formatting and the HTML tables |
| `data/sample_inventory.yaml` | Public sample inventory |
| `data/sparta/catalog.json` | Slim extract of SPARTA STIX v4.0.1 |
| `data/cwe_sparta_v0.yaml` | Hand-curated CWE crosswalk |
| `tests/` | pytest suite and recorded feed fixtures |

## Limitations

- **The exposure flags are declarations.** A component is on the command
  path, or internet-facing, only because the inventory says so. Leaving both
  false is the safe default: the row is then ranked on EPSS.
- **The sample is not a bill of materials.** Redis 7.2.7 is one published
  release on the floating `7.2-alpine` tag COSMOS names. Traefik 3.3.5's
  count includes Go module advisories OSV attaches to
  `github.com/traefik/traefik/v3`. Read the advisory before treating every
  row as a hole in the ground system.
- **No match is not a clean scan.** cFS v7.0.1 and GNU Radio v3.10.12.0 had
  no public package advisory and, for GNU Radio, no NVD CPE hit. That does
  not mean the code has no vulnerabilities.
- **CISA KEV is the authority** on known exploitation. On this sample run it
  was empty for the matched CVEs. A low EPSS score does not mean a CVE is
  safe to ignore. KEV due dates are deadlines for US federal agencies under
  BOD 22-01.
- **The SPARTA column is v0.** It is a kevbrief-space reading of public
  technique ids. It is not an Aerospace mapping, and a blank cell means the
  CWE is not in the file.
- **NVD CPE search is the fallback only.** It is rate limited. CVSS may be
  missing until a later reload.
- **Keyword tags on the news section are a rough guide**, not classification.

## Credits

Built on [kevbrief](https://github.com/redhat1032/kevbrief) by Douglas Weant.
Vulnerability data from [OSV.dev](https://osv.dev), the
[GitHub Advisory Database](https://github.com/advisories),
[CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog),
[FIRST EPSS](https://www.first.org/epss/), and the [NVD](https://nvd.nist.gov/).
This product uses the NVD API but is not endorsed or certified by the NVD.
SPARTA is published by The Aerospace Corporation; the v0 crosswalk is not.
Space Policy Directive-5 is the 4 September 2020 memorandum "Cybersecurity
Principles for Space Systems." News content belongs to its publishers.

## License

MIT. See [LICENSE](LICENSE).
