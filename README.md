# kevbrief-space

**A patch-priority brief for small-satellite ground-segment software.**

kevbrief reads security news, pulls out the CVE ids, and ranks them with the
[CISA Known Exploited Vulnerabilities catalog](https://www.cisa.gov/known-exploited-vulnerabilities-catalog)
and [FIRST EPSS](https://www.first.org/epss/). It cannot know what software a
ground segment runs. News mentions are not an inventory.

kevbrief-space starts from that inventory. You list the ground and flight
software and the versions, and it matches public advisories to those
packages. The CVEs that come back are ranked with the same KEV-then-EPSS
order as kevbrief. A small hand-curated crosswalk, marked v0, points the
weakness class at a technique and a countermeasure in the Aerospace
Corporation's [SPARTA](https://sparta.aerospace.org) framework, and notes
which principle in [Space Policy Directive-5](https://www.presidency.ucsb.edu/documents/memorandum-cybersecurity-principles-for-space-systems)
that class bears on.

This is week 1 of that tool. The original news briefing is still in the page,
under the inventory. Weeks 2 to 4 are in [ROADMAP.md](ROADMAP.md).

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
4. **Ranking is unchanged.** KEV first (known ransomware use, then newest
   additions), then EPSS, then CVSS when a score came back with the advisory.
5. **SPARTA v0.** Techniques and countermeasures are a slim extract of the
   published STIX 2.1 bundle, cached in the repo. The CWE crosswalk is
   hand-curated and checked against that extract: a countermeasure is listed
   only when the bundle relates it to one of the techniques in the same row.
   CWEs that are not in the file are left blank. v0 does not walk up the CWE
   parent tree, and it does not invent a technique id.

An advisory that has no CVE id is shown as that advisory. It is not given a
made-up CVE, and it is not ranked with KEV or EPSS.

## Sample inventory

`data/sample_inventory.yaml` (and the same rows in `data/sample_inventory.csv`)
is public software only:

| Component | Version | Why this row |
|---|---|---|
| OpenC3 COSMOS | RubyGems `openc3` 6.6.0 | Published gem (2025-07-08) of the open-source command and telemetry server |
| Yamcs | Maven `org.yamcs:yamcs-core` 5.10.0 | Published mission-control framework |
| NASA cFS | git tag `v7.0.1` | Core Flight System bundle, integrated on the ground |
| F Prime | git tag `v4.1.1` | Flight-software framework and its ground data system |
| GNU Radio | git tag `v3.10.12.0` | Ground-station signal processing. No PyPI, Debian, or Ubuntu OSV package under this name, so the git repo is queried and the NVD CPE is the fallback |
| Redis | git tag `7.2.7` | COSMOS v6.6.0 pins `redis:7.2-alpine`, a floating minor tag. 7.2.7 is a published release on that line, not a claim about every 7.2 image |
| MinIO | `RELEASE.2025-06-13T11-33-47Z` | The image tag in `openc3-minio/Dockerfile` at COSMOS v6.6.0 |
| Traefik | Go module `github.com/traefik/traefik/v3` 3.3.5 | The image tag in `openc3-traefik/Dockerfile` at COSMOS v6.6.0 |

## Sample run (2 December 2026)

```bash
python -m kevbrief.brief data/sample_inventory.yaml
```

That command queried OSV, the GitHub Advisory Database, and (for GNU Radio)
NVD, then the CISA KEV catalog and FIRST EPSS. Nothing here was typed in by
hand. Advisories move, and EPSS is recomputed, so a later run will differ.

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

Because nothing was in KEV, EPSS decided the order. The top of the list:

| Rank | CVE | EPSS | Where | What the advisory says | SPARTA v0 |
|---|---|---|---|---|---|
| 1 | CVE-2025-49844 | 83.2% | Redis 7.2.7 | Lua use-after-free, possible remote code execution | EX-0009, EX-0009.03 |
| 2 | CVE-2025-32023 | 6.5% | Redis 7.2.7 | Out-of-bounds write in HyperLogLog commands | EX-0009, EX-0009.03 |
| 3 | CVE-2025-46817 | 3.9% | Redis 7.2.7 | Integer overflow in Lua library commands | EX-0009, EX-0009.03 |
| 4 | CVE-2026-44596 | 1.7% | Yamcs 5.10.0 | No rate limit on the authentication endpoint | EX-0003, IA-0007, DE-0004 |
| 5 | CVE-2026-55552 | 1.6% | Yamcs 5.10.0 | Unauthenticated directory traversal | EX-0009, IA-0007 |

CVSS, when the advisory carried a number, does not override a higher EPSS.
That is the kevbrief order, kept on purpose. Two examples from this run:
OpenC3 COSMOS `CVE-2025-68271` (unauthenticated remote code execution, CVSS
10.0, EPSS 0.6%, CWE-95) ranked 28th, and `CVE-2026-77601` (authenticated OS
command injection via the `pypi_url` setting, CVSS 8.8, CWE-78) ranked 34th.
Both map to the code-injection row of the crosswalk (EX-0009, EX-0010,
IA-0007.02). Yamcs has several authenticated remote-code-execution advisories
in the same band, including `CVE-2026-46562` and `CVE-2026-46621`.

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
python -m kevbrief.brief path/to/inventory.csv --json
```

## Tests

```bash
pip install -r requirements-dev.txt
pytest -q
```

The tests run offline. Feed fixtures cover the news path. Inventory, advisory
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
| `kevbrief/sparta.py` | SPARTA extract and the v0 crosswalk |
| `kevbrief/brief.py` | Rank matched CVEs and the `python -m kevbrief.brief` command |
| `kevbrief/enrich.py` | KEV, EPSS, paced NVD lookups, patch-priority ordering |
| `kevbrief/feeds.py` | News feeds |
| `kevbrief/display.py` | Formatting and the HTML tables |
| `data/sample_inventory.yaml` | Public sample inventory |
| `data/sparta/catalog.json` | Slim extract of SPARTA STIX v4.0.1 |
| `data/cwe_sparta_v0.yaml` | Hand-curated CWE crosswalk |
| `tests/` | pytest suite and recorded feed fixtures |

## Limitations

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
