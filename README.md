# APTHunter

<img src="assets/apthunter-icon.svg" width="72" alt="APTHunter icon">

[![Tests](https://github.com/feedphantom/APTHunter/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/feedphantom/APTHunter/actions/workflows/ci.yml) [![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

APTHunter is a Python CLI and Streamlit app for exploring threat groups and related information in the public MITRE ATT&CK Enterprise dataset. It supports group search, country and sector filters, technique and software exploration, statistics, and CSV export.

## Part of the Hunter suite

APTHunter is one of seven local-first CTI tools that exchange findings as `hunter.bundle/v1` bundles. The rest of the suite:

- [HunterSuite](https://github.com/feedphantom/HunterSuite) — launcher, shared search and backups for the suite
- [InfoHunter](https://github.com/feedphantom/InfoHunter) — on-demand OSINT for domains, emails and usernames
- [WatchHunter](https://github.com/feedphantom/WatchHunter) — public-source monitoring and alerts
- [DetectionHunter](https://github.com/feedphantom/DetectionHunter) — Windows/Sysmon log review and indicator matching
- [CaseHunter](https://github.com/feedphantom/CaseHunter) — local investigation cases and evidence
- [ReverseHunter](https://github.com/feedphantom/ReverseHunter) — static triage of PE/ELF/Mach-O files and sandbox-report ingest; samples are never executed

See the [end-to-end demo](https://github.com/feedphantom/HunterSuite/tree/main/examples/demo) for a synthetic case that walks through all seven tools. Releases: [APTHunter releases](https://github.com/feedphantom/APTHunter/releases) · [HunterSuite releases](https://github.com/feedphantom/HunterSuite/releases).

On macOS/Linux, start it with `bash run.sh` (equivalent of `run.ps1` on Windows; `bash run.sh --install-only` only prepares `.venv`). It serves on `http://127.0.0.1:8501`. For a reproducible install of the pinned stack, `requirements-lock.txt` freezes the full dependency set (see the header of that file for the Python versions it covers); `requirements.txt` remains the direct-dependency list.

## Dashboard preview

![APTHunter dashboard showing the sidebar navigation, group filters, MITRE reference, and InfoHunter news link](assets/apthunter-overview.png)

![APTHunter second view](assets/apthunter-second-view.png)

The sidebar organizes the explorer into sections such as Groups, World Map, APT Activity, Compare, Relationships, and ATT&CK. Group cards link to MITRE and can open InfoHunter with the group's name and aliases ready for a news search.

## Features

- Spanish/English web interface: the sidebar **🌐 Idioma / Language** selector switches every view, table heading and the case handoff, like the rest of the Hunter suite. Spanish is the default.
- Search groups by name or alias and filter by country or sector.
- Combine multiple countries, sectors, and techniques, or narrow by ATT&CK group ID. The filters are reflected in the page URL so a search can be bookmarked or shared.
- Compare up to five groups, including their common and unique techniques.
- Export ATT&CK Navigator layers (layer format 4.5) from a group, a group comparison, or ReverseHunter technique leads — each layer records its origin and export date — and check Sigma detection coverage against them, with gaps marked.
- Follow relationships from a group to techniques, malware, tools, and campaigns, then see other groups connected to an entity.
- Explore ATT&CK tactics, techniques, mitigations, malware, tools, and campaigns.
- Review group descriptions, aliases, relationships, and MITRE references.
- Export filtered groups as CSV, JSON, or a standalone HTML report from the web app. The CLI exports the shared CSV schema.
- Check for dataset changes, update the local copy after validation, and diff the retained previous snapshot against the current one: added, removed, and modified groups, techniques, malware, tools, and campaigns, with counts per type and per-object detail (name, ATT&CK ID when present, and the fields that changed).
- Browse MITRE ATT&CK Enterprise, Mobile, and ICS. Domain snapshots download on first selection and can be used offline afterward.
- Explore CISA's Known Exploited Vulnerabilities catalog and look up CVEs in the NVD, official CVE List, and FIRST EPSS.
- Optionally search Malpedia actors and malware families when an API token is configured.
- Display a world map of MISP country attributions matched to ATT&CK groups, with references and source confidence.
- Import a small local CSV or JSON file for a session-only view, clearly labeled as user-provided data.

## Requirements

- Python 3.10 or newer
- pip

## Install

```bash
python -m venv .venv
```

Activate the environment on macOS/Linux:

```bash
source .venv/bin/activate
```

On Windows PowerShell:

```powershell
.venv\Scripts\Activate.ps1
```

Install dependencies:

```bash
python -m pip install -r requirements.txt
```

## Run the web app

```bash
streamlit run app.py
```

APTHunter binds to `127.0.0.1:8501` by default. The sidebar's **Aplicaciones de la suite** / **Suite applications** expander links to the other apps, which must be started separately before opening their links.

The web interface is available in Spanish (default) and English via the sidebar **🌐 Idioma / Language** selector; switching language keeps the current view and filters, and Navigator layer names/comments follow the selected language. Honestly scoped: dataset and source content (ATT&CK descriptions, EuRepoC/MISP/CISA records, public-source references) is shown as published, mostly in English; the CLI, the shared CSV export schema and low-level data-source error messages remain in Spanish.

| Application | Default local URL | URL override in APTHunter |
| --- | --- | --- |
| APTHunter | `http://127.0.0.1:8501` | — |
| InfoHunter | `http://127.0.0.1:8504` | `INFOHUNTER_URL` |
| WatchHunter | `http://127.0.0.1:8510` | `WATCHHUNTER_URL` |
| DetectionHunter | `http://127.0.0.1:8511` | `DETECTIONHUNTER_URL` |
| CaseHunter | `http://127.0.0.1:8512` | `CASEHUNTER_URL` |

URL overrides accept HTTP or HTTPS addresses without embedded credentials. Invalid overrides fall back to the default local URL.

Choose Enterprise, Mobile, or ICS in the sidebar. The app reads each domain from its own file under `data/`; each domain is downloaded and validated on first use. The sidebar shows the dataset spec version and a short content fingerprint. Select **Comprobar actualizaciones** / **Check for updates** to fetch and validate the selected MITRE bundle. APTHunter offers an update whenever the actual bundle content differs, including when its spec version has not changed. The **Dataset** view shows the local copy at a glance — domain, spec version, download date (recorded in a `data/<domain>.meta.json` sidecar when the bundle is saved; older copies without a sidecar show the local file date, labelled as such), age with a staleness warning after 90 days, size, fingerprint, active counts per type (groups, techniques, malware, tools, campaigns, tactics, mitigations, relationships) plus revoked/deprecated totals, and the retained previous snapshot with its diff totals. Checking for an update from that view downloads and validates the MITRE bundle, shows the change summary (added/removed/changed per type and spec version change) as a preview, and only then offers **Apply update**. Before replacing the local file, it retains the previous domain snapshot; the **Cambios** / **Changes** tab diffs the two local snapshots by STIX ID, entirely offline. It shows added/removed/modified totals and counts per type for groups, techniques, malware, tools, and campaigns, plus a filterable detail table with each object's name, ATT&CK ID (when the object carries one), previous name for renames, and the top-level fields that changed; changes to other STIX objects (relationships, mitigations, tactics, ...) are summarized in a single line. A change that only bumps the STIX `modified` timestamp is not counted as a modification. Until the dataset has been updated once there is no previous snapshot, and the tab says so instead of reporting the whole dataset as added.

The **Navigator y cobertura** / **Navigator & coverage** view exports an [ATT&CK Navigator](https://mitre-attack.github.io/attack-navigator/) layer (JSON, layer format 4.5) from three sources: one group's documented techniques, a comparison of two to five groups (each technique scored by how many of the compared groups use it), or a technique list typed in or imported from a ReverseHunter `hunter.bundle/v1` export. The same downloads are offered from the **Comparar** / **Compare** and **Técnicas → grupos** / **Techniques → groups** views. Techniques that are not in the local dataset are still exported, without a tactic, so a lead is never silently dropped. Only techniques the selected view already shows are exported, and every layer records where they came from and when it was exported: the origin and export date appear in the layer description, the layer metadata, and each technique's comment and metadata, in the interface language selected in the sidebar (Spanish by default). When the local bundle carries an `x-mitre-collection` object, its ATT&CK release version is written to `versions.attack`; bundles without one (such as the legacy mitre/cti download) leave that field out rather than guessing a release from the STIX spec version, so Navigator opens those layers on its default matrix. A layer shows documented technique use; it is investigative context, not attribution of any operation.

The same view checks detection coverage: upload Sigma rules (`.yml`/`.yaml`, multi-document files included, or a JSON export with `tags`) such as DetectionHunter's experimental Sigma rules, and APTHunter compares their `attack.t####[.###]` tags against the target techniques entirely locally — rules are never executed or sent anywhere. A technique is **covered** when a rule carries its exact tag or its parent technique's tag, **partial** when only sub-technique tags exist for a parent target, and a **gap** when no supplied rule is tagged with it; tactic-only tags (`attack.execution`, …) never count as technique coverage. The view shows covered/partial/gap counts, a per-tactic breakdown, the matching rule titles as evidence, and downloads for a colour-coded Navigator coverage layer and a JSON report. Limits, honestly: parsing is tag-based and dependency-free, so Sigma YAML is not validated and detection logic is not evaluated — a tag is the rule author's claim and does not prove the rule would fire on real telemetry, and coverage says nothing about log sources, rule quality, or techniques nobody tagged.

The **Técnicas → grupos** / **Techniques → groups** view answers the reverse question for ReverseHunter leads: given ATT&CK technique IDs (typed, arrived via `?view=techniques&techniques=T1055,T1547.001`, or imported from a ReverseHunter `hunter.bundle/v1` export), it lists the known groups documented as using them, ordered by overlap, with exact vs parent-technique matches marked. It is investigative context, never automatic attribution. The new file is written atomically so a failed update does not replace the current copy.

If the local bundle is missing or invalid, the app offers to download a validated copy. Network access is required only for this initial download and update checks.

## Optional sources and credentials

- **CISA KEV:** The Vulnerabilities tab downloads CISA's public JSON catalog when requested. Loading it also caches it locally (`data/cisa-kev.json`) and indexes it in the suite global search (`kev:<CVE-ID>`), alongside ATT&CK groups, techniques and software from the local Enterprise dataset (`attack-group:`/`attack-technique:`/`attack-software:`); HunterSuite refresh re-reads those local files offline and prunes only namespaces whose source enumeration is complete. KEV therefore needs one explicit prior load, and Mobile/ICS domains are not indexed.
- **NVD, CVE List, and EPSS:** Submit an individual CVE ID to read its NVD enrichment, official CVE JSON record, and daily FIRST EPSS probability/percentile. EPSS is a predictive score, not confirmation of exploitation. NVD works without an API key at a lower request limit. To configure one, set `NVD_API_KEY` in the environment before starting Streamlit.
- **Malpedia:** The API requires a personal token. Generate one in Malpedia settings, then set `MALPEDIA_API_TOKEN` in the environment before starting Streamlit. APTHunter does not store or display the token.
- **World map:** The Map tab loads the public MISP Galaxy Threat Actor cluster on request and caches it for 24 hours. MISP actor entries are joined to ATT&CK group IDs where possible, using exact unambiguous aliases only as a fallback. Country values are analytical attributions from MISP; they do not represent observed operator locations or attack origins/destinations. References and MISP confidence are shown alongside each match.
- **APT activity timeline:** The Activity tab loads the EuRepoC global cyber incident snapshot on request, matches explicit unambiguous group names and aliases in incident titles, descriptions, and initiator names, and displays the incident date, target country, source references, and a timeline/map. These are candidate textual matches, not independently verified APT attributions. Target countries, initiator countries, and settled attribution fields are kept separate. The snapshot is released under **CC BY-NC 4.0**, so this integration is for non-commercial use; APTHunter downloads it in memory and does not save or redistribute the CSV. For newer events, the tab links to the UMD GoTech Cyber Events Database.
- **InfoHunter news search:** Each APT group card can open InfoHunter's News tab with the group name and aliases prefilled. The search starts only after the user presses the search button in InfoHunter. By default APTHunter links to `http://127.0.0.1:8504`; set `INFOHUNTER_URL` if InfoHunter runs elsewhere.
- **User data:** The Data tab accepts CSV and JSON files up to 5 MB and 20,000 records. These records remain separate from MITRE attribution and are not written to disk by APTHunter.

PowerShell examples for the current terminal session:

```powershell
$env:NVD_API_KEY = "your-nvd-key"
$env:MALPEDIA_API_TOKEN = "your-malpedia-token"
streamlit run app.py
```

For the APTHunter-to-InfoHunter news link, run both apps in separate terminals. Start InfoHunter from its own directory on port 8504 with `streamlit run app.py --server.port 8504`; APTHunter can use its default URL or `INFOHUNTER_URL` can point to a different InfoHunter address.

## Run the CLI

Start the interactive menu:

```bash
python apt_hunter.py
```

Or run a search directly:

```bash
python apt_hunter.py --country Spain
python apt_hunter.py --alias APT29
python apt_hunter.py --sector energy
python apt_hunter.py --country Spain --sector energy
python apt_hunter.py --country Spain --export-csv spain-groups.csv
```

Search text matches group names and aliases without case sensitivity. Country and sector filters match the dataset's listed values without case sensitivity. Multiple selected values within a filter are combined as alternatives; different filter categories narrow the results together. The web app stores the selected ATT&CK domain and current filters in the URL query string for bookmarking or sharing.

## Data and interpretation

APTHunter uses the MITRE ATT&CK STIX bundles for Enterprise, Mobile, and ICS. Country and sector filters use fields present in each group record; they do not infer targeting from descriptions. Dataset coverage varies, so missing values mean the source does not provide that field. Change history compares only the current bundle and the immediately previous local snapshot, matched by STIX ID; it is a local content diff, not a MITRE release changelog, and objects that MITRE deprecates or revokes appear as modified rather than removed while they remain in the bundle.

Relationships and attributions shown by the app reflect the source dataset. They are not independent confirmation that an operation or group attribution is correct. CVE records and CISA KEV entries are shown as separate vulnerability evidence and are not automatically attributed to an ATT&CK group. Follow the source references and consult other primary sources before relying on an attribution.

The data sources are [MITRE ATT&CK](https://attack.mitre.org/resources/attack-data-and-tools/), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), the [NVD API](https://nvd.nist.gov/developers/vulnerabilities), the [CVE List](https://github.com/CVEProject/cvelistV5), [FIRST EPSS](https://www.first.org/epss/data), [MISP Galaxy](https://github.com/MISP/misp-galaxy), [EuRepoC Global Dataset](https://zenodo.org/records/14965395) (CC BY-NC 4.0; non-commercial use), the [UMD GoTech Cyber Events Database](https://cybereventsdatabase.org/), [GDELT DOC API](https://blog.gdeltproject.org/gdelt-doc-2-0-api-debuts/) via InfoHunter, and optionally [Malpedia](https://malpedia.caad.fkie.fraunhofer.de/usage/api). ATT&CK datasets are fetched from the official `mitre/cti` repositories. Their branches can change over time; APTHunter displays a content fingerprint so users can distinguish local dataset copies. Domain snapshots are not checked in; they download on first use and are then kept locally for offline use.

## Project structure

`app.py` is a thin shell (sidebar, dataset loading, dispatch, ~290
lines); the views live in `apt_hunter/ui/` (`groups.py`, `analysis.py`,
`catalog.py`, `intel.py`, plus `common.py` cached loaders/helpers and
`context.py` `ViewContext`). Dependencies are direct-only in
`requirements.txt`/`pyproject.toml`: `attackcti`, `taxii2-client` and
`stix2` were dropped because nothing imports them — the MITRE dataset
is downloaded as JSON with `requests` and parsed with the standard
library.


```text
app.py                  Streamlit web application
apt_hunter.py           Command-line interface
apt_hunter/
  core.py               Shared validation, loading, indexing, and normalization
  sources.py            CISA, EuRepoC, NVD, CVE List, Malpedia, and custom import adapters
  filters.py            Shared group filters
  reverse.py            Reverse technique-to-groups lookup for ReverseHunter leads
  navigator.py          ATT&CK Navigator layer export and Sigma coverage analysis
  output.py             Shared formatting, CSV schema, and HTML reports
data/
  choices.json          Common search choices
  enterprise-attack.json Downloaded ATT&CK Enterprise snapshot (not checked in)
tests/                  Regression tests for sources, data, filters, and UI
requirements.txt        Python dependencies
```

## Public sources and local case handoff

The **Fuentes** / **Sources** view adds two optional sources, loaded only after pressing **Consultar fuentes seleccionadas** / **Query selected sources**:

| Source | Content and primary documentation | Limits |
| --- | --- | --- |
| MISP Galaxy Ransomware | Cluster names, descriptions, aliases and source references from the [MISP repository](https://github.com/MISP/misp-galaxy/blob/main/clusters/ransomware.json), described in the [Galaxy documentation](https://github.com/MISP/misp-galaxy). | 8 MB, 10,000 parsed clusters; no account or API key. |
| CERT-EU Threat Intelligence | Recent public reports from the [official RSS feed](https://cert.europa.eu/publications/threat-intelligence-rss) and [publication catalogue](https://cert.europa.eu/publications). Article bodies are not fetched. | 2 MB, 300 RSS entries; no account or API key. |

Downloads use verified TLS, 5-second connect and 15-second read timeouts, an elapsed-time check while streaming, and refuse redirects. Each source reports its own failure. Search the loaded metadata locally; the display and handoff share the same explicit 25/100/500-result limit. A mention, alias or reference does not establish an incident, identity or attribution.

Group cards (first 10 shown) and the consulted or exactly filtered CVE show a **«Ya visto en la suite» / “Already seen in the suite”** panel: prior mentions of the group name + first aliases (max 5 entities) or the CVE in the shared local index, via hunter-shared `find_prior_mentions`. It is a read-only, offline lead — never automatic attribution — excludes APTHunter's own indexed rows, and stays an honest empty panel when the index does not exist yet.

Visible **Grupos** / **Groups** and **Fuentes** / **Sources** results publish a local search index and offer **Añadir al expediente** / **Add to case**, selecting a case published by CaseHunter. Delivery is saved locally and imported when CaseHunter is running. Public-source results can also be downloaded as `hunter.bundle/v1`. The portable contract preserves stable IDs, title, source URL, observed date, publication date when known, entities, severity, kind and evidence references. ATT&CK group references do not invent an event date or country attribution.

The shared exchange defaults to the sibling `HunterSuite/data` directory; set `HUNTER_SUITE_DIR` to use another directory (tests use temporary directories). The sidebar links to the local workspace at `http://127.0.0.1:8500`; override `HUNTERSUITE_URL` when needed. The hub and case application are started separately. No source download runs at startup.

Endpoint verification on 2026-12-02 returned HTTP 200: MISP 1,957,368 bytes and CERT-EU 6,895 bytes. Availability and rate limits may change.

## Tests

Run the data and Streamlit interface regression tests with:

```bash
python -m unittest discover -s tests -v
```

The GitHub Actions workflow runs the test suite and compiles the Python files on pushes and pull requests. The interface tests use Streamlit's `AppTest` runner to check that the tabs render and a group search updates the results.

## Contributing

Bug reports and pull requests are welcome. Keep the web app and CLI on the shared data model and CSV schema. Add or update a regression test when changing data normalization, relationships, filters, or exports. Run the test command above before opening a pull request.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the full ground rules (local-first, no automatic attribution, synthetic data only, ES/EN strings) and PR checklist. Security reports follow [SECURITY.md](SECURITY.md): private first, synthetic reproducers only.

## Quality checks / Comprobaciones de calidad

Lint (ruff) and a coverage threshold (55%, a ratchet set
below the measured baseline) are configured in `pyproject.toml`; the
bundle contract tests (`tests/test_bundle_contract.py`, synthetic and
offline) check that this tool's `hunter.bundle/v1` output is accepted by
CaseHunter/HunterSuite. Dev tools: `python -m pip install -r
requirements-dev.txt`, then `python -m ruff check .` and
`python -m coverage run -m unittest discover -s tests &&
python -m coverage report`. Details, limits (E501/`ruff format` not yet
enforced) and the applied CI workflow: [docs/quality.md](docs/quality.md).

Lint (ruff) y umbral de cobertura (55%, trinquete por
debajo de la línea base medida) están en `pyproject.toml`; los tests de
contrato del bundle (`tests/test_bundle_contract.py`, sintéticos y sin
red) comprueban que la salida `hunter.bundle/v1` de esta herramienta la
aceptan CaseHunter/HunterSuite. Detalle y workflow exacto pendiente de
aplicar por la web de GitHub: [docs/quality.md](docs/quality.md).

## Credits and license

APTHunter uses [MITRE ATT&CK](https://attack.mitre.org/), [Streamlit](https://streamlit.io/), and Python libraries listed in `requirements.txt`.

The project is distributed under the MIT License. See [LICENSE](LICENSE).
