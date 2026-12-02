<<<<<<< HEAD
# 🕵️ APTHunter

APTHunter is a Python command-line and Streamlit application for exploring threat groups and related data from the public [MITRE ATT&CK Enterprise dataset](https://attack.mitre.org/).

The web app lets you search groups by name or alias, narrow results by country and sector, explore tactics, techniques, malware, tools, and campaigns, view statistics, and download filtered results as CSV. The CLI supports group filters and CSV export.

## Features

- Search ATT&CK groups by country, alias, or targeted sector.
- Review group aliases, descriptions, tactics, techniques, sectors, and MITRE references.
- Browse ATT&CK tactics and techniques, including technique mitigations.
- Explore documented malware, tools, and campaigns.
- View statistics for countries, techniques, malware, and sectors.
- Download filtered group results as CSV from the web app or CLI.

## Requirements

- Python and pip
- Dependencies listed in `requirements.txt`

## Setup

Run these commands from the repository root:

```bash
python -m venv .venv
source .venv/bin/activate
python -m pip install -r requirements.txt
```

On Windows, activate the environment with:
=======
# APTHunter

APTHunter is a Python CLI and Streamlit app for exploring threat groups and related information in the public MITRE ATT&CK Enterprise dataset. It supports group search, country and sector filters, technique and software exploration, statistics, and CSV export.

## Dashboard preview

![APTHunter dashboard showing the sidebar navigation, group filters, MITRE reference, and InfoHunter news link](assets/apthunter-overview.png)

The sidebar organizes the explorer into sections such as Groups, World Map, APT Activity, Compare, Relationships, and ATT&CK. Group cards link to MITRE and can open InfoHunter with the group's name and aliases ready for a news search.

## Features

- Search groups by name or alias and filter by country or sector.
- Combine multiple countries, sectors, and techniques, or narrow by ATT&CK group ID. The filters are reflected in the page URL so a search can be bookmarked or shared.
- Compare up to five groups, including their common and unique techniques.
- Follow relationships from a group to techniques, malware, tools, and campaigns, then see other groups connected to an entity.
- Explore ATT&CK tactics, techniques, mitigations, malware, tools, and campaigns.
- Review group descriptions, aliases, relationships, and MITRE references.
- Export filtered groups as CSV, JSON, or a standalone HTML report from the web app. The CLI exports the shared CSV schema.
- Check for dataset changes, update the local copy after validation, and review added, removed, and modified STIX objects against the previous snapshot.
- Browse MITRE ATT&CK Enterprise, Mobile, and ICS. Mobile and ICS snapshots download on first selection and can be used offline afterward.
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
>>>>>>> origin/main

```powershell
.venv\Scripts\Activate.ps1
```

<<<<<<< HEAD
=======
Install dependencies:

```bash
python -m pip install -r requirements.txt
```

>>>>>>> origin/main
## Run the web app

```bash
streamlit run app.py
```

<<<<<<< HEAD
The app reads the ATT&CK data from `data/enterprise-attack.json`. Use **Comprobar actualizaciones** in the sidebar to check for a newer ATT&CK spec version, then choose whether to update the local dataset. The app validates the downloaded bundle before replacing the file.
=======
APTHunter binds to `127.0.0.1:8501` by default. The sidebar's **Aplicaciones de la suite** expander links to the other apps, which must be started separately before opening their links.

| Application | Default local URL | URL override in APTHunter |
| --- | --- | --- |
| APTHunter | `http://127.0.0.1:8501` | — |
| InfoHunter | `http://127.0.0.1:8504` | `INFOHUNTER_URL` |
| WatchHunter | `http://127.0.0.1:8510` | `WATCHHUNTER_URL` |
| DetectionHunter | `http://127.0.0.1:8511` | `DETECTIONHUNTER_URL` |
| CaseHunter | `http://127.0.0.1:8512` | `CASEHUNTER_URL` |

URL overrides accept HTTP or HTTPS addresses without embedded credentials. Invalid overrides fall back to the default local URL.

Choose Enterprise, Mobile, or ICS in the sidebar. The app reads each domain from its own file under `data/`; Mobile and ICS are downloaded and validated on first use. The sidebar shows the dataset spec version and a short content fingerprint. Select **Comprobar actualizaciones** to fetch and validate the selected MITRE bundle. APTHunter offers an update whenever the actual bundle content differs, including when its spec version has not changed. Before replacing the local file, it retains the previous domain snapshot; the **Cambios** tab compares snapshots by STIX ID. The new file is written atomically so a failed update does not replace the current copy.

If the local bundle is missing or invalid, the app offers to download a validated copy. Network access is required only for this initial download and update checks.

## Optional sources and credentials

- **CISA KEV:** The Vulnerabilities tab downloads CISA's public JSON catalog when requested.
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
>>>>>>> origin/main

## Run the CLI

Start the interactive menu:

```bash
python apt_hunter.py
```

<<<<<<< HEAD
Or pass a filter directly:

```bash
python apt_hunter.py --country Russia
python apt_hunter.py --alias APT29
python apt_hunter.py --sector energy
```

Filters can be combined. For example, search for groups matching both country and sector:

```bash
python apt_hunter.py --country Russia --sector government
```

Export the matching groups to CSV:

```bash
python apt_hunter.py --country Russia --export-csv russia-groups.csv
```

Use `python apt_hunter.py --help` to see the available options.

## Data and interpretation

APTHunter uses MITRE ATT&CK Enterprise data. Country and sector filters use the corresponding fields in each group record; they do not infer targeting from a group's description. Coverage varies by group, so missing country or sector values mean the dataset does not provide that field.

Relationships and attributions shown by the app reflect the source dataset. They are not independent confirmation that an operation or group attribution is correct. Check the linked MITRE ATT&CK pages and other primary sources before relying on the information.
=======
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

APTHunter uses the MITRE ATT&CK STIX bundles for Enterprise, Mobile, and ICS. Country and sector filters use fields present in each group record; they do not infer targeting from descriptions. Dataset coverage varies, so missing values mean the source does not provide that field. Change history compares only the current bundle and the immediately previous local snapshot.

Relationships and attributions shown by the app reflect the source dataset. They are not independent confirmation that an operation or group attribution is correct. CVE records and CISA KEV entries are shown as separate vulnerability evidence and are not automatically attributed to an ATT&CK group. Follow the source references and consult other primary sources before relying on an attribution.

The data sources are [MITRE ATT&CK](https://attack.mitre.org/resources/attack-data-and-tools/), [CISA KEV](https://www.cisa.gov/known-exploited-vulnerabilities-catalog), the [NVD API](https://nvd.nist.gov/developers/vulnerabilities), the [CVE List](https://github.com/CVEProject/cvelistV5), [FIRST EPSS](https://www.first.org/epss/data), [MISP Galaxy](https://github.com/MISP/misp-galaxy), [EuRepoC Global Dataset](https://zenodo.org/records/14965395) (CC BY-NC 4.0; non-commercial use), the [UMD GoTech Cyber Events Database](https://cybereventsdatabase.org/), [GDELT DOC API](https://blog.gdeltproject.org/gdelt-doc-2-0-api-debuts/) via InfoHunter, and optionally [Malpedia](https://malpedia.caad.fkie.fraunhofer.de/usage/api). ATT&CK datasets are fetched from the official `mitre/cti` repositories. Their branches can change over time; APTHunter displays a content fingerprint so users can distinguish local dataset copies. The Enterprise snapshot is checked in for offline startup; other domains download on first use.
>>>>>>> origin/main

## Project structure

```text
app.py                  Streamlit web application
apt_hunter.py           Command-line interface
apt_hunter/
<<<<<<< HEAD
  core.py               ATT&CK data loading and group normalization
  filters.py            Group filters
  output.py             CLI output formatting
data/
  choices.json          Common search choices
  enterprise-attack.json ATT&CK Enterprise dataset snapshot
requirements.txt        Python dependencies
```

## Contributing

Bug reports and pull requests are welcome. For changes to filters or data handling, include a small reproducible example or test case where possible.

## Credits

- [MITRE ATT&CK](https://attack.mitre.org/) and the [MITRE ATT&CK Python Client](https://github.com/OTRF/ATTACK-Python-Client)
- [Streamlit](https://streamlit.io/)

## License

APTHunter is distributed under the MIT License. See [LICENSE](LICENSE).
=======
  core.py               Shared validation, loading, indexing, and normalization
  sources.py            CISA, EuRepoC, NVD, CVE List, Malpedia, and custom import adapters
  filters.py            Shared group filters
  output.py             Shared formatting, CSV schema, and HTML reports
data/
  choices.json          Common search choices
  enterprise-attack.json ATT&CK Enterprise dataset snapshot
tests/                  Regression tests for sources, data, filters, and UI
requirements.txt        Python dependencies
```

## Public sources and local case handoff

The **Fuentes** view adds two optional sources, loaded only after pressing **Consultar fuentes seleccionadas**:

| Source | Content and primary documentation | Limits |
| --- | --- | --- |
| MISP Galaxy Ransomware | Cluster names, descriptions, aliases and source references from the [MISP repository](https://github.com/MISP/misp-galaxy/blob/main/clusters/ransomware.json), described in the [Galaxy documentation](https://github.com/MISP/misp-galaxy). | 8 MB, 10,000 parsed clusters; no account or API key. |
| CERT-EU Threat Intelligence | Recent public reports from the [official RSS feed](https://cert.europa.eu/publications/threat-intelligence-rss) and [publication catalogue](https://cert.europa.eu/publications). Article bodies are not fetched. | 2 MB, 300 RSS entries; no account or API key. |

Downloads use verified TLS, 5-second connect and 15-second read timeouts, an elapsed-time check while streaming, and refuse redirects. Each source reports its own failure. Search the loaded metadata locally; the display and handoff share the same explicit 25/100/500-result limit. A mention, alias or reference does not establish an incident, identity or attribution.

Visible **Grupos** and **Fuentes** results publish a local search index and offer **Añadir al expediente**, selecting a case published by CaseHunter. Delivery is saved locally and imported when CaseHunter is running. Public-source results can also be downloaded as `hunter.bundle/v1`. The portable contract preserves stable IDs, title, source URL, observed date, publication date when known, entities, severity, kind and evidence references. ATT&CK group references do not invent an event date or country attribution.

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

## Credits and license

APTHunter uses [MITRE ATT&CK](https://attack.mitre.org/), [Streamlit](https://streamlit.io/), and Python libraries listed in `requirements.txt`.

The project is distributed under the MIT License. See [LICENSE](LICENSE).
>>>>>>> origin/main
