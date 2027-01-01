# Changelog

All notable changes to APTHunter are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).
See `RELEASING.md` for how a release is cut; tags and GitHub Releases are published on GitHub.

## [Unreleased]

### Fixed

- World map: removed the invalid `fetch_remote_attack_data.clear()`
  call that crashed MISP data refresh, themed the choropleth and
  country ranking for the dark UI, restored country labels in the
  ranking, and stopped listing every group in the map hover.

### Changed

- Release automation documented: a monthly workflow prepares the
  release PR from the `Unreleased` changelog entries (merge to
  publish; nothing is auto-merged), and a changelog check requires
  every PR to add its `Unreleased` entry (`no-changelog` label for
  docs/CI-only changes). `RELEASING.md` and the PR template updated
  to match; `release.yml` already creates the tag and GitHub
  Release on merge.

### Added

- «Ya visto en la suite» panel (tanda 4): group cards (first 10 shown)
  and the consulted/filtered CVE now check the shared local index for
  prior mentions of the group name + first aliases (max 5 entities) or
  the CVE, reusing hunter-shared `find_prior_mentions` /
  `render_prior_mentions` as InfoHunter does. Read-only, no network, no
  automatic attribution; the tool's own `attack-group:`/`kev:` rows are
  excluded, and a missing index renders an honest empty panel without
  creating anything. Limits: multi-word aliases only match when they
  are recorded as entities in the index (text mentions match single
  tokens), and groups beyond the first 10 cards need filtering first.

- Global-search coverage for techniques, software and CISA KEV
  (tanda 3): `apt_hunter/search_index.py` projects the local
  Enterprise dataset into the shared Hunter index under
  `attack-group:` (unchanged), `attack-technique:` and
  `attack-software:` (malware + tools), and the KEV catalog under
  `kev:<CVE-ID>` (severity `high` = known exploited, no incident
  attribution). Loading KEV in the UI now also caches it locally
  (`data/cisa-kev.json`, Git-ignored) and indexes it, so HunterSuite
  refresh can re-read it offline; the dataset screen gains an
  explicit index action (Enterprise only, to avoid mixing domain
  namespaces). Pruning is per namespace and only against a complete
  enumeration: absent/corrupt/capped sources are skipped, never
  pruned blind, and `public-intel:`/case rows are untouched.
  Limits: no new network — KEV needs one explicit prior load and
  ATT&CK the local dataset download; Mobile/ICS are not indexed.

### Changed

- `hunter-shared` pin bumped to v0.3.0 (full commit SHA): FTS5 search
  engine in the shared index (multi-term/phrase/prefix queries, accent
  folding, BM25 ranking, snippets, severity/kind/entity-type/case/date
  filters, facets and index pruning helpers). No behaviour change in
  this tool beyond the shared search index.

## [0.3.0] - 2026-12-19

### Changed

- `ui_states.py` moved into `hunter-shared` v0.2.0
  (`hunter_shared.ui_states`, pin bumped by full commit SHA); the
  local file is now a thin compatibility shim re-exporting it,
  like `hunter_common.py` / `hunter_bridge.py`. No behaviour
  change.

- Migration to the shared `hunter-shared` package (v0.1.1, pinned by
  full commit SHA in `requirements.txt`, `requirements-lock.txt` and
  `pyproject.toml`), following the DetectionHunter pilot:
  `hunter_common.py` and `hunter_bridge.py` are now thin
  compatibility shims re-exporting from `hunter_shared.common` /
  `hunter_shared.bridge` / `hunter_shared.ui`, including the suite
  branding helpers (`setup_page`, brand header/footer, icon/version
  resolution via this checkout as `base_dir`), so
  `shared_code_manifest.json` is retired in favour of a pin test.
  Bundle/index contract unchanged; rollback is reverting this change.
- Documentation cleanup after the `hunter-shared` migration:
  `RELEASING.md`, `CONTRIBUTING.md`, `docs/ui-accessibility.md`,
  `docs/quality.md` and the pull request template no longer describe
  the retired `shared_code_manifest.json` or vendored shared copies;
  they now describe the `hunter-shared` v0.1.1 pin (full commit SHA),
  the `hunter_common.py` / `hunter_bridge.py` shims, and
  `ui_states.py` as still vendored locally. No behaviour change.

### Added

- ATT&CK Navigator layers now record their provenance: the origin
  (group, comparison, selected techniques or Sigma coverage) and the
  export date are written to the layer description, the layer
  metadata, and every technique's comment and metadata, in the
  selected interface language (Spanish/English). Layer names,
  comments, descriptions and legends follow the language selector in
  every view that offers a layer download. When the local bundle
  carries an `x-mitre-collection` object, its ATT&CK release version
  populates `versions.attack`; otherwise the field is omitted instead
  of guessing a release from the STIX spec version. A local
  structural validator (`validate_navigator_layer`) checks layers
  against the public Navigator format; it does not contact Navigator.
- Suite visual polish: common dark theme, header/footer with version and suite link, and a per-tool SVG icon/favicon (shared crosshair system). README corrected to seven tools with release links; `run.sh` added for macOS/Linux plus `run.ps1` and `requirements-lock.txt` added.

- Dataset status screen (**💾 Dataset**): local MITRE copy version, date
  (download sidecar `data/<domain>.meta.json`, or the file date labelled
  as such for older copies), age/staleness warning, size, fingerprint,
  active counts per type and previous-snapshot diff totals. Update check
  shows a change-summary preview before applying; applying retains the
  previous snapshot as before. No network request happens until the user
  explicitly checks for an update.

- `CONTRIBUTING.md`, `SECURITY.md` (private reporting via GitHub's Security
  tab, synthetic reproducers only) and issue/PR templates.

## [0.2.0] - 2026-12-17

### Added

- Spanish/English web interface, matching the rest of the Hunter suite:
  a sidebar **🌐 Idioma / Language** selector (Spanish by default)
  translates every view, table heading, Navigator layer name/comment and
  the CaseHunter handoff. Internal view values are language-independent,
  so switching keeps the current view and filters. Dataset/source
  content is shown as published; the CLI, the shared CSV schema and
  low-level data-source error messages remain in Spanish.

- Versioned-release groundwork: `VERSION`, this changelog and
  `RELEASING.md`, so HunterSuite can pin known-good combinations of the
  suite once tags are published.
- Shared-code divergence check: `shared_code_manifest.json` pins the
  SHA-256 of `hunter_common.py` and `hunter_bridge.py` (copied across the
  suite) and `tests/test_shared_code_manifest.py` enforces it in the
  existing CI, with any pre-existing divergence recorded explicitly.

- ATT&CK Navigator layer export and Sigma coverage-gap view.
- Reverse "techniques → groups" view for technique IDs coming from ReverseHunter or entered manually (context only, no automatic attribution).
- Diff of ATT&CK snapshots by entity type.
- Shared code unified across the suite: every repository now carries
  the same `hunter_common.py` (suite sidebar includes ReverseHunter)
  and the same `hunter_bridge.py` (including the prior-mentions
  helpers), with `shared_code_manifest.json` back to `canonical`
  for both files. No behaviour change beyond the sidebar entry and
  the newly available bridge helpers.

### Changed

- Dependencies updated through Dependabot's `python-minor-and-patch`
  group (25 minor/patch updates), notably Streamlit 1.50.0 → 1.68.0.
  `numpy` is pinned by `python_version` in `requirements.txt`
  (2.5.5 on Python >= 3.12, 2.4.6 on Python < 3.12) so the Python 3.11
  CI job keeps a compatible build; no application behaviour change is
  intended beyond the updated libraries.

## [0.1.0] - baseline (not yet tagged)

- Baseline recorded for the existing local-first application, before the
  first published release. Where the package already defined
  `__version__`, `VERSION` matches it.
