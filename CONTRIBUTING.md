# Contributing to APTHunter

APTHunter is MITRE ATT&CK group and technique context, part of the [Hunter suite](https://github.com/feedphantom/HunterSuite):
seven local-first CTI tools that exchange findings as `hunter.bundle/v1`
bundles. The suite's ground rules apply here too:

- **Local-first.** No telemetry, no accounts, and no network calls except
  the documented, user-triggered source queries.
- **No automatic attribution.** Observations, scores and source labels are
  presented as unverified until an analyst assesses them.
- **Synthetic data only** in tests, screenshots, demos and issues
  (`example.test`, `192.0.2.0/24`, invented names). Never commit real
  indicators, case data, credentials or samples.
- **ES/EN interface.** New user-facing strings ship in Spanish and English.

## Development setup

Requires Python 3.11 or later.

```bash
python -m venv .venv
source .venv/bin/activate        # Windows: .venv\Scripts\Activate.ps1
python -m pip install -r requirements.txt
python -m unittest discover -s tests -q
```

Run the app locally with Streamlit on localhost only (the interface has no
authentication):

```bash
python -m streamlit run app.py --server.address 127.0.0.1
```

## Repository notes

- The ATT&CK dataset is downloaded and validated on first use and is not versioned in the repo; tests must not depend on network access or on a specific dataset release.
- Context is not attribution: do not add scoring or wording that attributes activity to a group automatically.

`hunter_common.py` and `hunter_bridge.py` are thin compatibility
shims over the `hunter-shared` package (v0.1.1, pinned by full commit
SHA `62ebe1f09471c4fc8911aa2d5ef6e0464d0f6cd8` in
`requirements.txt`, `requirements-lock.txt` and `pyproject.toml`;
`tests/test_hunter_shared_pin.py` guards the pin). New code should
import `hunter_shared.*` directly; shared changes land in the
`hunter-shared` repository and arrive here as a reviewed pin bump.
`ui_states.py` is still vendored locally in this repository, so keep
its copies in sync across the suite.

## Pull requests

- Keep each PR to one coherent change, based on `main`, with tests for new
  behaviour (synthetic, offline) and a `CHANGELOG.md` entry under
  *Unreleased*.
- Update the README when behaviour, limits or setup change; state limits
  plainly instead of implying coverage that does not exist.
- CI (Ubuntu + Windows) must be green. Dependabot minor/patch updates
  auto-merge after green CI; major updates are reviewed manually.
- Security fixes: see [SECURITY.md](SECURITY.md) — please do not open a
  public issue with exploit details or real data.

By contributing you agree that your contribution is licensed under the
project's MIT license.
