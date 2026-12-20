# Releasing

This repository is versioned with [Semantic Versioning](https://semver.org/)
and its history is recorded in `CHANGELOG.md`
([Keep a Changelog](https://keepachangelog.com/) format). The current
version lives in the `VERSION` file; where a package defines
`__version__`, keep it in sync with `VERSION`.

The latest published release is v0.3.0 (2026-12-19, tag `v0.3.0` on
GitHub); `VERSION` records that released version. The earlier
baseline changelog section (`- baseline (not yet tagged)`) is
history, not a published release.

## Monthly release PR (automatic)

On the 1st of each month the `monthly-release.yml` workflow checks
`Unreleased`: if it has entries, it opens the release PR from step 3
below (minor bump when there is an `Added`/`Removed` section, patch
otherwise) ready for review; if it is empty, it does nothing. Every
PR must add its own `Unreleased` entry (enforced by the changelog
check; `no-changelog` label for docs/CI-only changes), so the
release mounts itself. Nothing is merged or published without a
human merging the release PR. Note the PR is created with
`GITHUB_TOKEN`, so Tests do not run on it automatically: close and
reopen it (or push a commit) to trigger CI before merging.

## Cutting a release (maintainer checklist)

A release is a mechanical step once `Unreleased` is up to date; every
user-visible change should already have added its changelog entry in
the pull request that introduced it.

1. Preflight on `main`: CI green; `CHANGELOG.md` `Unreleased` lists
   every user-visible change since the last tag (honest
   limits included, synthetic/demo data labelled as such);
   the `hunter-shared` pin is the intended one (v0.3.0, pinned by
   full commit SHA `4eccd9aa41dd5556f52fe4ef87e2fb65ab563c6e`
   in `requirements.txt`, `requirements-lock.txt` and
   `pyproject.toml`, guarded by `tests/test_hunter_shared_pin.py`).
2. Choose the version: patch for fixes only, minor for added
   features (the usual case while `Unreleased` has an `Added`
   section), major for a breaking bundle/index/schema change. While
   the version is `0.x`, a breaking change bumps the minor instead.
3. Open one release pull request that only: bumps `VERSION` (and
   `__version__` if present) to the chosen version, moves the
   `Unreleased` entries under `## [X.Y.Z] - YYYY-MM-DD`, and leaves a
   fresh empty `## [Unreleased]` section above it. CI must be green
   (the pin test also checks `VERSION` against the changelog).
4. Merge it. The `release.yml` workflow then creates tag `vX.Y.Z` on
   the merge commit and publishes the GitHub Release with the
   `## [X.Y.Z]` changelog section verbatim as notes; do not create
   the tag or release by hand. Never move or reuse a published tag;
   a mistake means a new patch release.
5. After publishing, update HunterSuite's pinned known-good suite
   combination to this version and re-run its end-to-end demo before
   announcing the combination as tested.

## Shared code

The suite's shared contract, interchange layer and branding helpers
live in the `hunter-shared` package (v0.3.0), pinned by full commit
SHA `4eccd9aa41dd5556f52fe4ef87e2fb65ab563c6e` in
`requirements.txt`, `requirements-lock.txt` and `pyproject.toml`;
`tests/test_hunter_shared_pin.py` enforces the pin and installed
version in CI. `hunter_common.py` and `hunter_bridge.py` are thin
compatibility shims re-exporting from `hunter_shared.common` /
`hunter_shared.bridge` / `hunter_shared.ui`; new code should import
the package directly. Changing shared behaviour therefore means
releasing a new `hunter-shared` version and bumping the pin here in a
reviewed pull request (all three pin locations, the pin-test version
and the changelog), as in the other Hunter repositories. The old
vendored copies and `shared_code_manifest.json` are retired.
`ui_states.py` is likewise a thin
compatibility shim over `hunter_shared.ui_states`.
