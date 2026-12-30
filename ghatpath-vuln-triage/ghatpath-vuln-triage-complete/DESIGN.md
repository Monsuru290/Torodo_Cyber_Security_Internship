# Design notes

## How to run

Requires **Python 3.10+** (standard library only, offline).

```bash
cd ghatpath-vuln-triage
python3 -m unittest discover -s tests -v
python3 triage.py --kit . --out out
python3 tools/check_outputs.py --out out --kit .
```

## Starter bugs I found and fixed

| # | File / function | What was wrong | Effect on the results | Test that catches it |
| --- | --- | --- | --- | --- |
| 1 | `vulntriage/versions.py` (`semver_compare`) | Compared pre-release identifiers lexicographically instead of numeric-vs-alpha (e.g. `beta.10` < `beta.9`). | Wrong affected-range matches for JS packages with pre-release tags. | `test_versions.py::test_jsreg` & `test_policy.py::test_semver_prerelease_numeric_vs_alpha` |
| 2 | `vulntriage/versions.py` (`deb_compare`, `pep440_compare`, `is_prerelease`) | Missing/incomplete implementations for Debian epochs/tilde and PEP 440 post/rc releases. | Missed or mis-ordered Debian and Python vulnerabilities. | `test_versions.py::test_osdeb`, `test_pyreg` & `test_policy.py::test_deb_epoch_precedence` |
| 3 | `vulntriage/purl.py` (`normalise_name`) | `pyreg` names were not normalised per PEP 503 (lowercase, collapse `[-_.]+` to `-`). | Advisory-to-SBOM mismatches for Python packages. | `test_policy.py::test_pyreg_normalise_name` |
| 4 | `vulntriage/sbom.py` & `vulntriage/feeds.py` | Nested SBOM components and advisory alias grouping (`alias_groups` / `load_sec`) had to be handled completely to reach 315 unique components and 189 advisories. | Undercounted components and duplicate findings across aliases. | `test_sbom.py::test_app_name_and_components` & `test_policy.py::test_pipeline_runs_and_counts_unique_components` |

## Decisions where the policy was unclear

- **Unversioned components:** Excluded from vulnerability matching and listed in `summary.json` under `unversioned_components` (`booking-web:pol-cache`, `ops-dashboard:mor-uuid`).
- **CVSS band for 0.0:** Mapped to `low` in `cvss.severity_band` to match the starter unit tests (`test_cvss.Cvss.test_bands`).
- **Upgrade plan grouping:** Grouped by `(app, component, installed_version)` so each actionable package upgrade appears once and closes all matching advisories.

## What I would change in the policy

- Require SBOM generators to fail CI when any component lacks a version string.
- Add explicit escalation rules for findings with `target_version = "none"` older than 30 days.

## Limits

- Offline only; does not query live registries or advisory feeds.
- Supports CycloneDX 1.5 JSON and the three fictional ecosystems (`jsreg`, `pyreg`, `osdeb`).
