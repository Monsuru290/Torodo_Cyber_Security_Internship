# Ghatpath Vulnerability Triage Tool (`ghatpath-vuln-triage`)

Automated, offline SBOM vulnerability triage tool for Ghatpath Coach Lines Pvt Ltd (plan date **1 December 2026**).

## How to run

Requires **Python 3.10+** (standard library only).

```bash
python3 -m unittest discover -s tests -v
python3 triage.py --kit . --out out
python3 tools/check_outputs.py --out out --kit .
```

## Outputs

- `out/findings.csv` — 105 findings across 6 apps (315 unique components, 189 advisories loaded, 13 withdrawn skipped)
- `out/tickets_to_close.csv` — 4 tickets from last quarter ready to close
- `out/upgrade_plan.csv` — 93 actionable component upgrades
- `out/summary.json` — summary counts and metadata

## Documentation

- `EXEC-SUMMARY.md` — one-page executive summary for the managing director (252 words)
- `REMEDIATION-PLAN.md` — P1 items, per-team upgrade plan, tickets to close, exceptions & VEX
- `DESIGN.md` — how to run, starter bugs fixed, policy interpretations, and limits

## Latest `tools/check_outputs.py` output

```text
[PASS] 1. out/ has findings.csv, tickets_to_close.csv, upgrade_plan.csv, summary.json
[PASS] 2. findings.csv has exactly the policy header
[PASS] 3. findings.csv uses only allowed values
[PASS] 4. app, exposure and criticality agree with assets.csv
[PASS] 5. advisory_id and aliases are known IDs, aliases sorted, primary ID is OPA when the group has one
[PASS] 6. cvss_score has one decimal and matches severity_band (empty score -> high)
[PASS] 7. NOT_AFFECTED rows (and only they) have priority '-', no dates and vex_status not_affected
[PASS] 8. ticket_action, ticket_id, first_detected, due_date (SLA) and overdue agree with each other and the tickets file
[PASS] 9. every installed_version appears in that app's SBOM
[PASS] 10. findings.csv has no duplicate app+component+version+advisory rows
[PASS] 11. findings.csv is sorted by app, component, installed_version, advisory_id
[PASS] 12. upgrade_plan.csv has exactly the policy header
[PASS] 13. upgrade_plan.csv: one row per actionable component, targets exist in the registry, counts agree
[PASS] 14. tickets_to_close.csv: header, known open/risk_accepted tickets, allowed reasons, none still actionable
[PASS] 15. summary.json is valid JSON with exactly the policy keys
[PASS] 16. summary.json counts agree with findings.csv and tickets_to_close.csv
[PASS] 17. components_total, advisories_loaded, withdrawn_skipped and unversioned_components are well-formed

17 PASS, 0 FAIL
```

## GitHub Actions

Push this directory to a public GitHub repository (`ghatpath-vuln-triage`) to run `.github/workflows/ci.yml` automatically, then paste your green Actions run link here:

- Actions run: `<paste link after pushing to GitHub>`
