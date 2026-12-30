# Viva Practice Answers — Cyber Security Internship (All 3 Projects)

**Student:** Oladepo Monsurudeen Ayinde (`20180204330`)  
**Internship ID:** `TOR-2612-4E0SGR` · **Dates:** 27 Dec 2026 – 25 Jan 2027  
> **Tip:** Say your 7-slide talk aloud twice and time it (aim for ~5 minutes). Then practise answering these five questions without looking at your notes.

---

## 1. Why did you choose this method and not another one?
* **Task 2 (Access Review):** I used **Excel filters and `XLOOKUP`** because there were only 212 records across four CSV exports, making it fast, transparent, and easy for IT teams to audit.
* **Task 3 (DNS Hunt):** I used an **offline Python script (`dnshunt.py`)** with **timestamp-based DHCP correlation** and **statistical checks** (median gap, `CV`, `NXDOMAIN` bursts, base32 TXT decoding) because Ghatpath had no endpoint security software and needed reproducible analysis without uploading logs anywhere.
* **Task 4 (SBOM Triage):** I used **offline Python 3.10+ (standard library)** with **unit tests and GitHub Actions CI** because checking 315 components against 189 advisories by hand breaks down on ecosystem version rules (semver pre-releases, Debian epochs, PEP 440) and alias deduplication.

## 2. How do you know your result is right?
* **Task 2:** I verified column headers across all four CSVs and cross-checked flagged IDs directly in the same workbook to confirm **32 active leftover accounts** out of **212 records**.
* **Task 3:** I cross-checked raw query counts, timestamps, and decoded base32 bytes (`bookings_nov2026.csv`, **1,200 rows**, **72,677 bytes**), verified the 4 benign look-alikes against `assets.csv`, and ran `test_dnshunt.py`.
* **Task 4:** All **33/33 unit tests** passed in 0.125 seconds, and `tools/check_outputs.py` reported **17 PASS, 0 FAIL** across headers, CVSS bands, SLAs, aliases, and cross-file counts.

## 3. What was the hardest problem, and how did you solve it?
* **Task 2:** My initial `COUNTIFS` formula returned `FALSE` for every row due to column mismatches and formatting differences. I switched to `XLOOKUP` with verified headers on the same workbook.
* **Task 3:** Legitimate cloud/CDN traffic created heavy noise, and **DHCP IP rotation** split infected hosts (like `BGM-CTR-02` after its Friday reboot and `HQ-LT-ACC07` across three IPs). Filtering known safe domains first and joining logs to `dhcp_leases.csv` by timestamp solved both issues.
* **Task 4:** Three starter bugs—`semver_compare` sorting pre-releases alphabetically (`beta.10 < beta.9`), incomplete Debian epoch/tilde and PEP 440 rules, and unnormalized Python package names in `purl.normalise_name`. Fixing them in `versions.py` and `purl.py` and adding 17 policy tests caught every edge case.

## 4. What would change if the data were ten times bigger, or wrong in some places?
* **If 10× bigger:** Excel (Task 2) would become slow and error-prone, so I would automate it with Python/SQL. In Tasks 3 and 4, loading everything into memory would slow down, so I would stream `.gz` logs line by line, use compact counters, or index data in SQLite/DuckDB or a SIEM.
* **If wrong in some places:** Missing DHCP leases, bad timestamps, or unversioned SBOM components (like `pol-cache` and `mor-uuid`) would break attribution or matching. I would add strict input validation, log malformed lines separately instead of crashing, and flag unmapped/unversioned records for manual review.

## 5. Which part did you do without any help?
*(Personalise briefly before your viva.)* Across all three tasks, I worked independently at my own pace using the project kits: auditing the 212 records in Excel and writing the IT message (Task 2), correlating the DNS findings and building the 6-domain `blocklist.txt` (Task 3), and writing the 17 new unit tests, enabling GitHub Actions CI, and authoring `EXEC-SUMMARY.md`, `REMEDIATION-PLAN.md`, and `DESIGN.md` (Task 4).