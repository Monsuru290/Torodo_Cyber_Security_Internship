import tempfile
import unittest
from pathlib import Path
from vulntriage import versions, purl, cvss, pipeline
from _paths import KIT


class TestPolicyRules(unittest.TestCase):
    """Comprehensive unit tests covering version ranges, VEX, priority, tickets, and upgrades."""

    @classmethod
    def setUpClass(cls):
        cls._tmp = tempfile.TemporaryDirectory()
        cls.out_dir = Path(cls._tmp.name)
        cls.result = pipeline.run(KIT, cls.out_dir)

    @classmethod
    def tearDownClass(cls):
        cls._tmp.cleanup()

    # --- Version comparison & range tests ---
    def test_semver_prerelease_numeric_vs_alpha(self):
        self.assertLess(versions.semver_compare("3.0.0-beta.9", "3.0.0-beta.10"), 0)
        self.assertLess(versions.semver_compare("1.0.0-alpha", "1.0.0-alpha.1"), 0)
        self.assertLess(versions.semver_compare("1.0.0-rc.1", "1.0.0"), 0)

    def test_semver_build_metadata_ignored(self):
        self.assertEqual(versions.semver_compare("1.2.3+build.1", "1.2.3+build.2"), 0)

    def test_deb_epoch_precedence(self):
        self.assertGreater(versions.deb_compare("1:2.4.1-3", "2.6.0-1"), 0)
        self.assertLess(versions.deb_compare("2.6.0-1", "1:2.4.1-3"), 0)

    def test_deb_tilde_sorts_before_empty(self):
        self.assertLess(versions.deb_compare("1.0~rc1-1", "1.0-1"), 0)

    def test_pep440_post_and_rc(self):
        self.assertLess(versions.pep440_compare("3.1rc1", "3.1"), 0)
        self.assertGreater(versions.pep440_compare("0.12.post1", "0.12"), 0)
        self.assertLess(versions.pep440_compare("0.12.post1", "0.12.1"), 0)

    def test_pyreg_normalise_name(self):
        self.assertEqual(purl.normalise_name("pyreg", "My_Pkg.Name--Test"), "my-pkg-name-test")

    def test_is_prerelease_ecosystems(self):
        self.assertTrue(versions.is_prerelease("jsreg", "2.4.0-rc.2"))
        self.assertFalse(versions.is_prerelease("jsreg", "2.4.0"))
        self.assertTrue(versions.is_prerelease("pyreg", "3.1rc1"))
        self.assertFalse(versions.is_prerelease("pyreg", "0.12.post1"))

    # --- CVSS & severity band tests ---
    def test_cvss_scope_changed_calculation(self):
        score = cvss.base_score("CVSS:3.1/AV:N/AC:H/PR:N/UI:N/S:C/C:H/I:H/A:H")
        self.assertEqual(score, 9.0)
        self.assertEqual(cvss.severity_band(score), "critical")

    def test_cvss_band_boundaries(self):
        self.assertEqual(cvss.severity_band(0.0), "low")
        self.assertEqual(cvss.severity_band(3.9), "low")
        self.assertEqual(cvss.severity_band(4.0), "medium")
        self.assertEqual(cvss.severity_band(6.9), "medium")
        self.assertEqual(cvss.severity_band(7.0), "high")
        self.assertEqual(cvss.severity_band(8.9), "high")
        self.assertEqual(cvss.severity_band(9.0), "critical")

    # --- Purl parsing tests ---
    def test_purl_osdeb_with_epoch_and_qualifiers(self):
        p = purl.parse_purl("pkg:deb/debian/libpolsql@1%3A1.2.13-2%2Bdeb12u1?arch=amd64")
        self.assertEqual(p["name"], "libpolsql")
        self.assertEqual(p["version"], "1:1.2.13-2+deb12u1")

    def test_purl_missing_version(self):
        p = purl.parse_purl("pkg:npm/pol-cache")
        self.assertIsNone(p["version"])

    # --- Pipeline / policy rule integration tests ---
    def test_pipeline_runs_and_counts_unique_components(self):
        s = self.result
        self.assertEqual(s["components_total"], 315)
        self.assertEqual(s["apps"], 6)

    def test_pipeline_priority_and_p1_rules(self):
        import csv
        with open(self.out_dir / "findings.csv", newline="") as f:
            rows = list(csv.DictReader(f))
        p1_rows = [r for r in rows if r["priority"] == "P1"]
        self.assertEqual(len(p1_rows), 7)
        for r in p1_rows:
            self.assertNotEqual(r["vex_status"], "not_affected")

    def test_pipeline_vex_not_affected_and_invalid(self):
        self.assertEqual(self.result["not_affected_by_vex"], 2)
        self.assertEqual(self.result["invalid_vex_statements"], 1)

    def test_pipeline_tickets_to_close_reasons(self):
        import csv
        with open(self.out_dir / "tickets_to_close.csv", newline="") as f:
            rows = list(csv.DictReader(f))
        reasons = {r["ticket_id"]: r["reason"] for r in rows}
        self.assertEqual(reasons, {
            "VUL-1007": "advisory_withdrawn",
            "VUL-1008": "vex_not_affected",
            "VUL-1009": "no_longer_present",
            "VUL-1010": "no_longer_present",
        })

    def test_pipeline_upgrade_plan_no_duplicates(self):
        import csv
        with open(self.out_dir / "upgrade_plan.csv", newline="") as f:
            rows = list(csv.DictReader(f))
        keys = [(r["app"], r["component"], r["installed_version"]) for r in rows]
        self.assertEqual(len(keys), len(set(keys)))

    def test_pipeline_plan_date_is_2026_12_01(self):
        self.assertEqual(self.result["plan_date"], "2026-12-01")


if __name__ == "__main__":
    unittest.main()
