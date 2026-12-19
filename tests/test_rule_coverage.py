import unittest

from skillgate.rule_coverage import rule_coverage_report

FINDINGS = [{"rule": "shell"}, {"rule": "shell"}, {"rule": "mystery"}]
CATALOG = ["shell", "network", "secrets"]


class RuleCoverageTests(unittest.TestCase):
    def test_silent_and_unknown_named(self):
        report = rule_coverage_report(FINDINGS, CATALOG)
        self.assertEqual(report.catalog_rules, 3)
        self.assertEqual(report.silent_rules, ("network", "secrets"))
        self.assertEqual(report.unknown_rules, ("mystery",))
        self.assertEqual(report.findings_by_rule["shell"], 2)

    def test_coverage_share(self):
        self.assertAlmostEqual(
            rule_coverage_report(FINDINGS, CATALOG).coverage_share, 1 / 3)

    def test_no_findings_all_silent(self):
        report = rule_coverage_report([], CATALOG)
        self.assertEqual(len(report.silent_rules), 3)
        self.assertEqual(report.coverage_share, 0.0)

    def test_empty_catalog(self):
        report = rule_coverage_report(FINDINGS, [])
        self.assertIsNone(report.coverage_share)
        self.assertEqual(len(report.unknown_rules), 2)

    def test_markdown_counts(self):
        self.assertIn("Silent: 2",
                      rule_coverage_report(FINDINGS, CATALOG).to_markdown())


if __name__ == "__main__":
    unittest.main()
