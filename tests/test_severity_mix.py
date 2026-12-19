import unittest

from skillgate.severity_mix import severity_mix_report

FINDINGS = [
    {"pack": "alpha", "severity": "critical", "rule": "shell"},
    {"pack": "alpha", "severity": "low", "rule": "style"},
    {"pack": "beta", "severity": "high", "rule": "shell"},
    {"pack": "beta", "severity": "low", "rule": "style"},
    {"pack": "beta", "severity": "weird", "rule": "style"},
]


class SeverityMixTests(unittest.TestCase):
    def test_mix_counts(self):
        report = severity_mix_report(FINDINGS)
        self.assertEqual(report.findings, 5)
        self.assertEqual(report.by_severity["low"], 2)
        self.assertEqual(report.by_rule["shell"], 2)
        self.assertEqual(report.critical_packs, ("alpha",))

    def test_blocking_share(self):
        self.assertAlmostEqual(severity_mix_report(FINDINGS).blocking_share, 0.4)

    def test_unknown_severity_named(self):
        self.assertEqual(severity_mix_report(FINDINGS).unknown_severities, ("weird",))

    def test_empty_scan(self):
        report = severity_mix_report([])
        self.assertEqual(report.findings, 0)
        self.assertIsNone(report.blocking_share)

    def test_markdown_counts(self):
        self.assertIn("Critical packs: 1", severity_mix_report(FINDINGS).to_markdown())


if __name__ == "__main__":
    unittest.main()
