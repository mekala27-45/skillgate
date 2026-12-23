import unittest

from skillgate.scan_freshness import scan_freshness_report

NOW = 1_800_000_000.0
DAY = 86_400.0
PACKS = [
    {"pack": "fresh", "verdict": "pass", "scanned_at": NOW - 2 * DAY},
    {"pack": "stale", "verdict": "pass", "scanned_at": NOW - 90 * DAY},
    {"pack": "blocked", "verdict": "block", "scanned_at": NOW - DAY},
    {"pack": "never", "verdict": "pass"},
]


class ScanFreshnessTests(unittest.TestCase):
    def test_freshness_shape(self):
        report = scan_freshness_report(PACKS, now=NOW, window_days=30)
        self.assertEqual(report.packs, 4)
        self.assertEqual(report.unscanned, ("never",))
        self.assertEqual(report.stale, ("stale",))
        self.assertEqual(report.by_verdict["pass"], 3)

    def test_stale_share_over_scanned(self):
        report = scan_freshness_report(PACKS, now=NOW)
        self.assertAlmostEqual(report.stale_share, 1 / 3)

    def test_no_packs(self):
        report = scan_freshness_report([], now=NOW)
        self.assertEqual(report.packs, 0)
        self.assertIsNone(report.stale_share)

    def test_bad_window_rejected(self):
        with self.assertRaises(ValueError):
            scan_freshness_report([], now=NOW, window_days=0)

    def test_markdown_counts(self):
        self.assertIn("Unscanned: 1",
                      scan_freshness_report(PACKS, now=NOW).to_markdown())


if __name__ == "__main__":
    unittest.main()
