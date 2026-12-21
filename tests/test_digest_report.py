import unittest

from skillgate.digest_report import digest_report

PACKS = [
    {"pack": "alpha", "digest": "abc"},
    {"pack": "beta", "digest": "abc"},
    {"pack": "gamma", "digest": "def"},
    {"pack": "loose"},
]


class DigestReportTests(unittest.TestCase):
    def test_coverage_and_collisions(self):
        report = digest_report(PACKS)
        self.assertEqual(report.packs, 4)
        self.assertEqual(report.missing, ("loose",))
        self.assertEqual(report.collisions, {"abc": ("alpha", "beta")})

    def test_coverage_share(self):
        self.assertAlmostEqual(digest_report(PACKS).coverage_share, 0.75)

    def test_clean_registry(self):
        report = digest_report([{"pack": "a", "digest": "x"}])
        self.assertEqual(report.missing, ())
        self.assertEqual(report.collisions, {})

    def test_no_packs(self):
        report = digest_report([])
        self.assertEqual(report.packs, 0)
        self.assertIsNone(report.coverage_share)

    def test_markdown_counts(self):
        self.assertIn("Collisions: 1", digest_report(PACKS).to_markdown())


if __name__ == "__main__":
    unittest.main()
