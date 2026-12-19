import unittest

from skillgate.attestation_age import attestation_age_report

NOW = 1_800_000_000.0
DAY = 86_400.0
ATTESTATIONS = [
    {"pack": "fresh", "issued_at": NOW - 3 * DAY},
    {"pack": "old", "issued_at": NOW - 90 * DAY},
    {"pack": "undated"},
]


class AttestationAgeTests(unittest.TestCase):
    def test_stale_named(self):
        report = attestation_age_report(ATTESTATIONS, now=NOW, window_days=30)
        self.assertEqual(report.attestations, 3)
        self.assertEqual(report.stale_packs, ("old",))
        self.assertEqual(report.undated, 1)

    def test_oldest_first(self):
        report = attestation_age_report(ATTESTATIONS, now=NOW)
        self.assertEqual(report.oldest[0][0], "old")

    def test_stale_share(self):
        report = attestation_age_report(ATTESTATIONS, now=NOW)
        self.assertAlmostEqual(report.stale_share, 0.5)

    def test_empty_registry(self):
        report = attestation_age_report([], now=NOW)
        self.assertEqual(report.attestations, 0)
        self.assertIsNone(report.stale_share)

    def test_markdown_counts(self):
        self.assertIn("Stale past 30 days: 1",
                      attestation_age_report(ATTESTATIONS, now=NOW).to_markdown())


if __name__ == "__main__":
    unittest.main()
