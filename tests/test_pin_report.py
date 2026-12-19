import unittest

from skillgate.pin_report import pin_report

LOCK = {
    "skills": [
        {"name": "base", "version": "1.2.0"},
        {"name": "loose", "version": None},
    ],
    "resolutions": [
        {"kind": "tool", "name": "read", "version": "1.2.0", "provider": "base"},
        {"kind": "tool", "name": "plan", "version": None, "provider": "loose"},
    ],
}


class PinReportTests(unittest.TestCase):
    def test_unversioned_named(self):
        report = pin_report(LOCK)
        self.assertEqual(report.unversioned_skills, ("loose",))
        self.assertEqual(report.unversioned_pins, ("tool:plan",))
        self.assertFalse(report.fully_pinned)

    def test_pins_from_unversioned(self):
        self.assertEqual(pin_report(LOCK).pins_from_unversioned, ("tool:plan",))

    def test_fully_pinned_lock(self):
        lock = {"skills": [{"name": "a", "version": "1"}],
                "resolutions": [{"kind": "t", "name": "x", "version": "1",
                                 "provider": "a"}]}
        self.assertTrue(pin_report(lock).fully_pinned)

    def test_empty_lock(self):
        report = pin_report({"skills": []})
        self.assertEqual(report.skills, 0)
        self.assertTrue(report.fully_pinned)

    def test_markdown_counts(self):
        self.assertIn("Unversioned pins: 1", pin_report(LOCK).to_markdown())


if __name__ == "__main__":
    unittest.main()
