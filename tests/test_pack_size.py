import unittest

from skillgate.pack_size import pack_size_report

INVENTORIES = [
    {"pack": "small", "files": [{"path": "a.md", "bytes": 100},
                                 {"path": "b.py", "bytes": 500}]},
    {"pack": "huge", "files": [{"path": f"f{n}.py", "bytes": 10}
                                for n in range(150)]},
]


class PackSizeTests(unittest.TestCase):
    def test_size_shape(self):
        report = pack_size_report(INVENTORIES, file_budget=100)
        self.assertEqual(report.packs[0].pack, "huge")
        self.assertEqual(report.over_budget, ("huge",))
        small = report.packs[1]
        self.assertEqual(small.bytes_total, 600)
        self.assertEqual(small.largest_file, "b.py")

    def test_median_files(self):
        self.assertEqual(pack_size_report(INVENTORIES).median_files, 76.0)

    def test_no_packs(self):
        report = pack_size_report([])
        self.assertEqual(report.packs, ())
        self.assertIsNone(report.median_files)

    def test_bad_budget_rejected(self):
        with self.assertRaises(ValueError):
            pack_size_report([], file_budget=0)

    def test_markdown_counts(self):
        self.assertIn("Over file budget 100: 1",
                      pack_size_report(INVENTORIES).to_markdown())


if __name__ == "__main__":
    unittest.main()
