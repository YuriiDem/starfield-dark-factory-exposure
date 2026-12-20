"""Versions and ranges (spec §3)."""
import unittest

from exposure.domain.versions import inside, is_range, is_version, parse


class VersionTest(unittest.TestCase):
    def test_accepts_plain_versions(self):
        for text in ("0.0.0", "1.2.3", "10.0.999999999", "999999999.0.1"):
            self.assertTrue(is_version(text), text)

    def test_refuses_everything_else(self):
        for text in ("01.0.0", "1.00.0", "1.0.01", "1.0", "1.0.0.0", "1.0.0-rc1", "v1.0.0",
                     " 1.0.0", "1.0.0 ", "1.0.0\n", "1000000000.0.0", "", "1..0", "-1.0.0",
                     "1.0.٣", None, 100, ["1.0.0"]):
            self.assertFalse(is_version(text), repr(text))
            if isinstance(text, str):
                self.assertRaises(ValueError, parse, text)

    def test_compares_as_numbers(self):
        self.assertLess(parse("1.9.0"), parse("1.10.0"))
        self.assertLess(parse("1.10.9"), parse("2.0.0"))
        self.assertLess(parse("0.0.9"), parse("0.1.0"))


class RangeTest(unittest.TestCase):
    def test_bounds(self):
        ranges = [{"introduced": "1.0.0", "fixed": "1.2.0"}]
        self.assertFalse(inside("0.9.9", ranges))
        self.assertTrue(inside("1.0.0", ranges))
        self.assertTrue(inside("1.1.99", ranges))
        self.assertFalse(inside("1.2.0", ranges))

    def test_open_ends_and_several_ranges(self):
        self.assertTrue(inside("0.0.0", [{"introduced": None, "fixed": "1.0.0"}]))
        self.assertTrue(inside("9.9.9", [{"introduced": "1.0.0", "fixed": None}]))
        self.assertTrue(inside("5.0.0", [{"introduced": None, "fixed": None}]))
        two = [{"introduced": None, "fixed": "1.0.0"}, {"introduced": "2.0.0", "fixed": None}]
        self.assertTrue(inside("2.1.0", two))
        self.assertFalse(inside("1.5.0", two))

    def test_range_shape(self):
        self.assertTrue(is_range({"introduced": None, "fixed": None}))
        self.assertTrue(is_range({"introduced": "1.0.0", "fixed": "1.0.1"}))
        self.assertFalse(is_range({"introduced": "1.0.0", "fixed": "1.0.0"}))
        self.assertFalse(is_range({"introduced": "2.0.0", "fixed": "1.0.0"}))
        self.assertFalse(is_range({"introduced": "1.0.0"}))
        self.assertFalse(is_range({"introduced": None, "fixed": None, "extra": 1}))
        self.assertFalse(is_range({"introduced": "1.0", "fixed": None}))
        self.assertFalse(is_range(["1.0.0", "2.0.0"]))


if __name__ == "__main__":
    unittest.main()
