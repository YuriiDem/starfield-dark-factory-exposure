"""Versions and ranges in the four ecosystems (stage-2 spec, Versions)."""
import unittest

from exposure.domain.versions import inside, is_range, is_version, order_key


def ordered(test, ecosystem, *versions):
    """Each version is older than the next."""
    keys = [order_key(ecosystem, v) for v in versions]
    for (a, ka), (b, kb) in zip(zip(versions, keys), zip(versions[1:], keys[1:])):
        test.assertLess(ka, kb, f"{ecosystem}: {a} < {b}")


def same(test, ecosystem, *versions):
    """All are the same version."""
    test.assertEqual(len({order_key(ecosystem, v) for v in versions}), 1, versions)


class PlainTest(unittest.TestCase):
    def test_syntax(self):
        for text in ("0.0.0", "1.2.3", "10.0.999999999"):
            self.assertTrue(is_version("plain", text), text)
        for text in ("01.0.0", "1.0", "1.0.0.0", "1.0.0-rc1", "1000000000.0.0", "", " 1.0.0",
                     None, 1):
            self.assertFalse(is_version("plain", text), repr(text))

    def test_order(self):
        ordered(self, "plain", "0.0.9", "0.1.0", "1.9.0", "1.10.0", "2.0.0")


class WrenTest(unittest.TestCase):
    def test_syntax(self):
        for text in ("1.4.0", "1.4.0-rc.2", "1.4.0+exp.7", "1.4.0-rc.2+exp.7", "1.0.0-0",
                     "1.0.0-x-y", "1.0.0+001", "1.0.0-a.b-c.0"):
            self.assertTrue(is_version("wren", text), text)
        for text in ("1.4", "1.4.0-", "1.4.0+", "1.4.0-rc..1", "1.4.0-01", "1.4.0-rc.01",
                     "01.4.0", "1.4.0-rc_1", "1.4.0+a+b", "1.4.0-é"):
            self.assertFalse(is_version("wren", text), text)

    def test_order(self):
        ordered(self, "wren", "1.0.0-alpha", "1.0.0-alpha.beta", "1.0.0-alpha.1",
                "1.0.0-alpha.2", "1.0.0-alpha.10", "1.0.0-beta", "1.0.0-rc.1", "1.0.0",
                "1.0.1-rc", "1.0.1")
        ordered(self, "wren", "1.0.0-rc", "1.0.0-rc.1")      # a prefix is older
        ordered(self, "wren", "1.0.0-Z", "1.0.0-a")         # strings, character by character
        ordered(self, "wren", "1.0.0-beta", "1.0.0-1")      # numeric is newer than alphanumeric

    def test_build_metadata_is_ignored(self):
        same(self, "wren", "1.4.0", "1.4.0+exp.7", "1.4.0+b1")
        same(self, "wren", "1.4.0-rc.2", "1.4.0-rc.2+x")


class HeronTest(unittest.TestCase):
    def test_syntax(self):
        for text in ("2.0", "1.4.2", "1!0.3", "2.0rc1", "2.0.post3", "3.1.dev0", "1",
                     "1.2.3.4.5", "0!1a0", "1.0b9"):
            self.assertTrue(is_version("heron", text), text)
        for text in ("1.2.3.4.5.6", "2.0rc", "2.0.rc1", "2.0post1", "2.0-1", "v2.0", "01.0",
                     "1!", "!1.0", "2.0rc1.post1", "2.0.dev", "1.0a01"):
            self.assertFalse(is_version("heron", text), text)

    def test_order(self):
        ordered(self, "heron", "1.0", "1.0.1", "1.1", "9.0", "1!0.1")
        ordered(self, "heron", "3.1.dev0", "3.1.dev5", "3.1a0", "3.1a2", "3.1b1", "3.1rc1",
                "3.1", "3.1.post0", "3.1.post1", "3.1.1.dev0")

    def test_trailing_zeros(self):
        same(self, "heron", "2", "2.0", "2.0.0", "0!2.0.0.0")
        same(self, "heron", "2.0rc1", "2.0.0rc1")


class CraneTest(unittest.TestCase):
    def test_syntax(self):
        for text in ("1.2", "1.2-3", "2:0.9~rc1-1", "1.10+dfsg.1", "007", "1.0~", "1a",
                     "1:1.0-0ubuntu1"):
            self.assertTrue(is_version("crane", text), text)
        for text in ("a1", "1.2-", "1-2-3", "01:1.0", ":1.0", "1.0_1", "1.0-rc_1",
                     "1" + "0" * 9, "1.0-1" + "0" * 9, ""):
            self.assertFalse(is_version("crane", text), text)
        self.assertTrue(is_version("crane", "1" + "0" * 8))

    def test_order(self):
        ordered(self, "crane", "1.0~rc1-1", "1.0-1", "1.0-2", "1.0a-1", "1.0.1-1",
                "1.0+dfsg-1", "1.1-1", "1.10-1", "1:0.1-1")
        ordered(self, "crane", "1.0~~", "1.0~", "1.0", "1.0a", "1.0.", "1.0+")
        ordered(self, "crane", "1.0A", "1.0a")               # letters as strings

    def test_equal_spellings(self):
        same(self, "crane", "1.2", "1.2-0", "0:1.2", "0:1.2-0", "1.02", "001.2")


class LimitsTest(unittest.TestCase):
    def test_length_and_ascii(self):
        long_wren = "1.0.0-" + "a" * 58
        self.assertEqual(len(long_wren), 64)
        self.assertTrue(is_version("wren", long_wren))
        self.assertFalse(is_version("wren", long_wren + "a"))
        for ecosystem in ("plain", "wren", "heron", "crane"):
            self.assertFalse(is_version(ecosystem, "1.0.٣"))
        self.assertRaises(ValueError, order_key, "pip", "1.0.0")
        self.assertRaises(ValueError, order_key, None, "1.0.0")


class RangeTest(unittest.TestCase):
    def test_bounds_in_the_ecosystem(self):
        ranges = [{"introduced": "2.0", "fixed": "1!0"}]
        self.assertTrue(inside("heron", "9.9", ranges))
        self.assertTrue(inside("heron", "2.0.0", ranges))
        self.assertFalse(inside("heron", "1!0.0", ranges))
        self.assertFalse(inside("heron", "1.9", ranges))
        self.assertTrue(inside("wren", "1.0.0-rc.1", [{"introduced": None, "fixed": "1.0.0"}]))

    def test_range_shape(self):
        self.assertTrue(is_range("crane", {"introduced": None, "fixed": None}))
        self.assertTrue(is_range("heron", {"introduced": "1.0", "fixed": "1.0.post1"}))
        self.assertFalse(is_range("heron", {"introduced": "1.0", "fixed": "1.0.0"}))  # same
        self.assertFalse(is_range("plain", {"introduced": "2.0.0", "fixed": "1.0.0"}))
        self.assertFalse(is_range("plain", {"introduced": "1.0"}))
        self.assertFalse(is_range("plain", {"introduced": None, "fixed": None, "x": 1}))
        self.assertFalse(is_range("plain", {"introduced": "1.0", "fixed": None}))


if __name__ == "__main__":
    unittest.main()
