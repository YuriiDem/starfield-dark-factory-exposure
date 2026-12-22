"""Stage 4 in the domain: moments, late scans, amendments, withdrawals, flags found late,
acceptances and reads of what was known."""
import unittest

from exposure.domain.errors import DomainError
from helpers import fleet, released


def rows(f, **kwargs):
    return [(r["deployment_id"], r["advisory_id"], r["opened_day"])
            for r in f.list_exposures(limit=500, **kwargs)["exposures"]]


def libz_fleet():
    f = fleet()
    released(f, "libz", "1.0.0", "1.1.0", "1.2.0")
    f.advise("A1", "plain", "libz", [{"introduced": None, "fixed": "1.1.0"}], 50, 10, 0)
    f.scan("d3", 0, [("plain", "libz", "1.0.0")])
    return f


class LateScanTest(unittest.TestCase):
    def test_a_late_scan_meets_an_advisory_published_after_its_day(self):
        f = fleet()
        released(f, "libz", "1.0.0", "1.1.0")
        f.scan("d1", 1, [("plain", "libz", "1.1.0")])
        f.advise("A1", "plain", "libz", [{"introduced": None, "fixed": "1.1.0"}], 50, 10, 6)
        f.scan("d1", 4, [("plain", "libz", "1.0.0")])        # late, dated before day 6
        self.assertEqual(rows(f), [("d1", "A1", 6)])
        self.assertEqual(rows(f, as_of=5), [])
        self.assertEqual(rows(f, as_of=6, known=6), [("d1", "A1", 6)])

    def test_a_late_scan_rewrites_the_days_it_covers_until_the_next_scan(self):
        f = libz_fleet()
        f.scan("d1", 10, [("plain", "libz", "1.1.0")])
        f.release("plain", "libq", "1.0.0", 20)
        f.scan("d1", 6, [("plain", "libz", "1.0.0")])        # late: runs 1.0.0 days 6-9
        self.assertEqual(rows(f, deployment_id="d1", as_of=6), [("d1", "A1", 6)])
        self.assertEqual(rows(f, deployment_id="d1", as_of=9), [("d1", "A1", 6)])
        self.assertEqual(rows(f, deployment_id="d1", as_of=10), [])
        self.assertEqual(f.get_deployment("d1")["last_scan_day"], 10)
        self.assertEqual(f.get_deployment("d1")["packages"][0]["version"], "1.1.0")
        self.assertEqual(rows(f, deployment_id="d1", as_of=7, known=19), [])
        self.assertEqual(rows(f, deployment_id="d1", as_of=7, known=20), [("d1", "A1", 6)])
        for as_of, known, expected in ((7, 19, 1), (7, 20, 2), (10, 19, 1), (5, 19, 1)):
            self.assertEqual(f.summary(as_of=as_of, known=known)["open_exposures"], expected,
                             (as_of, known))
        self.assertEqual(f.summary(as_of=7, known=19)["risk"], 1 * 50)
        self.assertEqual(f.summary(as_of=7, known=20)["risk"], 1 * 50 + 3 * 50)

    def test_how_late_a_scan_may_be(self):
        f = libz_fleet()
        f.release("plain", "libq", "1.0.0", 20)
        f.scan("d1", 6, [])
        self.assertRaises(DomainError, f.scan, "d1", 5, [])


class RevisionTest(unittest.TestCase):
    def test_an_amendment_moves_coverage_and_fix_by(self):
        f = libz_fleet()
        f.scan("d1", 2, [("plain", "libz", "1.1.0")])
        f.amend("A1", 3, ranges=[{"introduced": None, "fixed": "1.2.0"}])
        self.assertEqual(rows(f), [("d1", "A1", 3), ("d3", "A1", 0)])
        f.amend("A1", 4, severity=95)
        self.assertEqual([r["fix_by"] for r in f.list_exposures()["exposures"]], [10, 7])
        self.assertEqual([r["fix_by"] for r in f.list_exposures(as_of=3)["exposures"]], [93, 90])
        self.assertEqual(f.get_advisory("A1")["amended_day"], 4)

    def test_a_withdrawal_closes_and_refuses_more(self):
        f = libz_fleet()
        record = f.withdraw("A1", 4)
        self.assertEqual(record["withdrawn_day"], 4)
        self.assertEqual(rows(f), [])
        self.assertEqual(rows(f, as_of=3), [("d3", "A1", 0)])
        for call in (lambda: f.amend("A1", 5, severity=1), lambda: f.withdraw("A1", 5),
                     lambda: f.flag_exploited("A1", 5)):
            with self.assertRaises(DomainError) as caught:
                call()
            self.assertEqual(caught.exception.code, "withdrawn")

    def test_a_flag_found_late(self):
        f = libz_fleet()
        f.release("plain", "libq", "1.0.0", 3)
        with self.assertRaises(DomainError) as caught:
            f.flag_exploited("A1", 5, since=6)
        self.assertEqual(caught.exception.status, 422)
        self.assertEqual(f.flag_exploited("A1", 5, since=2)["exploited_day"], 2)
        self.assertTrue(f.list_exposures(as_of=2)["exposures"][0]["exploited"])
        self.assertFalse(f.list_exposures(as_of=2, known=4)["exposures"][0]["exploited"])
        g = fleet()
        released(g, "libz", "1.0.0")
        g.advise("A1", "plain", "libz", [{"introduced": None, "fixed": None}], 50, 10, 3)
        with self.assertRaises(DomainError) as caught:
            g.flag_exploited("A1", 5, since=2)
        self.assertEqual(caught.exception.code, "before_publication")


class AcceptanceTest(unittest.TestCase):
    def test_an_accepted_exposure_weighs_nothing_and_is_not_overdue(self):
        f = libz_fleet()
        f.release("plain", "libq", "1.0.0", 95)
        self.assertTrue(f.list_exposures()["exposures"][0]["overdue"])
        got = f.accept("d3", "A1", 120, 95)
        self.assertEqual(got, {"deployment_id": "d3", "advisory_id": "A1", "from": 95,
                               "until": 120})
        row = f.list_exposures()["exposures"][0]
        self.assertEqual((row["accepted_until"], row["overdue"]), (120, False))
        self.assertEqual(f.summary()["risk"], 0)
        self.assertEqual(f.summary(as_of=94)["risk"], 1 * 50 * 5)

    def test_not_exposed(self):
        f = libz_fleet()
        for advisory_id in ("A1", "nope"):
            with self.assertRaises(DomainError) as caught:
                f.accept("d1", advisory_id, 9, 1)
            self.assertEqual(caught.exception.code, "not_exposed")

    def test_the_plan_leaves_an_accepted_exposure_alone(self):
        f = libz_fleet()
        f.accept("d3", "A1", 30, 0)
        self.assertEqual(f.plan(0, 5)["upgrades"], [])
        self.assertEqual(f.plan(31, 5)["upgrades"][0]["deployment_id"], "d3")


class KnownTest(unittest.TestCase):
    def test_known_must_follow_as_of_and_stay_in_range(self):
        f = libz_fleet()
        f.release("plain", "libq", "1.0.0", 5)
        self.assertEqual(f.summary(as_of=2, known=5), f.summary(as_of=2))
        for as_of, known in ((3, 2), (2, 6), (None, 3)):
            self.assertRaises(DomainError, f.summary, as_of=as_of, known=known)


if __name__ == "__main__":
    unittest.main()
