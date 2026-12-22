"""The fleet: days, releases, advisories, scans, changes, exposures and the summary."""
import unittest

from exposure.domain.errors import DomainError
from helpers import advise, fleet, released


class FleetTest(unittest.TestCase):
    def assertRefused(self, status, code, call, *args, **kwargs):  # pylint: disable=invalid-name
        with self.assertRaises(DomainError) as caught:
            call(*args, **kwargs)
        self.assertEqual((caught.exception.status, caught.exception.code), (status, code))


class DaysTest(FleetTest):
    def test_highest_day_rises_only_on_success(self):
        f = fleet()
        released(f, "libz", "1.0.0", day=4)
        self.assertEqual(f.highest_day, 4)
        self.assertRefused(409, "already_released", f.release, "plain", "libz", "1.0.0", 9)
        self.assertEqual(f.highest_day, 4)
        f.release("plain", "libz", "1.1.0", 4)           # the same day is fine
        self.assertRefused(409, "stale_time", f.release, "plain", "libz", "2.0.0", 3)
        self.assertFalse(f.catalog.is_released(("plain", "libz"), "2.0.0"))

    def test_stale_comes_before_state(self):
        f = fleet()
        released(f, "libz", "1.0.0", day=20)
        self.assertRefused(409, "stale_time", f.release, "plain", "libz", "1.0.0", 1)
        self.assertRefused(409, "stale_time", f.scan, "d1", 5, [("plain", "libz", "9.9.9")])
        self.assertRefused(409, "unknown_release", f.scan, "d1", 6, [("plain", "libz", "9.9.9")])

    def test_accept_day_never_lowers(self):
        f = fleet()
        f.accept_day(7)
        f.accept_day(3)
        self.assertEqual(f.highest_day, 7)


class AdvisoryTest(FleetTest):
    def test_record_and_flag(self):
        f = fleet()
        got = advise(f, "A1", "1.0.0", "1.2.0", severity=75, likelihood=120, day=3)
        self.assertEqual(got, {"advisory_id": "A1", "ecosystem": "plain", "package": "libz",
                               "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                               "severity": 75, "likelihood": 120, "published_day": 3,
                               "exploited_day": None, "amended_day": None,
                               "withdrawn_day": None})
        self.assertRefused(409, "already_exists", advise, f, "A1", None, "2.0.0", day=3)
        self.assertEqual(f.flag_exploited("A1", 9)["exploited_day"], 9)
        self.assertRefused(409, "already_exploited", f.flag_exploited, "A1", 10)
        self.assertRefused(404, "not_found", f.flag_exploited, "nope", 10)
        self.assertEqual(f.get_advisory("A1")["exploited_day"], 9)

    def test_publication_opens_exposures_for_what_runs(self):
        f = fleet()
        released(f, "libz", "1.0.0", "1.1.0")
        f.scan("d1", 2, [("plain", "libz", "1.0.0")])
        f.scan("d2", 2, [("plain", "libz", "1.1.0")])
        advise(f, "A1", "1.0.0", "1.1.0", severity=95, day=5)
        rows = f.list_exposures()["exposures"]
        self.assertEqual([(r["deployment_id"], r["opened_day"], r["fix_by"]) for r in rows],
                         [("d1", 5, 12)])


class ScanTest(FleetTest):
    def test_replaces_what_runs(self):
        f = fleet()
        released(f, "libz", "1.0.0")
        released(f, "abc", "2.0.0")
        self.assertIsNone(f.get_deployment("d1")["last_scan_day"])
        got = f.scan("d1", 1, [("plain", "libz", "1.0.0"), ("plain", "abc", "2.0.0")])
        self.assertEqual(got["packages"], [{"ecosystem": "plain", "package": "abc", "version": "2.0.0"},
                                           {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])
        self.assertEqual(got["last_scan_day"], 1)
        self.assertEqual(f.scan("d1", 2, [])["packages"], [])

    def test_refusals_change_nothing(self):
        f = fleet()
        released(f, "libz", "1.0.0")
        f.scan("d1", 1, [("plain", "libz", "1.0.0")])
        self.assertRefused(409, "unknown_release", f.scan, "d1", 2,
                           [("plain", "libz", "1.0.0"), ("plain", "abc", "1.0.0")])
        self.assertRefused(422, "validation_failed", f.scan, "d1", 2,
                           [("plain", "libz", "1.0.0"), ("plain", "libz", "1.0.0")])
        self.assertRefused(404, "not_found", f.scan, "zz", 2, [])
        self.assertEqual(f.get_deployment("d1")["last_scan_day"], 1)
        self.assertEqual(f.highest_day, 1)

    def test_exposure_lifecycle(self):
        f = fleet()
        released(f, "libz", "1.0.0", "1.0.5", "1.1.0", "1.2.0")
        advise(f, "A1", "1.0.0", "1.2.0", severity=40)      # +90
        f.scan("d1", 3, [("plain", "libz", "1.0.0")])
        row = f.list_exposures()["exposures"][0]
        self.assertEqual((row["opened_day"], row["fix_by"], row["version"]), (3, 93, "1.0.0"))
        f.scan("d1", 6, [("plain", "libz", "1.1.0")])               # still exposed: same exposure
        row = f.list_exposures()["exposures"][0]
        self.assertEqual((row["opened_day"], row["fix_by"], row["version"]), (3, 93, "1.1.0"))
        f.scan("d1", 8, [("plain", "libz", "1.2.0")])               # closed
        self.assertEqual(f.list_exposures()["exposures"], [])
        f.scan("d1", 9, [("plain", "libz", "1.0.5")])               # opens again: a new exposure
        row = f.list_exposures()["exposures"][0]
        self.assertEqual((row["opened_day"], row["fix_by"]), (9, 99))

    def test_a_release_changes_no_exposure(self):
        f = fleet()
        released(f, "libz", "1.0.0")
        advise(f, "A1", None, "2.0.0")
        f.scan("d1", 0, [("plain", "libz", "1.0.0")])
        f.release("plain", "libz", "2.0.0", 1)
        self.assertEqual(len(f.list_exposures()["exposures"]), 1)

    def test_fix_by_bands(self):
        f = fleet()
        released(f, "libz", "1.0.0")
        for advisory_id, severity in (("A90", 90), ("A89", 89), ("A70", 70), ("A69", 69),
                                      ("A40", 40), ("A39", 39), ("A00", 0)):
            advise(f, advisory_id, None, None, severity=severity)
        f.scan("d1", 10, [("plain", "libz", "1.0.0")])
        got = {r["advisory_id"]: r["fix_by"] for r in f.list_exposures()["exposures"]}
        self.assertEqual(got, {"A90": 17, "A89": 40, "A70": 40, "A69": 100, "A40": 100,
                               "A39": 190, "A00": 190})


class ChangeTest(FleetTest):
    def test_new_values_and_fix_by_kept(self):
        f = fleet()
        released(f, "libz", "1.0.0")
        advise(f, "A1", None, None, severity=90)
        f.scan("d1", 0, [("plain", "libz", "1.0.0")])
        got = f.change("d1", 20, criticality=5, windows=[4, 1])
        self.assertEqual((got["criticality"], got["windows"]), (5, [4, 1]))
        self.assertEqual(f.change("d1", 21, windows=[2])["criticality"], 5)
        self.assertEqual(f.list_exposures()["exposures"][0]["fix_by"], 7)
        self.assertRefused(422, "validation_failed", f.change, "d1", 22)
        self.assertRefused(422, "validation_failed", f.change, "d1", 22, windows=[1, 1])
        self.assertRefused(422, "validation_failed", f.change, "d1", 22, criticality=6)


class ListTest(FleetTest):
    def setUp(self):
        self.f = fleet(deployments=[(f"d{i}", "t1" if i % 2 else "t2", 1, [0])
                                    for i in range(1, 6)])
        released(self.f, "libz", "1.0.0")
        for advisory_id in ("A2", "A1", "A10"):
            advise(self.f, advisory_id, None, None)
        for i in range(1, 6):
            self.f.scan(f"d{i}", 0, [("plain", "libz", "1.0.0")])

    def test_order_and_pages(self):
        everything = self.f.list_exposures(limit=500)
        pairs = [(r["deployment_id"], r["advisory_id"]) for r in everything["exposures"]]
        self.assertEqual(pairs, sorted(pairs))
        self.assertEqual(pairs[:3], [("d1", "A1"), ("d1", "A10"), ("d1", "A2")])
        self.assertFalse(everything["has_more"])
        walked, after = [], None
        while True:
            page = self.f.list_exposures(limit=4, after=after)
            walked += [(r["deployment_id"], r["advisory_id"]) for r in page["exposures"]]
            if not page["has_more"]:
                break
            after = walked[-1]
        self.assertEqual(walked, pairs)
        exact = self.f.list_exposures(limit=15)
        self.assertEqual((len(exact["exposures"]), exact["has_more"]), (15, False))

    def test_after_need_not_exist(self):
        page = self.f.list_exposures(after=("d2", "A15"))
        self.assertEqual(page["exposures"][0]["advisory_id"], "A2")
        self.assertEqual(self.f.list_exposures(after=("z", "z"))["exposures"], [])

    def test_scoping(self):
        team = self.f.list_exposures(team_id="t2")["exposures"]
        self.assertEqual({r["deployment_id"] for r in team}, {"d2", "d4"})
        one = self.f.list_exposures(deployment_id="d3")["exposures"]
        self.assertEqual({r["deployment_id"] for r in one}, {"d3"})
        self.assertRefused(404, "not_found", self.f.list_exposures, team_id="t2",
                           deployment_id="d3")
        self.assertRefused(404, "not_found", self.f.list_exposures, deployment_id="d9")


class ListAgainstBruteForceTest(FleetTest):
    def test_every_filter_and_page_while_exposures_open_and_close(self):
        import random  # pylint: disable=import-outside-toplevel
        rng = random.Random(9)
        f = fleet(deployments=[(f"d{i}", f"t{i % 3}", 1, [0]) for i in range(9)])
        versions = [f"1.{m}.0" for m in range(6)]
        for v in versions:
            f.release("plain", "p", v, 0)
        for n in range(12):
            low = rng.randrange(5)
            f.advise(f"A{n}", "plain", "p", [{"introduced": versions[low], "fixed": versions[low + 1]}],
                     50, 10, 0)
        for step in range(150):
            f.scan(f"d{rng.randrange(9)}", 0, [("plain", "p", rng.choice(versions))])
            everything = sorted((d, a) for d, t in f.timelines.items() for a in t.held)
            team, one = f"t{rng.randrange(3)}", f"d{rng.randrange(9)}"
            after = rng.choice([None, (f"d{rng.randrange(10)}", f"A{rng.randrange(13)}")]
                               + everything[:1])
            limit = rng.randint(1, 6)
            for kwargs, keep in (({}, lambda p: True),
                                 ({"team_id": team}, lambda p: f.team_of(p[0]) == team),
                                 ({"deployment_id": one}, lambda p: p[0] == one)):
                want = [p for p in everything if keep(p) and (after is None or p > after)]
                got = f.list_exposures(limit=limit, after=after, **kwargs)
                self.assertEqual([(r["deployment_id"], r["advisory_id"])
                                  for r in got["exposures"]], want[:limit], (step, kwargs))
                self.assertEqual(got["has_more"], len(want) > limit, (step, kwargs))


class SummaryTest(FleetTest):
    def test_weights(self):
        f = fleet()                                   # d1 criticality 3, d2 criticality 5
        released(f, "libz", "1.0.0")
        advise(f, "A1", None, None, severity=95)      # fix_by 7
        advise(f, "A2", None, None, severity=10)      # fix_by 180
        f.scan("d1", 0, [("plain", "libz", "1.0.0")])
        self.assertEqual(f.summary(), {"day": 0, "open_exposures": 2, "overdue": 0,
                                       "exploited_open": 0, "risk": 3 * 95 + 3 * 10})
        f.flag_exploited("A1", 8)
        self.assertEqual(f.summary(), {"day": 8, "open_exposures": 2, "overdue": 1,
                                       "exploited_open": 1,
                                       "risk": 3 * 95 * 10 * 5 + 3 * 10})
        row = f.list_exposures()["exposures"][0]
        self.assertEqual((row["exploited"], row["overdue"]), (True, True))
        f.change("d1", 8, criticality=1)              # today's criticality counts
        self.assertEqual(f.summary()["risk"], 95 * 10 * 5 + 10)


if __name__ == "__main__":
    unittest.main()
