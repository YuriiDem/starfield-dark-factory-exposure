"""Plans: the hard rules of spec §1 (3, 4) and the planner's choices."""
import unittest

from exposure.domain.errors import DomainError
from helpers import advise, fleet, released

# d1: criticality 3, windows [0]; d2: 5, [0, 3]; d3: 1, every day.


def upgrades(plan):
    return [(u["deployment_id"], u["package"], u["version"]) for u in plan["upgrades"]]


class RulesTest(unittest.TestCase):
    def test_only_deployments_in_their_window(self):
        f = fleet()
        released(f, "libz", "1.0.0", "2.0.0")
        advise(f, "A1", None, "2.0.0")
        for d in ("d1", "d2", "d3"):
            f.scan(d, 1, [("plain", "libz", "1.0.0")])
        self.assertEqual(upgrades(f.plan(1, 10)), [("d3", "libz", "2.0.0")])
        self.assertEqual(upgrades(f.plan(3, 10)), [("d2", "libz", "2.0.0"),
                                                   ("d3", "libz", "2.0.0")])
        self.assertEqual(len(f.plan(7, 10)["upgrades"]), 3)          # 7 mod 7 = 0

    def test_slots_and_one_upgrade_per_package(self):
        f = fleet()
        released(f, "libz", "1.0.0", "2.0.0")
        released(f, "abc", "1.0.0", "2.0.0")
        advise(f, "A1", None, "2.0.0")
        advise(f, "A2", None, "2.0.0")
        advise(f, "B1", None, "2.0.0", package="abc")
        for d in ("d1", "d2", "d3"):
            f.scan(d, 0, [("plain", "libz", "1.0.0"), ("plain", "abc", "1.0.0")])
        plan = f.plan(0, 4)
        got = upgrades(plan)
        self.assertEqual(len(got), 4)
        self.assertEqual(len({(d, p) for d, p, _ in got}), 4)
        self.assertEqual(got, sorted(got))
        self.assertEqual(len(f.plan(7, 100)["upgrades"]), 6)          # every pair, no more
        self.assertEqual(f.plan(14, 0)["upgrades"], [])

    def test_fills_every_slot_while_something_closes(self):
        f = fleet(deployments=[(f"d{i:02}", "t1", 1 + i % 5, [0]) for i in range(30)])
        released(f, "libz", "1.0.0", "1.1.0")
        advise(f, "A1", "1.0.0", "1.1.0", severity=5)
        for i in range(30):
            f.scan(f"d{i:02}", 0, [("plain", "libz", "1.0.0")])
        self.assertEqual(len(f.plan(0, 12)["upgrades"]), 12)

    def test_only_released_newer_versions_that_close(self):
        f = fleet()
        released(f, "libz", "0.9.0", "1.0.0", "1.5.0")
        advise(f, "A1", "1.0.0", None)                # nothing released closes it
        f.scan("d3", 0, [("plain", "libz", "1.0.0")])
        self.assertEqual(f.plan(0, 5)["upgrades"], [])

    def test_one_plan_per_day_and_stale(self):
        f = fleet()
        f.plan(4, 1)
        with self.assertRaises(DomainError) as caught:
            f.plan(4, 1)
        self.assertEqual(caught.exception.code, "already_planned")
        with self.assertRaises(DomainError) as caught:
            f.plan(3, 1)
        self.assertEqual(caught.exception.code, "stale_time")

    def test_a_plan_changes_nothing_that_runs(self):
        f = fleet()
        released(f, "libz", "1.0.0", "2.0.0")
        advise(f, "A1", None, "2.0.0")
        f.scan("d3", 0, [("plain", "libz", "1.0.0")])
        f.plan(0, 1)
        self.assertEqual(f.get_deployment("d3")["packages"][0]["version"], "1.0.0")
        self.assertEqual(len(f.list_exposures()["exposures"]), 1)


class ChoiceTest(unittest.TestCase):
    def test_target_avoids_other_advisories(self):
        f = fleet()
        released(f, "libz", "1.0.0", "1.1.0", "1.2.0", "1.3.0")
        advise(f, "A1", "1.0.0", "1.1.0")
        advise(f, "A2", "1.1.0", "1.2.0", severity=90)
        advise(f, "A3", "1.3.0", None, severity=90)     # the newest is exposed too
        f.scan("d3", 0, [("plain", "libz", "1.0.0")])
        self.assertEqual(upgrades(f.plan(0, 1)), [("d3", "libz", "1.2.0")])

    def test_prefers_the_newest_safe_version(self):
        f = fleet()
        released(f, "libz", "1.0.0", "1.1.0", "1.2.0", "1.3.0")
        advise(f, "A1", "1.0.0", "1.1.0")
        f.scan("d3", 0, [("plain", "libz", "1.0.0")])
        self.assertEqual(upgrades(f.plan(0, 1)), [("d3", "libz", "1.3.0")])

    def test_ranks_by_weight_and_window_scarcity(self):
        # d1 (criticality 3) is patched once a week, d3 (criticality 1) every day: with
        # one slot, the exposure that would otherwise wait a week goes first.
        f = fleet()
        released(f, "libz", "1.0.0", "2.0.0")
        advise(f, "A1", None, "2.0.0", severity=50)
        f.scan("d1", 0, [("plain", "libz", "1.0.0")])
        f.scan("d3", 0, [("plain", "libz", "1.0.0")])
        self.assertEqual(upgrades(f.plan(0, 1)), [("d1", "libz", "2.0.0")])

    def test_exploited_first(self):
        f = fleet(deployments=[("d1", "t1", 1, [0]), ("d2", "t1", 1, [0])])
        released(f, "libz", "1.0.0", "2.0.0")
        released(f, "abc", "1.0.0", "2.0.0")
        advise(f, "A1", None, "2.0.0", severity=60)
        advise(f, "B1", None, "2.0.0", package="abc", severity=30)
        f.scan("d1", 0, [("plain", "libz", "1.0.0")])
        f.scan("d2", 0, [("plain", "abc", "1.0.0")])
        f.flag_exploited("B1", 0)
        self.assertEqual(upgrades(f.plan(0, 1)), [("d2", "abc", "2.0.0")])

    def test_one_upgrade_closing_several_beats_one_closing_one(self):
        f = fleet(deployments=[("d1", "t1", 2, [0]), ("d2", "t1", 3, [0])])
        released(f, "libz", "1.0.0", "2.0.0")
        released(f, "abc", "1.0.0", "2.0.0")
        for advisory_id in ("A1", "A2", "A3"):
            advise(f, advisory_id, None, "2.0.0", severity=40)
        advise(f, "B1", None, "2.0.0", package="abc", severity=60)
        f.scan("d1", 0, [("plain", "libz", "1.0.0")])
        f.scan("d2", 0, [("plain", "abc", "1.0.0")])
        self.assertEqual(upgrades(f.plan(0, 1)), [("d1", "libz", "2.0.0")])


if __name__ == "__main__":
    unittest.main()
