"""The indexes behind fast plans: release spans, range minimum, and the planner's target
search checked against a brute force over every newer release."""
import random
import unittest

from exposure.domain.catalog import Advisory, Catalog
from exposure.domain.planner import LOOKAHEAD_DAYS, _Scorer, plan_upgrades
from exposure.domain.rangemin import RangeMin
from exposure.domain.versions import inside
from helpers import fleet


class RangeMinTest(unittest.TestCase):
    def test_against_brute_force(self):
        rng = random.Random(7)
        for size in (1, 2, 3, 5, 8, 17, 64):
            values = [rng.randrange(5) for _ in range(size)]
            table = RangeMin(values)
            for low in range(size):
                for high in range(low + 1, size + 1):
                    want = min((v, -i) for i, v in enumerate(values) if low <= i < high)
                    self.assertEqual(table.min(low, high), (want[0], -want[1]))


class SpansTest(unittest.TestCase):
    def test_spans_match_inside(self):
        rng = random.Random(3)
        catalog = Catalog()
        versions = sorted({f"{rng.randrange(3)}.{rng.randrange(12)}.{rng.randrange(3)}"
                           for _ in range(40)})
        for v in versions:
            catalog.add_release("p", v, 0)
        for n in range(30):
            ranges = []
            for _ in range(rng.randint(1, 4)):
                a, b = sorted(rng.sample(versions + [None, None], 2), key=str)
                introduced, fixed = (a, b) if a is None or b is None or a < b else (b, a)
                if introduced and fixed and introduced == fixed:
                    fixed = None
                ranges.append({"introduced": introduced, "fixed": fixed})
            catalog.add_advisory(Advisory(f"A{n}", "p", ranges, 50, 10, 0))
        index = catalog.index("p")
        for position, version in enumerate(index.versions):
            for advisory in catalog.advisories_of("p"):
                spanned = any(lo <= position < hi for lo, hi in index.spans[advisory.advisory_id])
                self.assertEqual(spanned, inside(version, advisory.ranges),
                                 (version, advisory.ranges))
            self.assertEqual(catalog.covering("p", version),
                             frozenset(a.advisory_id for a in catalog.advisories_of("p")
                                       if inside(version, a.ranges)))


class TargetSearchTest(unittest.TestCase):
    """The sweep must pick exactly what scoring every newer release one by one picks."""

    def test_against_brute_force(self):
        rng = random.Random(11)
        for trial in range(60):
            f = fleet(deployments=[(f"d{i}", "t1", rng.randint(1, 5),
                                    rng.sample(range(7), rng.randint(1, 7)))
                                   for i in range(6)])
            versions = [f"1.{m}.0" for m in range(rng.randint(2, 25))]
            for v in versions:
                f.release("p", v, 0)
            for n in range(rng.randint(1, 12)):
                low = rng.randrange(len(versions))
                high = rng.randrange(low + 1, len(versions) + 1)
                fixed = versions[high] if high < len(versions) else None
                f.advise(f"A{n:02}", "p", [{"introduced": versions[low], "fixed": fixed}],
                         rng.randint(0, 100), rng.randint(0, 1000), 0)
            for i in range(6):
                f.scan(f"d{i}", 0, [("p", rng.choice(versions))])
            if trial % 3 == 0:
                f.flag_exploited("A00", 0)
            day = rng.randint(0, 6)
            scorer = _Scorer(f.catalog, day)
            for deployment in f.deployments.values():
                held = f.exposures.of(deployment.deployment_id)
                if not held:
                    continue
                horizon = deployment.days_to_next_window(day) + LOOKAHEAD_DAYS
                got = scorer.best_target(deployment, "p", held, horizon)
                self.assertEqual(got, _brute_best(f, scorer, deployment, held, horizon),
                                 f"trial {trial} {deployment.deployment_id}")

    def test_plan_rules_hold_on_random_fleets(self):
        rng = random.Random(5)
        for _ in range(30):
            f = fleet(deployments=[(f"d{i}", "t1", 3, rng.sample(range(7), 2))
                                   for i in range(8)])
            versions = [f"2.{m}.0" for m in range(10)]
            for package in ("p", "q"):
                for v in versions:
                    f.release(package, v, 0)
                for n in range(4):
                    low = rng.randrange(9)
                    f.advise(f"{package}{n}", package, [{"introduced": versions[low],
                                                        "fixed": versions[rng.randrange(low + 1,
                                                                                        10)]}],
                             60, 50, 0)
            for i in range(8):
                f.scan(f"d{i}", 0, [("p", rng.choice(versions)), ("q", rng.choice(versions))])
            day, slots = rng.randint(0, 6), rng.randint(0, 6)
            plan = plan_upgrades(f.catalog, [f.deployments[d] for d in sorted(f.deployments)],
                                 f.exposures, day, slots)
            self.assertLessEqual(len(plan), slots)
            planned = {(u.deployment_id, u.package) for u in plan}
            self.assertEqual(len(planned), len(plan))
            for u in plan:
                deployment = f.deployments[u.deployment_id]
                self.assertTrue(deployment.in_window(day))
                running = deployment.packages[u.package]
                self.assertGreater(versions.index(u.version), versions.index(running))
            if len(plan) < slots:                     # rule 4: nothing closable was left out
                for d, deployment in f.deployments.items():
                    if not deployment.in_window(day):
                        continue
                    for exposure in f.exposures.of(d).values():
                        if (d, exposure.package) in planned:
                            continue
                        advisory = f.catalog.advisories[exposure.advisory_id]
                        closable = [v for v in versions[versions.index(exposure.version) + 1:]
                                    if not inside(v, advisory.ranges)]
                        self.assertEqual(closable, [], (d, exposure.advisory_id))


def _brute_best(f, scorer, deployment, held, horizon):
    best = None
    index = f.catalog.index("p")
    for position in range(index.newer_than(deployment.packages["p"]), len(index.versions)):
        version = index.versions[position]
        covered = f.catalog.covering("p", version)
        if all(a in covered for a in held):
            continue
        score = sum(scorer.expected_weight(a, held[a].fix_by, horizon)
                    for a in held if a not in covered)
        score -= sum(scorer._fresh_weight(a, horizon)  # pylint: disable=protected-access
                     for a in covered if a not in held)
        score *= deployment.criticality
        if best is None or score >= best[0]:
            best = (score, version)
    return best


if __name__ == "__main__":
    unittest.main()
