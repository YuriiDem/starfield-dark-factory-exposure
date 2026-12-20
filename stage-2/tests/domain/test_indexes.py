"""The indexes behind fast plans: target spans, range minimum, the scorer checked against a
brute force over every newer target, and the plan rules with shared slots on random fleets."""
import random
import unittest

from exposure.domain.catalog import Advisory, Catalog
from exposure.domain.planner import plan_upgrades
from exposure.domain.rangemin import RangeMin
from exposure.domain.scoring import Scorer
from exposure.domain.versions import inside, order_key
from helpers import fleet

ECOSYSTEMS = ("plain", "wren", "heron", "crane")


def versions_of(ecosystem, count):
    """`count` distinct versions of `ecosystem`, oldest first."""
    made = {"plain": lambda m: f"1.{m}.0", "wren": lambda m: f"1.{m}.0",
            "heron": lambda m: f"1.{m}", "crane": lambda m: f"1.{m}-1"}[ecosystem]
    return [made(m) for m in range(count)]


class RangeMinTest(unittest.TestCase):
    def test_against_brute_force(self):
        rng = random.Random(7)
        for size in (1, 2, 3, 5, 8, 17, 64):
            values = [rng.randrange(5) for _ in range(size)]
            table = RangeMin(values)
            for low in range(size):
                self.assertEqual(table.value(low), values[low])
                for high in range(low + 1, size + 1):
                    want = min((v, -i) for i, v in enumerate(values) if low <= i < high)
                    self.assertEqual(table.min(low, high), (want[0], -want[1]))


class SpansTest(unittest.TestCase):
    def test_spans_match_inside_and_skip_yanked(self):
        rng = random.Random(3)
        for ecosystem in ECOSYSTEMS:
            catalog, key = Catalog(), (ecosystem, "p")
            versions = versions_of(ecosystem, 30)
            for v in versions:
                catalog.add_release(key, v, 0)
            for v in rng.sample(versions, 5):
                catalog.yank(key, v, 1)
            for n in range(20):
                ranges = []
                for _ in range(rng.randint(1, 3)):
                    low = rng.randrange(29)
                    ranges.append({"introduced": rng.choice([None, versions[low]]),
                                   "fixed": rng.choice([None, versions[rng.randrange(low + 1,
                                                                                     30)]])})
                catalog.add_advisory(Advisory(f"A{n}", ecosystem, "p", ranges, 50, 10, 0))
            index = catalog.index(key)
            targets = [v for v in versions if catalog.release_of(key, v).yanked_day is None]
            self.assertEqual(index.versions, targets)
            for position, version in enumerate(index.versions):
                for advisory in catalog.advisories_of(key):
                    spanned = any(lo <= position < hi
                                  for lo, hi in index.spans[advisory.advisory_id])
                    self.assertEqual(spanned, inside(ecosystem, version, advisory.ranges))


class ScorerTest(unittest.TestCase):
    """The sweep's best option, and `score_at`, against scoring every newer target."""

    def test_against_brute_force(self):
        rng = random.Random(11)
        for trial in range(60):
            ecosystem = ECOSYSTEMS[trial % 4]
            key = (ecosystem, "p")
            f = fleet(deployments=[(f"d{i}", "t1", rng.randint(1, 5),
                                    rng.sample(range(7), rng.randint(1, 7)))
                                   for i in range(6)])
            versions = versions_of(ecosystem, rng.randint(2, 25))
            for v in versions:
                f.release(ecosystem, "p", v, 0)
            for n in range(rng.randint(1, 12)):
                low = rng.randrange(len(versions) - 1)
                high = rng.randrange(low + 1, len(versions) + 1)
                fixed = versions[high] if high < len(versions) else None
                f.advise(f"A{n:02}", ecosystem, "p",
                         [{"introduced": versions[low], "fixed": fixed}],
                         rng.randint(0, 100), rng.randint(0, 1000), 0)
            for i in range(6):
                f.scan(f"d{i}", 0, [(ecosystem, "p", rng.choice(versions))])
            if trial % 3 == 0:
                f.flag_exploited("A00", 0)
            if trial % 4 == 1:
                f.yank(ecosystem, "p", rng.choice(versions), 0)
            scorer = Scorer(f.catalog, rng.randint(0, 6))
            index = f.catalog.index(key)
            for deployment in f.deployments.values():
                held = f.exposures.of(deployment.deployment_id)
                if not held:
                    continue
                pair = scorer.pair(deployment, key, held)
                brute = {}
                for position in range(index.newer_than(ecosystem, deployment.packages[key]),
                                      len(index.versions)):
                    covered = f.catalog.covering(key, index.versions[position])
                    if all(a in covered for a in held):
                        continue
                    brute[position] = pair.score_at(position) if pair else None
                    self.assertEqual(brute[position], _brute_score(
                        scorer, pair, deployment, held, covered), (trial, position))
                if not brute:
                    self.assertIsNone(pair, trial)
                    continue
                best = max(brute.items(), key=lambda item: (item[1], item[0]))
                self.assertEqual(pair.options[0], (best[1], best[0]), trial)
                for score, position in pair.options:
                    self.assertEqual(brute[position], score)


def _brute_score(scorer, pair, deployment, held, covered):
    horizon = _horizon(deployment, scorer.day)
    kept = sum(scorer.expected_weight(a, held[a].fix_by, horizon) for a in held
               if a not in covered)
    opened = sum(scorer._fresh_weight(a, horizon)  # pylint: disable=protected-access
                 for a in covered if a not in held)
    return deployment.criticality * (kept - opened)


def _horizon(deployment, day):
    from exposure.domain.scoring import LONGEST_WAIT, LOOKAHEAD_DAYS  # pylint: disable=import-outside-toplevel
    return min(deployment.days_to_next_patch(day), LONGEST_WAIT) + LOOKAHEAD_DAYS


class PlanRulesTest(unittest.TestCase):
    """Rules 3 and 4 with shared slots, yanks and freezes, as the simulator checks them."""

    def test_on_random_fleets(self):
        rng = random.Random(5)
        for trial in range(80):
            f = fleet(deployments=[(f"d{i}", "t1", rng.randint(1, 5), rng.sample(range(7), 3))
                                   for i in range(10)])
            packages = [(rng.choice(ECOSYSTEMS), name) for name in ("p", "q", "r")]
            versions = {}
            for key in packages:
                versions[key] = versions_of(key[0], 8)
                for v in versions[key]:
                    f.release(*key, v, 0)
                for n in range(3):
                    low = rng.randrange(7)
                    f.advise(f"{key[1]}{n}", *key, [{"introduced": versions[key][low],
                                                     "fixed": versions[key][rng.randrange(
                                                         low + 1, 8)]}],
                             rng.randint(1, 100), 50, 0)
                f.yank(*key, rng.choice(versions[key]), 0)
            for i in range(10):
                f.scan(f"d{i}", 0, [(*key, rng.choice(versions[key])) for key in packages])
                if rng.random() < 0.3:
                    f.freeze(f"d{i}", 0, rng.randint(0, 9), 0)
            day, slots = rng.randint(0, 9), rng.randint(0, 6)
            plan = plan_upgrades(f.catalog, [f.deployments[d] for d in sorted(f.deployments)],
                                 f.exposures, day, slots)
            self._check(f, plan, day, slots, trial)

    def _check(self, f, plan, day, slots, trial):  # pylint: disable=too-many-arguments
        taken = {(u.ecosystem, u.package, order_key(u.ecosystem, u.version))
                 for u in plan if u.ecosystem != "plain"}
        used = len(taken) + sum(u.ecosystem == "plain" for u in plan)
        self.assertLessEqual(used, slots, trial)
        planned = {(u.deployment_id, (u.ecosystem, u.package)) for u in plan}
        self.assertEqual(len(planned), len(plan), trial)
        for u in plan:
            deployment, key = f.deployments[u.deployment_id], (u.ecosystem, u.package)
            self.assertTrue(deployment.can_patch(day), trial)
            release = f.catalog.release_of(key, u.version)
            self.assertIsNotNone(release)
            self.assertIsNone(release.yanked_day, trial)
            self.assertEqual(release.version, u.version)
            self.assertGreater(order_key(u.ecosystem, u.version),
                               order_key(u.ecosystem, deployment.packages[key]), trial)
        if used < slots:
            for d, deployment in f.deployments.items():
                if not deployment.can_patch(day):
                    continue
                for exposure in f.exposures.of(d).values():
                    if (d, exposure.key) in planned:
                        continue
                    advisory = f.catalog.advisories[exposure.advisory_id]
                    index = f.catalog.index(exposure.key)
                    start = index.newer_than(exposure.ecosystem, exposure.version)
                    closers = [v for v in index.versions[start:]
                               if not inside(exposure.ecosystem, v, advisory.ranges)]
                    self.assertEqual(closers, [], (trial, d, exposure.advisory_id))


if __name__ == "__main__":
    unittest.main()
