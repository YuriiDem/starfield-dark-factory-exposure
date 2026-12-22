"""Stage 3: requirements, via, rules 3 and 4 with sets, reads of the past, stage-2 import."""
import copy
import json
import random
import unittest

from exposure.domain.errors import DomainError
from exposure.domain.fleet import Fleet
from exposure.domain.planner import plan_upgrades
from exposure.domain.risk import weight
from exposure.domain.versions import inside, order_key
from helpers import fleet

EVERY_DAY = [0, 1, 2, 3, 4, 5, 6]


def needs(package, introduced=None, fixed=None):
    return {"package": package, "range": {"introduced": introduced, "fixed": fixed}}


def bundle_fleet():
    """The spec's example: libz, api and worker at 1.0.0; both clients require libz below
    1.1.0; api 2.0.0 requires libz >= 1.1.0, worker 2.0.0 requires libz in [1.1.0, 2.0.0)."""
    f = fleet(deployments=[("d1", "t1", 3, EVERY_DAY)])
    for v in ("1.0.0", "1.1.0", "2.0.0"):
        f.release("wren", "libz", v, 0)
    f.release("wren", "api", "1.0.0", 0, [needs("libz", None, "1.1.0")])
    f.release("wren", "api", "2.0.0", 0, [needs("libz", "1.1.0")])
    f.release("wren", "worker", "1.0.0", 0, [needs("libz", None, "1.1.0")])
    f.release("wren", "worker", "2.0.0", 0, [needs("libz", "1.1.0", "2.0.0")])
    f.advise("A1", "wren", "libz", [{"introduced": None, "fixed": "1.1.0"}], 90, 100, 0)
    f.scan("d1", 0, [("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0"),
                     ("wren", "worker", "1.0.0")])
    return f


def upgrades(plan):
    return sorted((u["deployment_id"], u["package"], u["version"]) for u in plan["upgrades"])


class RequiresTest(unittest.TestCase):
    def test_record_and_refusals(self):
        f = fleet()
        got = f.release("wren", "app", "2.1.0", 3, [needs("libz", "1.2.0", "2.0.0")])
        self.assertEqual(got["requires"], [needs("libz", "1.2.0", "2.0.0")])
        self.assertEqual(f.release("wren", "app", "2.2.0", 3)["requires"], [])
        for bad in ([needs("app")], [needs("libz"), needs("libz")],
                    [needs("libz", "2.0.0", "1.0.0")], [needs("libz", "1.0", None)],
                    [needs(f"p{i}") for i in range(11)], [{"package": "libz"}],
                    [{"package": "libz", "range": {"introduced": None}}], "x"):
            with self.assertRaises(DomainError, msg=bad):
                f.release("wren", "app", "9.9.9", 3, bad)
        self.assertFalse(f.catalog.is_released(("wren", "app"), "9.9.9"))


class ViaTest(unittest.TestCase):
    def test_top_level_packages(self):
        f = bundle_fleet()
        row = f.list_exposures()["exposures"][0]
        self.assertEqual(row["via"], ["api", "worker"])

    def test_itself_cycles_and_rescans(self):
        f = fleet(deployments=[("d1", "t1", 3, EVERY_DAY)])
        f.release("crane", "a", "1.0", 0, [needs("b")])
        f.release("crane", "b", "1.0", 0, [needs("a")])           # a cycle: no top
        f.release("crane", "c", "1.0", 0)
        f.release("crane", "c", "2.0", 0, [needs("a")])
        for name in ("a", "b", "c"):
            f.advise(f"A-{name}", "crane", name, [{"introduced": None, "fixed": None}], 50, 1, 0)
        f.scan("d1", 0, [("crane", "a", "1.0"), ("crane", "b", "1.0"), ("crane", "c", "1.0")])
        via = {r["package"]: r["via"] for r in f.list_exposures()["exposures"]}
        self.assertEqual(via, {"a": [], "b": [], "c": ["c"]})
        f.scan("d1", 1, [("crane", "a", "1.0"), ("crane", "b", "1.0"), ("crane", "c", "2.0")])
        via = {r["package"]: r["via"] for r in f.list_exposures()["exposures"]}
        self.assertEqual(via, {"a": ["c"], "b": ["c"], "c": ["c"]})
        past = {r["package"]: r["via"] for r in f.list_exposures(as_of=0)["exposures"]}
        self.assertEqual(past, {"a": [], "b": [], "c": ["c"]})


class BundleTest(unittest.TestCase):
    def test_three_slots_move_the_bundle(self):
        self.assertEqual(upgrades(bundle_fleet().plan(0, 3)),
                         [("d1", "api", "2.0.0"), ("d1", "libz", "1.1.0"),
                          ("d1", "worker", "2.0.0")])

    def test_two_slots_cannot(self):
        self.assertEqual(bundle_fleet().plan(0, 2)["upgrades"], [])

    def test_equal_bundles_share_slots(self):
        f = fleet(deployments=[(f"d{i}", "t1", 3, EVERY_DAY) for i in range(4)])
        for v in ("1.0.0", "1.1.0"):
            f.release("wren", "libz", v, 0)
        f.release("wren", "api", "1.0.0", 0, [needs("libz", None, "1.1.0")])
        f.release("wren", "api", "2.0.0", 0, [needs("libz", "1.1.0")])
        f.advise("A1", "wren", "libz", [{"introduced": None, "fixed": "1.1.0"}], 90, 100, 0)
        for i in range(4):
            f.scan(f"d{i}", 0, [("wren", "libz", "1.0.0"), ("wren", "api", "1.0.0")])
        self.assertEqual(len(f.plan(0, 2)["upgrades"]), 8)      # 2 slots, 4 deployments


def world_search(f, plan, deployment_id, key, targets, slots):
    """The simulator's rule-4 search (world_3.World.closing), written again here."""
    deployment = f.deployments[deployment_id]
    running = deployment.packages
    done = {(u["deployment_id"], (u["ecosystem"], u["package"])) for u in plan}

    def cost(ups):
        shared = {(u["ecosystem"], u["package"], order_key(u["ecosystem"], u["version"]))
                  for u in ups if u["ecosystem"] != "plain"}
        return len(shared) + sum(u["ecosystem"] == "plain" for u in ups)

    def broken(ups):
        now, moved = dict(running), set()
        for u in ups:
            if u["deployment_id"] == deployment_id:
                now[(u["ecosystem"], u["package"])] = u["version"]
                moved.add((u["ecosystem"], u["package"]))
        for k, v in now.items():
            for wanted in f.requires(k, v):
                dep = (k[0], wanted["package"])
                if (k in moved or dep in moved) and not (
                        dep in now and inside(k[0], now[dep], [wanted["range"]])):
                    return k, dep, wanted["range"]
        return None

    def newer(k):
        if (deployment_id, k) in done or k not in running:
            return []
        index = f.catalog.index(k)
        return index.versions[index.newer_than(k[0], running[k]):]

    seen = set()

    def search(chosen):
        if frozenset(chosen.items()) in seen:
            return None
        seen.add(frozenset(chosen.items()))
        extra = [{"deployment_id": deployment_id, "ecosystem": k[0], "package": k[1],
                  "version": v} for k, v in chosen.items()]
        if cost(plan + extra) > slots:
            return None
        problem = broken(plan + extra)
        if problem is None:
            return extra
        holder, dep, wanted = problem
        options = [(dep, v) for v in newer(dep) if dep not in chosen
                   and inside(dep[0], v, [wanted])]
        options += [(holder, v) for v in newer(holder) if holder not in chosen]
        for k, v in options:
            found = search({**chosen, k: v})
            if found:
                return found
        return None

    return any(search({key: v}) for v in targets)


class RulesTest(unittest.TestCase):
    """Rules 3 and 4 on random fleets with requirements, against the simulator's checks."""

    def test_on_random_fleets(self):
        rng = random.Random(3)
        for trial in range(60):
            f = fleet(deployments=[(f"d{i}", "t1", rng.randint(1, 5), rng.sample(range(7), 3))
                                   for i in range(6)])
            names = ["a", "b", "c", "d"]
            versions = [f"1.{m}.0" for m in range(6)]
            for i, name in enumerate(names):
                for m, v in enumerate(versions):
                    reqs = []
                    if i and rng.random() < 0.7:
                        low = max(0, m - rng.randint(0, 3))
                        reqs = [needs(names[rng.randrange(i)], versions[low],
                                      rng.choice([None, f"1.{m + 1}.0"]))]
                    f.release("wren", name, v, 0, reqs)
                for n in range(2):
                    low = rng.randrange(5)
                    f.advise(f"{name}{n}", "wren", name,
                             [{"introduced": versions[low], "fixed": versions[low + 1]}],
                             rng.randint(1, 100), 50, 0)
            for i in range(6):
                f.scan(f"d{i}", 0, [("wren", name, rng.choice(versions)) for name in names])
            day, slots = rng.randint(0, 6), rng.randint(0, 5)
            plan = [u.record() for u in plan_upgrades(
                f.catalog, [f.deployments[d] for d in sorted(f.deployments)], f.exposures,
                day, slots)]
            self._check(f, plan, day, slots, trial)

    def _check(self, f, plan, day, slots, trial):  # pylint: disable=too-many-arguments
        shared = {(u["ecosystem"], u["package"], order_key(u["ecosystem"], u["version"]))
                  for u in plan if u["ecosystem"] != "plain"}
        used = len(shared) + sum(u["ecosystem"] == "plain" for u in plan)
        self.assertLessEqual(used, slots, trial)
        for deployment_id in {u["deployment_id"] for u in plan}:
            deployment = f.deployments[deployment_id]
            self.assertTrue(deployment.can_patch(day), trial)
            now = dict(deployment.packages)
            moved = set()
            for u in plan:
                if u["deployment_id"] == deployment_id:
                    key = (u["ecosystem"], u["package"])
                    self.assertGreater(order_key(key[0], u["version"]),
                                       order_key(key[0], now[key]))
                    now[key] = u["version"]
                    moved.add(key)
            for key, version in now.items():
                for wanted in f.requires(key, version):
                    dep = (key[0], wanted["package"])
                    if key in moved or dep in moved:
                        self.assertTrue(dep in now and inside(key[0], now[dep], [wanted["range"]]),
                                        (trial, deployment_id, key, dep))
        if used < slots:
            done = {(u["deployment_id"], (u["ecosystem"], u["package"])) for u in plan}
            for deployment_id, deployment in f.deployments.items():
                if not deployment.can_patch(day):
                    continue
                for exposure in f.exposures.of(deployment_id).values():
                    if (deployment_id, exposure.key) in done:
                        continue
                    advisory = f.catalog.advisories[exposure.advisory_id]
                    index = f.catalog.index(exposure.key)
                    closers = [v for v in index.versions[index.newer_than(
                        exposure.ecosystem, exposure.version):]
                        if not inside(exposure.ecosystem, v, advisory.ranges)]
                    self.assertFalse(world_search(f, plan, deployment_id, exposure.key,
                                                  closers, slots),
                                     (trial, deployment_id, exposure.advisory_id))


class PastTest(unittest.TestCase):
    def test_reads_of_every_past_day_match_what_was_told(self):
        rng = random.Random(8)
        f = fleet(deployments=[(f"d{i}", f"t{i % 2 + 1}", rng.randint(1, 5), EVERY_DAY)
                               for i in range(5)])
        versions = [f"1.{m}" for m in range(6)]
        for v in versions:
            f.release("heron", "p", v, 0)
        f.advise("A0", "heron", "p", [{"introduced": None, "fixed": "1.3"}], 95, 500, 0)
        told = {}                          # day -> (exposure rows, summary, deployments)
        for day in range(0, 40, 2):
            for i in range(5):
                if rng.random() < 0.5:
                    f.scan(f"d{i}", day, [("heron", "p", rng.choice(versions))])
            if day == 10:
                f.flag_exploited("A0", day)
            if day == 12:
                f.advise("A1", "heron", "p", [{"introduced": "1.2", "fixed": None}], 40, 1, day)
            if rng.random() < 0.3:
                f.change(f"d{rng.randrange(5)}", day, criticality=rng.randint(1, 5),
                         windows=[rng.randrange(7)])
            told[day] = (f.list_exposures(limit=500)["exposures"], f.summary(),
                         {d: f.get_deployment(d) for d in f.deployments})
        f.accept_day(45)
        for day, (rows, summary, deployments) in told.items():
            self.assertEqual(f.list_exposures(limit=500, as_of=day)["exposures"], rows, day)
            self.assertEqual(f.summary(as_of=day), summary, day)
            for d, record in deployments.items():
                self.assertEqual(f.get_deployment(d, as_of=day), record, (day, d))
            team = [r for r in rows if f.team_of(r["deployment_id"]) == "t2"]
            self.assertEqual(f.list_exposures(team_id="t2", limit=500, as_of=day)["exposures"],
                             team)
        quiet = f.summary(as_of=41)        # nothing happened after day 38: weights move on
        rows = f.list_exposures(limit=500, as_of=41)["exposures"]
        self.assertEqual(quiet["risk"], sum(weight(
            f.deployments[r["deployment_id"]].criticality_on(41),
            f.catalog.advisories[r["advisory_id"]].severity,
            f.catalog.advisories[r["advisory_id"]].exploited_day, r["fix_by"], 41)
            for r in rows))
        for bad in (46, -1):
            self.assertRaises(DomainError, f.summary, as_of=bad)
        self.assertEqual(f.summary(as_of=45), f.summary())
        copy_ = Fleet.from_state(json.loads(json.dumps(f.to_state())))
        for day in (0, 10, 24, 41):
            self.assertEqual(copy_.summary(as_of=day), f.summary(as_of=day))
            self.assertEqual(copy_.list_exposures(as_of=day), f.list_exposures(as_of=day))


class StageTwoImportTest(unittest.TestCase):
    def test_floor_and_continuation(self):
        f = bundle_fleet()
        f.accept_day(5)
        document = f.to_state()
        stage_2 = {k: copy.deepcopy(v) for k, v in document.items() if k != "history"}
        for row in stage_2["releases"]:
            del row["requires"]
        for row in stage_2["deployments"]:
            del row["settings"]
        for row in stage_2["exposures"]:
            del row["via"], row["history"]
        g = Fleet.from_state(stage_2, version=2)
        self.assertEqual(g.history_floor, 5)
        self.assertEqual(g.list_exposures()["exposures"][0]["via"], ["libz"])  # requires nothing
        self.assertRaises(DomainError, g.summary, as_of=4)
        self.assertEqual(g.summary(as_of=5), g.summary())
        g.scan("d1", 7, [("wren", "libz", "1.1.0")])
        self.assertEqual(g.summary(as_of=6)["open_exposures"], 1)
        self.assertEqual(g.summary()["open_exposures"], 0)
        self.assertEqual(g.get_deployment("d1", as_of=5)["last_scan_day"], 0)
        self.assertRaises(ValueError, Fleet.from_state, document, version=2)


if __name__ == "__main__":
    unittest.main()
