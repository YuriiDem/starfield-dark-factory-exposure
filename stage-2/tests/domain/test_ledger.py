"""The summary's running totals against a brute-force recount of spec §11, across random
sequences of releases, advisories, scans, exploited flags, changes and day advances."""
import json
import random
import unittest

from exposure.domain.fleet import Fleet
from exposure.domain.risk import weight
from helpers import fleet


def recount(f: Fleet) -> dict:
    """The summary computed from scratch, straight from the spec."""
    day, rows = f.highest_day, list(f.exposures.all_open())
    advisories = f.catalog.advisories
    return {"day": day, "open_exposures": len(rows),
            "overdue": sum(day > e.fix_by for e in rows),
            "exploited_open": sum(advisories[e.advisory_id].exploited_day is not None
                                  for e in rows),
            "risk": sum(weight(f.deployments[e.deployment_id].criticality,
                               advisories[e.advisory_id].severity,
                               advisories[e.advisory_id].exploited_day, e.fix_by, day)
                        for e in rows)}


class LedgerTest(unittest.TestCase):
    def test_matches_a_recount_through_random_histories(self):
        rng = random.Random(2026)
        for trial in range(40):
            f = fleet(deployments=[(f"d{i}", "t1", rng.randint(1, 5), [rng.randrange(7)])
                                   for i in range(6)])
            versions = {p: [f"1.{m}.0" for m in range(8)] for p in ("p", "q", "r")}
            for package, listed in versions.items():
                for v in listed[:4]:
                    f.release("plain", package, v, 0)
            released = {p: listed[:4] for p, listed in versions.items()}
            day, advisories = 0, []
            for _ in range(60):
                day += rng.choice((0, 0, 1, 3, 40))
                action = rng.random()
                if action < 0.15:
                    package = rng.choice(sorted(versions))
                    pending = [v for v in versions[package] if v not in released[package]]
                    if pending:
                        f.release("plain", package, pending[0], day)
                        released[package].append(pending[0])
                elif action < 0.35:
                    package = rng.choice(sorted(versions))
                    low = rng.randrange(7)
                    advisory_id = f"A{len(advisories)}"
                    f.advise(advisory_id, "plain", package,
                             [{"introduced": versions[package][low],
                               "fixed": rng.choice(versions[package][low + 1:] + [None])}],
                             rng.randint(0, 100), rng.randint(0, 1000), day)
                    advisories.append(advisory_id)
                elif action < 0.7:
                    packages = [("plain", p, rng.choice(released[p]))
                                for p in sorted(rng.sample(sorted(versions), rng.randint(0, 3)))]
                    f.scan(f"d{rng.randrange(6)}", day, packages)
                elif action < 0.8 and advisories:
                    advisory_id = rng.choice(advisories)
                    if f.get_advisory(advisory_id)["exploited_day"] is None:
                        f.flag_exploited(advisory_id, day)
                elif action < 0.9:
                    f.change(f"d{rng.randrange(6)}", day, criticality=rng.randint(1, 5))
                else:
                    f.accept_day(day)                 # a new token: the day moves on
                self.assertEqual(f.summary(), recount(f), f"trial {trial}")
            copy = Fleet.from_state(json.loads(json.dumps(f.to_state())))
            self.assertEqual(copy.summary(), f.summary())
            copy.accept_day(day + 500)
            f.accept_day(day + 500)
            self.assertEqual(copy.summary(), recount(f))


if __name__ == "__main__":
    unittest.main()
