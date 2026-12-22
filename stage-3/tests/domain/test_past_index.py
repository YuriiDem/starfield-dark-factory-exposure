"""The open pairs at the end of each past day, as a fleet loaded from its state works them out
(`prepare_reads`, one pass) against what a live fleet kept as its days ended."""
import json
import random
import unittest

from helpers import fleet

from exposure.domain.fleet import Fleet

EVERY_DAY = list(range(7))


def lived(seed: int) -> Fleet:
    """A fleet that lived 60 days: scans move six deployments in and out of two advisories."""
    rng = random.Random(seed)
    f = fleet(deployments=[(f"d{i}", f"t{i % 2 + 1}", rng.randint(1, 5), EVERY_DAY)
                           for i in range(6)])
    versions = [f"1.{m}" for m in range(6)]
    for v in versions:
        f.release("heron", "p", v, 0)
    f.advise("A0", "heron", "p", [{"introduced": None, "fixed": "1.3"}], 95, 500, 0)
    for day in range(0, 60, 3):
        for i in range(6):
            if rng.random() < 0.6:
                f.scan(f"d{i}", day, [("heron", "p", rng.choice(versions))])
        if day == 9:
            f.advise("A1", "heron", "p", [{"introduced": "1.2", "fixed": None}], 40, 1, day)
    f.accept_day(61)
    return f


class PastIndexTest(unittest.TestCase):
    def test_a_loaded_fleet_works_out_what_the_live_one_kept(self):
        for seed in range(5):
            live = lived(seed)
            loaded = Fleet.from_state(json.loads(json.dumps(live.to_state())))
            loaded.prepare_reads()
            days = sorted(live.ended)
            self.assertEqual({d: loaded._open_at_end[d] for d in days},  # pylint: disable=protected-access
                             {d: live._open_at_end[d] for d in days}, seed)  # pylint: disable=protected-access
            for day in range(0, 61):
                self.assertEqual(loaded.list_exposures(limit=500, as_of=day),
                                 live.list_exposures(limit=500, as_of=day), (seed, day))

    def test_a_first_read_without_preparing_gives_the_same_answer(self):
        live = lived(7)
        loaded = Fleet.from_state(json.loads(json.dumps(live.to_state())))
        for day in (40, 0, 17, 60):
            self.assertEqual(loaded.list_exposures(limit=500, as_of=day, after=("d1", "A0")),
                             live.list_exposures(limit=500, as_of=day, after=("d1", "A0")))

    def test_preparing_twice_changes_nothing(self):
        loaded = Fleet.from_state(json.loads(json.dumps(lived(3).to_state())))
        loaded.prepare_reads()
        kept = dict(loaded._open_at_end)  # pylint: disable=protected-access
        loaded.prepare_reads()
        self.assertEqual(loaded._open_at_end, kept)  # pylint: disable=protected-access


if __name__ == "__main__":
    unittest.main()
