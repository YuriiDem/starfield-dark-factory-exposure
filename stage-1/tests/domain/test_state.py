"""The fleet's state document: a round trip keeps behaviour, a malformed one is refused."""
import copy
import json
import unittest

from exposure.domain.fleet import Fleet
from helpers import advise, fleet, released


def busy_fleet() -> Fleet:
    f = fleet()
    released(f, "libz", "1.0.0", "1.1.0", "2.0.0")
    released(f, "abc", "0.1.0", "0.2.0")
    advise(f, "A1", None, "1.1.0", severity=95)
    advise(f, "A2", "1.1.0", "2.0.0", severity=45)
    f.advise("B1", "abc", [{"introduced": None, "fixed": "0.2.0"},
                           {"introduced": "5.0.0", "fixed": None}], 20, 900, 1)
    f.scan("d1", 1, [("libz", "1.0.0"), ("abc", "0.1.0")])
    f.scan("d3", 1, [("libz", "1.0.0")])
    f.plan(1, 3)
    f.scan("d3", 2, [("libz", "1.1.0")])
    f.flag_exploited("A1", 3)
    f.change("d2", 3, criticality=2, windows=[6, 0])
    return f


class StateTest(unittest.TestCase):
    def test_round_trip_through_json(self):
        f = busy_fleet()
        document = json.loads(json.dumps(f.to_state()))
        g = Fleet.from_state(document)
        self.assertEqual(g.to_state(), f.to_state())
        self.assertEqual(g.summary(), f.summary())
        self.assertEqual(g.list_exposures(), f.list_exposures())
        self.assertEqual(g.highest_day, 3)
        for day in (4, 7):
            self.assertEqual(g.plan(day, 5), f.plan(day, 5))
        self.assertEqual(g.scan("d2", 8, [("abc", "0.1.0")]), f.scan("d2", 8, [("abc", "0.1.0")]))
        self.assertEqual(g.to_state(), f.to_state())

    def test_refuses_what_it_did_not_write(self):
        good = busy_fleet().to_state()
        broken = []
        for mutate in (
                lambda d: d.pop("plans"),
                lambda d: d.update(extra=1),
                lambda d: d.update(highest_day=-1),
                lambda d: d.update(highest_day=True),
                lambda d: d["teams"].append(7),
                lambda d: d["deployments"][0].update(criticality=9),
                lambda d: d["deployments"][0].update(team_id="nobody"),
                lambda d: d["deployments"].append(copy.deepcopy(d["deployments"][0])),
                lambda d: d["releases"][0].update(version="1.0"),
                lambda d: d["releases"].append(dict(d["releases"][0])),
                lambda d: d["advisories"][0]["ranges"].clear(),
                lambda d: d["advisories"][0].update(severity=101),
                lambda d: d["exposures"][0].update(advisory_id="nope"),
                lambda d: d["exposures"].append(dict(d["exposures"][-1])),
                lambda d: d["scans"][0].update(packages="x"),
                lambda d: d["changes"][0].update(windows=[]),
                lambda d: d["plans"][0].update(slots=0),
        ):
            document = copy.deepcopy(good)
            mutate(document)
            try:
                Fleet.from_state(document)
            except ValueError:
                continue
            broken.append(document)
        self.assertEqual(broken, [])
        for junk in (None, [], "x", 1, {}):
            self.assertRaises(ValueError, Fleet.from_state, junk)


if __name__ == "__main__":
    unittest.main()
