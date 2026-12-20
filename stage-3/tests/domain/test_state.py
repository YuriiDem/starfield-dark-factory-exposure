"""The fleet's state document: a round trip keeps behaviour, a malformed one is refused, and a
stage-1 document is read with every package in `plain`."""
import copy
import json
import unittest

from exposure.domain.fleet import Fleet
from helpers import advise, fleet, released


def busy_fleet() -> Fleet:
    f = fleet()
    released(f, "libz", "1.0.0", "1.1.0", "2.0.0")
    released(f, "abc", "0.1.0", "0.2.0")
    released(f, "libz", "1.0", "1.1", "2.0.post1", ecosystem="heron")
    advise(f, "A1", None, "1.1.0", severity=95)
    advise(f, "A2", "1.1.0", "2.0.0", severity=45)
    advise(f, "H1", None, "1.1", ecosystem="heron", severity=70)
    f.advise("B1", "plain", "abc", [{"introduced": None, "fixed": "0.2.0"},
                                    {"introduced": "5.0.0", "fixed": None}], 20, 900, 1)
    f.scan("d1", 1, [("plain", "libz", "1.0.0"), ("plain", "abc", "0.1.0"),
                     ("heron", "libz", "1.0.0")])
    f.scan("d3", 1, [("plain", "libz", "1.0.0"), ("heron", "libz", "1")])
    f.yank("heron", "libz", "2.0.post1", 1)
    f.freeze("d1", 2, 4, 1)
    f.plan(1, 3)
    f.scan("d3", 2, [("plain", "libz", "1.1.0")])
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
        scan = [("plain", "abc", "0.1.0"), ("heron", "libz", "1.1.0")]
        self.assertEqual(g.scan("d2", 8, scan), f.scan("d2", 8, scan))
        self.assertEqual(g.to_state(), f.to_state())
        self.assertRaises(Exception, g.yank, "heron", "libz", "2.0.post1", 9)

    def test_refuses_what_it_did_not_write(self):
        good = busy_fleet().to_state()
        broken = []
        for mutate in (
                lambda d: d.pop("plans"),
                lambda d: d.pop("yanks"),
                lambda d: d.update(extra=1),
                lambda d: d.update(highest_day=-1),
                lambda d: d.update(highest_day=True),
                lambda d: d["teams"].append(7),
                lambda d: d["deployments"][0].update(criticality=9),
                lambda d: d["deployments"][0].update(team_id="nobody"),
                lambda d: d["deployments"][0]["packages"][0].__setitem__(0, "pip"),
                lambda d: d["deployments"].append(copy.deepcopy(d["deployments"][0])),
                lambda d: d["releases"][0].update(version="1.0"),
                lambda d: d["releases"][0].update(ecosystem="pip"),
                lambda d: d["releases"].append(dict(d["releases"][0])),
                lambda d: d["advisories"][0]["ranges"].clear(),
                lambda d: d["advisories"][0].update(severity=101),
                lambda d: d["exposures"][0].update(advisory_id="nope"),
                lambda d: d["exposures"].append(dict(d["exposures"][-1])),
                lambda d: d["scans"][0].update(packages="x"),
                lambda d: d["changes"][0].update(windows=[]),
                lambda d: d["plans"][0].update(slots=1001),
                lambda d: d["yanks"].append(dict(d["yanks"][0])),
                lambda d: d["yanks"][0].update(version="9.9"),
                lambda d: d["freezes"][0].update(until=0),
                lambda d: d["freezes"][0].update(deployment_id="zz"),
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
            self.assertRaises(ValueError, Fleet.from_state, junk, version=1)
        self.assertRaises(ValueError, Fleet.from_state, good, version=1)
        self.assertRaises(ValueError, Fleet.from_state, good, version=2)
        self.assertRaises(ValueError, Fleet.from_state, good, version=4)


STAGE_1 = {                 # what the stage-1 service's `to_state` wrote, shape for shape
    "highest_day": 5,
    "teams": ["t1", "t2"],
    "deployments": [
        {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0],
         "packages": {"libz": "1.0.0"}, "last_scan_day": 1},
        {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0, 3],
         "packages": {}, "last_scan_day": None}],
    "releases": [{"package": "libz", "version": "1.0.0", "day": 0},
                 {"package": "libz", "version": "1.2.0", "day": 0}],
    "advisories": [{"advisory_id": "A1", "package": "libz",
                    "ranges": [{"introduced": None, "fixed": "1.2.0"}], "severity": 75,
                    "likelihood": 100, "published_day": 0, "exploited_day": 4}],
    "exposures": [{"deployment_id": "d1", "advisory_id": "A1", "package": "libz",
                   "version": "1.0.0", "opened_day": 1, "fix_by": 31, "closed_day": None}],
    "scans": [{"deployment_id": "d1", "day": 1, "packages": [["libz", "1.0.0"]]}],
    "changes": [{"deployment_id": "d2", "day": 2, "criticality": 5, "windows": None}],
    "plans": [{"day": 3, "slots": 1, "upgrades": [
        {"deployment_id": "d1", "package": "libz", "version": "1.2.0"}]}],
}


class StageOneTest(unittest.TestCase):
    def test_reads_a_stage_1_document_in_plain(self):
        f = Fleet.from_state(copy.deepcopy(STAGE_1), version=1)
        self.assertEqual(f.highest_day, 5)
        self.assertEqual(f.get_deployment("d1")["packages"],
                         [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])
        row = f.list_exposures()["exposures"][0]
        self.assertEqual((row["ecosystem"], row["fix_by"], row["exploited"]),
                         ("plain", 31, True))
        self.assertEqual(f.get_advisory("A1")["ecosystem"], "plain")
        self.assertEqual(f.to_state()["plans"][0]["upgrades"][0]["ecosystem"], "plain")
        self.assertEqual(f.summary()["risk"], 3 * 75 * 10)
        self.assertEqual(f.plan(7, 1)["upgrades"], [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "libz",
             "version": "1.2.0"}])
        again = Fleet.from_state(json.loads(json.dumps(f.to_state())))
        self.assertEqual(again.to_state(), f.to_state())

    def test_refuses_a_broken_stage_1_document(self):
        for mutate in (lambda d: d.pop("plans"),
                       lambda d: d.update(yanks=[]),
                       lambda d: d["deployments"][0].update(packages=[["libz", "1.0.0"]]),
                       lambda d: d["releases"][0].update(ecosystem="wren"),
                       lambda d: d["scans"][0]["packages"][0].append("x"),
                       lambda d: d["exposures"][0].update(version="1.2.0")):
            document = copy.deepcopy(STAGE_1)
            mutate(document)
            with self.assertRaises(ValueError, msg=str(document)[:80]):
                Fleet.from_state(document, version=1)


if __name__ == "__main__":
    unittest.main()
