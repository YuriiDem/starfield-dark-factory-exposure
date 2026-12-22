"""The fleet's state document: a round trip keeps behaviour, a malformed one is refused, and a
stage-3 document is read as facts with the floors of its highest day."""
import copy
import json
import unittest

from exposure.domain.errors import DomainError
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
    f.amend("A2", 4, severity=75)
    f.accept("d1", "B1", 20, 5)
    f.withdraw("H1", 6)
    f.scan("d2", 3, [("plain", "libz", "1.0.0")])               # late
    f.flag_exploited("B1", 7, since=2)
    return f


class StateTest(unittest.TestCase):
    def test_round_trip_through_json(self):
        f = busy_fleet()
        document = json.loads(json.dumps(f.to_state()))
        g = Fleet.from_state(document)
        self.assertEqual(g.to_state(), f.to_state())
        for day in range(8):
            self.assertEqual(g.summary(as_of=day), f.summary(as_of=day), day)
            self.assertEqual(g.list_exposures(as_of=day), f.list_exposures(as_of=day), day)
            for known in range(day, 8):
                self.assertEqual(g.summary(as_of=day, known=known),
                                 f.summary(as_of=day, known=known), (day, known))
        self.assertEqual(g.highest_day, 7)
        for day in (8, 9):
            self.assertEqual(g.plan(day, 5), f.plan(day, 5))
        scan = [("plain", "abc", "0.1.0"), ("heron", "libz", "1.1.0")]
        self.assertEqual(g.scan("d2", 9, scan), f.scan("d2", 9, scan))
        self.assertEqual(g.to_state(), f.to_state())
        self.assertRaises(DomainError, g.yank, "heron", "libz", "2.0.post1", 9)

    def test_refuses_what_it_did_not_write(self):
        good = busy_fleet().to_state()
        broken = []
        for mutate in (
                lambda d: d.pop("plans"),
                lambda d: d.pop("acceptances"),
                lambda d: d.update(extra=1),
                lambda d: d.update(highest_day=-1),
                lambda d: d.update(highest_day=True),
                lambda d: d["teams"].append(7),
                lambda d: d["deployments"][0]["settings"][0].__setitem__(1, 9),
                lambda d: d["deployments"][0].update(team_id="nobody"),
                lambda d: d["deployments"][0]["scans"][0][2][0].__setitem__(0, "pip"),
                lambda d: d["deployments"][0]["scans"][0].__setitem__(1, -1),
                lambda d: d["deployments"].append(copy.deepcopy(d["deployments"][0])),
                lambda d: d["releases"][0].update(version="1.0"),
                lambda d: d["releases"][0].update(ecosystem="pip"),
                lambda d: d["releases"].append(dict(d["releases"][0])),
                lambda d: d["advisories"][0]["revisions"][0][2].clear(),
                lambda d: d["advisories"][0]["revisions"][0].__setitem__(3, 101),
                lambda d: d["advisories"][0]["revisions"].clear(),
                lambda d: d["advisories"][0].update(flag_seq=None),
                lambda d: d["advisories"][0].update(withdrawn=[1]),
                lambda d: d["acceptances"][0].__setitem__(0, "zz"),
                lambda d: d["acceptances"][0].__setitem__(3, 0),
                lambda d: d["changes"][0].update(windows=[]),
                lambda d: d["plans"][0].update(slots=1001),
                lambda d: d["yanks"].append(dict(d["yanks"][0])),
                lambda d: d["yanks"][0].update(version="9.9"),
                lambda d: d["freezes"][0].update(until=0),
                lambda d: d["freezes"][0].update(deployment_id="zz"),
                lambda d: d["sequence"].update(scan_floor=99),
                lambda d: d["sequence"]["jumps"].reverse(),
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
            self.assertRaises(ValueError, Fleet.from_state, junk, version=3)
        self.assertRaises(ValueError, Fleet.from_state, good, version=3)
        self.assertRaises(ValueError, Fleet.from_state, good, version=2)


def stage_3_document() -> dict:
    """What a stage-3 service exported after: d1 runs libz 1.0.0 from day 1 (A1 covers it,
    flagged on day 3), d2 ran it on day 2 and then 1.1.0 on day 4; the highest day is 6."""
    def deployment(deployment_id, team, packages, last):
        return {"deployment_id": deployment_id, "team_id": team, "criticality": 3,
                "windows": [0], "packages": packages, "last_scan_day": last,
                "settings": [[0, 3, [0]]]}
    return {
        "highest_day": 6, "teams": ["t1", "t2"],
        "deployments": [deployment("d1", "t1", [["plain", "libz", "1.0.0"]], 1),
                        deployment("d2", "t2", [["plain", "libz", "1.1.0"]], 4),
                        deployment("d3", "t1", [], None)],
        "releases": [{"ecosystem": "plain", "package": "libz", "version": v, "day": 0,
                      "requires": []} for v in ("1.0.0", "1.1.0")],
        "advisories": [{"advisory_id": "A1", "ecosystem": "plain", "package": "libz",
                        "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 75,
                        "likelihood": 10, "published_day": 0, "exploited_day": 3}],
        "exposures": [], "changes": [], "plans": [], "yanks": [], "freezes": [],
        "scans": [{"deployment_id": "d1", "day": 1, "packages": [["plain", "libz", "1.0.0"]]},
                  {"deployment_id": "d2", "day": 2, "packages": [["plain", "libz", "1.0.0"]]},
                  {"deployment_id": "d2", "day": 4, "packages": [["plain", "libz", "1.1.0"]]}],
        "history": {"floor": 0, "ended": []},
    }


class StageThreeTest(unittest.TestCase):
    def test_reads_a_stage_3_document_as_facts(self):
        g = Fleet.from_state(stage_3_document(), version=3)
        rows = g.list_exposures()["exposures"]
        self.assertEqual([(r["deployment_id"], r["opened_day"], r["exploited"]) for r in rows],
                         [("d1", 1, True)])
        self.assertEqual([r["deployment_id"] for r in
                          g.list_exposures(as_of=3)["exposures"]], ["d1", "d2"])
        self.assertEqual(g.get_advisory("A1")["amended_day"], None)
        self.assertEqual(g.summary(as_of=6, known=6), g.summary())
        self.assertRaises(DomainError, g.summary, as_of=3, known=5)       # before the floor
        self.assertRaises(DomainError, g.scan, "d3", 5, [])               # before the floor
        g.scan("d3", 6, [("plain", "libz", "1.0.0")])
        g.amend("A1", 7, severity=95)
        self.assertEqual([r["fix_by"] for r in g.list_exposures()["exposures"]], [8, 13])
        again = Fleet.from_state(json.loads(json.dumps(g.to_state())))
        self.assertEqual(again.list_exposures(), g.list_exposures())

    def test_a_malformed_stage_3_document_is_refused(self):
        for mutate in (lambda d: d.pop("history"),
                       lambda d: d["scans"][0].update(deployment_id="zz"),
                       lambda d: d["advisories"][0].update(severity=101)):
            document = stage_3_document()
            mutate(document)
            self.assertRaises(ValueError, Fleet.from_state, document, version=3)


if __name__ == "__main__":
    unittest.main()
