"""Time the domain's heaviest calls at spec §2's largest data volume, shaped badly for them.

    python tools/stress.py                  # spread: 100 packages x 30 releases
    python tools/stress.py --skew 1 2900    # skew: K packages x N releases each

Both shapes have 300 deployments, patched every day, and 600 advisories; the packages take
the four ecosystems in turn (every version here is valid in all four), so plans share slots.
- spread: every deployment runs 30 of the 100 packages; the advisories cover nearly every
  release, so nearly every (deployment, package) is a candidate for the plan.
- skew: every deployment runs a random release of each of the K packages; each advisory has
  one random range over one of them (the inspector's skew shape).
Run from the stage folder.
"""
from __future__ import annotations

import argparse
import itertools
import pathlib
import random
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from exposure.domain.fleet import Fleet  # noqa: E402  pylint: disable=wrong-import-position
from exposure.domain.versions import ECOSYSTEMS  # noqa: E402  pylint: disable=wrong-import-position

DEPLOYMENTS, ADVISORIES = 300, 600


def empty_fleet(criticality=lambda i: 1 + i % 5) -> Fleet:
    """300 deployments in 20 teams, every day a window."""
    return Fleet.from_reset({
        "teams": [{"team_id": f"t{i:02}", "token": str(i)} for i in range(20)],
        "deployments": [{"deployment_id": f"d{i:03}", "team_id": f"t{i % 20:02}",
                         "criticality": criticality(i), "windows": list(range(7))}
                        for i in range(DEPLOYMENTS)]})


def spread(requires: bool = False) -> Fleet:
    """100 packages x 30 releases; each deployment runs 30 packages at old releases. With
    `requires`, release 1.m of a package requires the package four below it (same
    ecosystem) in [1.(m-6), 1.(m+2)): a newer release needs its requirement moved too, so
    fixes come as bundles, chained through the packages a deployment runs."""
    fleet, packages = empty_fleet(), [(ECOSYSTEMS[i % 4], f"lib{i:03}") for i in range(100)]
    for i, package in enumerate(packages):
        for minor in range(30):
            needs = [] if not requires or i < 4 else [
                {"package": packages[i - 4][1],
                 "range": {"introduced": f"1.{max(0, minor - 6)}.0", "fixed": f"1.{minor + 2}.0"}}]
            fleet.release(*package, f"1.{minor}.0", 0, needs)
    for number in range(ADVISORIES):
        fixed = f"1.{29 - number % 3}.0"          # fixed only by the newest releases
        fleet.advise(f"ADV-{number:04}", *packages[number % 100],
                     [{"introduced": None, "fixed": fixed}], 1 + number % 100, number % 1000, 0)
    for i in range(DEPLOYMENTS):
        fleet.scan(f"d{i:03}", 0, [(*packages[(i + k) % 100], f"1.{k % 5}.0")
                                   for k in range(30)])
    return fleet


def skew(count: int, releases: int, seed: int = 1) -> Fleet:
    """`count` packages x `releases` releases, random ranges, random running releases."""
    rng, fleet = random.Random(seed), empty_fleet(lambda i: 3)
    packages = [(ECOSYSTEMS[i % 4], f"big{i:02}") for i in range(count)]
    versions = [f"1.{m}.0" for m in range(releases)]
    for package in packages:
        for version in versions:
            fleet.release(*package, version, 0)
    for number in range(ADVISORIES):
        low = rng.randrange(releases - 1)
        high = rng.randrange(low + 1, releases)
        fleet.advise(f"ADV-{number:04}", *packages[number % count],
                     [{"introduced": versions[low], "fixed": versions[high]}],
                     rng.randint(0, 100), rng.randint(0, 1000), 0)
    for i in range(DEPLOYMENTS):
        fleet.scan(f"d{i:03}", 0, [(*p, rng.choice(versions)) for p in packages])
    return fleet


def timed(label: str, call, repeat: int = 1) -> None:
    """Run `call` `repeat` times and print the fastest and slowest run."""
    spent = []
    for _ in range(repeat):
        started = time.perf_counter()
        call()
        spent.append(time.perf_counter() - started)
    print(f"{label:38} {1000 * min(spent):8.1f} ms" +
          (f"  (slowest of {repeat}: {1000 * max(spent):.1f} ms)" if repeat > 1 else ""),
          flush=True)


def main() -> None:
    """Build the fleet, then time plans, publishes, reads and a state round trip."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--skew", nargs=2, type=int, metavar=("K", "N"))
    parser.add_argument("--requires", action="store_true",
                        help="spread with chained requirements: fixes need bundles")
    args = parser.parse_args()
    started = time.perf_counter()
    fleet = skew(*args.skew) if args.skew else spread(args.requires)
    print(f"{'build':38} {1000 * (time.perf_counter() - started):8.1f} ms")
    print(f"open exposures: {fleet.summary()['open_exposures']}")
    days = itertools.count(1)          # every call a later day
    timed("plan, 1000 slots", lambda: fleet.plan(next(days), 1000), repeat=5)
    timed("plan, 36 slots", lambda: fleet.plan(next(days), 36), repeat=5)
    package = next(iter(fleet.catalog.releases))
    newest = fleet.catalog.index(package).versions[-1]
    numbers = iter(range(10 ** 6))
    timed(f"advisory on {package} (runners: {len(fleet.runners.get(package, ()))})",
          lambda: fleet.advise(f"X{next(numbers)}", *package,
                               [{"introduced": None, "fixed": newest}], 50, 10, next(days)),
          repeat=20)
    timed("release, then plan (index rebuilt)", lambda: (
        fleet.release(*package, f"9.{next(numbers)}.0", next(days)), fleet.plan(next(days), 36)),
        repeat=3)
    timed("summary", fleet.summary, repeat=5)
    timed("list 500 (first page)", lambda: fleet.list_exposures(limit=500))
    timed("list 500 after the middle", lambda: fleet.list_exposures(limit=500,
                                                                    after=("d150", "A")))
    timed("list 500, one team", lambda: fleet.list_exposures(team_id="t07", limit=500),
          repeat=5)
    timed("list 500, one deployment", lambda: fleet.list_exposures(deployment_id="d150",
                                                                   limit=500), repeat=5)
    scanned = [(*p, fleet.catalog.index(p).versions[0])
               for p in sorted(fleet.deployments["d000"].packages)]
    timed("scan of d000 (all its packages)", lambda: fleet.scan("d000", next(days), scanned), repeat=5)
    newest = [(e, p, fleet.catalog.index((e, p)).versions[-1]) for e, p, _ in scanned]
    flip = itertools.cycle((newest, scanned))     # closes, then reopens, all its exposures
    timed("scan of d000 that changes, then list 500", lambda: (
        fleet.scan("d000", next(days), next(flip)), fleet.list_exposures(limit=500)), repeat=6)
    timed("summary after those scans", fleet.summary, repeat=5)
    state = {}
    timed("to_state", lambda: state.update(fleet.to_state()))
    timed("from_state", lambda: Fleet.from_state(state))


if __name__ == "__main__":
    main()
