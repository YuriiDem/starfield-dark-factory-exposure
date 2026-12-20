"""Time the domain's heaviest calls at spec §2's largest data volume, made as bad as it gets:
300 deployments patched every day, each running 30 of 100 packages, 30 releases per package
(3,000), 600 advisories whose ranges cover almost every release, so nearly every
(deployment, package) is a candidate for the plan.

    python tools/stress.py          # run from the stage folder
"""
from __future__ import annotations

import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from exposure.domain.fleet import Fleet  # noqa: E402  pylint: disable=wrong-import-position

DEPLOYMENTS, PACKAGES, RELEASES_EACH, ADVISORIES, RUNNING_EACH = 300, 100, 30, 600, 30


def build() -> Fleet:
    """The worst-case fleet, every deployment scanned on day 0."""
    fleet = Fleet.from_reset({
        "teams": [{"team_id": f"t{i:02}", "token": str(i)} for i in range(20)],
        "deployments": [{"deployment_id": f"d{i:03}", "team_id": f"t{i % 20:02}",
                         "criticality": 1 + i % 5, "windows": list(range(7))}
                        for i in range(DEPLOYMENTS)]})
    packages = [f"lib{i:03}" for i in range(PACKAGES)]
    for package in packages:
        for minor in range(RELEASES_EACH):
            fleet.release(package, f"1.{minor}.0", 0)
    for number in range(ADVISORIES):
        package = packages[number % PACKAGES]
        fixed = f"1.{RELEASES_EACH - 1 - number % 3}.0"      # only the newest releases are out
        fleet.advise(f"ADV-{number:04}", package, [{"introduced": None, "fixed": fixed}],
                     1 + number % 100, number % 1000, 0)
    for i in range(DEPLOYMENTS):
        running = [(packages[(i + k) % PACKAGES], f"1.{k % 5}.0") for k in range(RUNNING_EACH)]
        fleet.scan(f"d{i:03}", 0, running)
    return fleet


def timed(label: str, call) -> None:
    """Run `call` once and print how long it took."""
    started = time.perf_counter()
    call()
    print(f"{label:34} {1000 * (time.perf_counter() - started):8.1f} ms", flush=True)


def main() -> None:
    """Build the fleet, then time a plan, a summary, listings and a state round trip."""
    started = time.perf_counter()
    fleet = build()
    print(f"{'build (releases, advisories, scans)':34} "
          f"{1000 * (time.perf_counter() - started):8.1f} ms")
    print(f"open exposures: {fleet.summary()['open_exposures']}")
    timed("plan, 1000 slots", lambda: fleet.plan(1, 1000))
    timed("plan, 36 slots", lambda: fleet.plan(2, 36))
    timed("summary", fleet.summary)
    timed("list 500 (first page)", lambda: fleet.list_exposures(limit=500))
    timed("list 500 after the middle", lambda: fleet.list_exposures(limit=500,
                                                                    after=("d150", "A")))
    timed("list 500, one team", lambda: fleet.list_exposures(team_id="t19", limit=500))
    timed("scan 30 packages", lambda: fleet.scan("d000", 3, [(f"lib{k:03}", "1.29.0")
                                                              for k in range(30)]))
    timed("advisory over 90 deployments", lambda: fleet.advise(
        "ADV-X", "lib000", [{"introduced": None, "fixed": None}], 50, 10, 3))
    state = {}
    timed("to_state", lambda: state.update(fleet.to_state()))
    timed("from_state", lambda: Fleet.from_state(state))


if __name__ == "__main__":
    main()
