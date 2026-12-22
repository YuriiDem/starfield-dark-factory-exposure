"""Measure the planner: play seeded quarters of the challenge's simulator against the Fleet
in-process, once with the service's planner and once with the starting policy (spec §14, as
the stage specs revise it; stage 4: exposures accepted on the plan's day are left off, which
the fleet's view of open exposures already does for both), and print each quarter's loss
(spec §11) and the slowest plan.

    python tools/quarter_loss.py --tests <challenges/exposure/test> --seeds 1-5 [--largest]
        [--stage 2]

Needs `httpx` importable (the simulator module imports it). Run from the stage folder.
"""
from __future__ import annotations

import argparse
import importlib
import pathlib
import sys
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parent))

from in_process import InProcessService  # noqa: E402  pylint: disable=wrong-import-position
from starting_policy import starting_policy  # noqa: E402  pylint: disable=wrong-import-position


def seeds(text: str) -> list[int]:
    """'1-5' or '1,4,9' as a list of seeds."""
    if "-" in text:
        low, high = text.split("-")
        return list(range(int(low), int(high) + 1))
    return [int(s) for s in text.split(",")]


def play(sim, quarter: dict, planner=None) -> tuple[int, float, float]:
    """(loss, slowest plan in seconds, wall seconds) of one quarter, audited."""
    service = InProcessService(planner)
    started = time.perf_counter()
    world = sim.World(quarter, service)
    world.play()
    sim.audit(world)
    return world.result.loss, service.slowest_plan, time.perf_counter() - started


def main() -> None:
    """Parse the arguments, play the quarters, print one line per seed and a total."""
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--tests", required=True, type=pathlib.Path,
                        help="the challenge's test folder, holding world_<stage>.py")
    parser.add_argument("--stage", default=4, type=int, help="the simulator: world_<stage>")
    parser.add_argument("--profile", default=None,
                        help="stage 3: standard, shared or staggered; stage 4 adds "
                             "interrupted (make_quarter's profile)")
    parser.add_argument("--seeds", default="1-5", type=seeds)
    parser.add_argument("--largest", action="store_true", help="spec §2's largest sizes")
    args = parser.parse_args()
    sys.path.insert(0, str(args.tests))
    sim = importlib.import_module(f"world_{args.stage}")

    total_ours = total_start = 0
    worst_plan = 0.0
    for seed in args.seeds:
        profile = {} if args.profile is None else {"profile": args.profile}
        sizes = (sim.largest(args.profile) if args.profile else sim.largest()) \
            if args.largest else {}
        quarter = sim.make_quarter(seed, **sizes, **profile)
        ours, plan_s, wall = play(sim, quarter)
        start, _, _ = play(sim, quarter, starting_policy)
        total_ours, total_start = total_ours + ours, total_start + start
        worst_plan = max(worst_plan, plan_s)
        print(f"seed {seed:3}: ours {ours:>12,}  starting {start:>12,}  "
              f"{100 * (start - ours) / start:6.2f}% lower  slowest plan "
              f"{1000 * plan_s:6.1f} ms  quarter {wall:5.1f} s", flush=True)
    print(f"total    : ours {total_ours:>12,}  starting {total_start:>12,}  "
          f"{100 * (total_start - total_ours) / total_start:6.2f}% lower  slowest plan "
          f"{1000 * worst_plan:6.1f} ms")


if __name__ == "__main__":
    main()
