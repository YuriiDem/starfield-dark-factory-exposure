# Domain tools, stage 2: plan quality and domain timings

These tools measure the domain engine (`exposure/domain`). The service does not need them at
run time. Run every command from the `stage-2` folder.

## Unit tests

    python -m unittest discover -s tests/domain

The tests use only the standard library (Python 3.11 or later). Last run: 50 tests, OK, on
Python 3.11 and in `python:3.12-alpine`. Among them:

- `test_versions.py`: syntax, order and same-version spellings in the four ecosystems.
- `test_indexes.py`:
  - the planner's scorer against a brute force over every newer target, in all four
    ecosystems, with yanks;
  - rules 3 and 4 with shared slots, yanks and freezes, on 80 random fleets.
- `test_state.py`: the round trip, and refusal of malformed documents. It also reads a
  stage-1 document, with every package in `plain`.
- `test_ledger.py`: the summary's running totals against a full recount.

The version order was also cross-checked against the simulator's own `world_2.order` on
about 3,900 versions: every version the generator makes, and random text. There was no
difference in validity or order.

## Plan quality: `quarter_loss.py`

This tool plays seeded quarters of the challenge's simulator against the `Fleet` in-process.
`in_process.py` stands in for the HTTP layer. Each quarter is played twice: once with the
service's planner, once with the stage-2 starting policy (`starting_policy.py`, the spec's
"A starting policy"). The simulator's own checks run on every day of both plays: rules 3 and 4
with shared slots, yanks, freezes, the exposures listed, and the final `audit`.

    python tools/quarter_loss.py --tests <starfield-buildathon-2026>/challenges/exposure/test --seeds 1-6
    python tools/quarter_loss.py --tests <...>/challenges/exposure/test --seeds 1-2 --largest
    python tools/quarter_loss.py --tests <...> --stage 1 ...      # stage 1's world

The simulator module imports `httpx`, so run the tool with a Python that has it.

### Measured (2026-12-20)

Default sizes (world_2: 200 deployments, 60 packages over four ecosystems, 400 advisories, 90
days, half of stage 1's slots):

| seed | ours | starting policy | lower by |
|---:|---:|---:|---:|
| 1 | 36,021,492 | 86,292,676 | 58.3% |
| 2 | 14,835,293 | 33,545,621 | 55.8% |
| 3 | 19,864,724 | 54,541,659 | 63.6% |
| 4 | 16,737,891 | 59,667,185 | 72.0% |
| 5 | 22,246,323 | 59,748,301 | 62.8% |
| 6 | 14,668,672 | 34,049,282 | 56.9% |
| total | 124,374,395 | 327,844,724 | 62.1% |

Largest sizes (`world_2.largest()`):

| seed | ours | starting policy | lower by |
|---:|---:|---:|---:|
| 1 | 61,386,367 | 192,218,680 | 68.1% |
| 2 | 62,169,500 | 176,264,877 | 64.7% |

The slowest plan in these quarters took 110 ms in-process.

### The planner

Each (deployment, package) proposes its best target. `scoring.py` values a target by the
expected weight it removes over a horizon:
- the horizon is the days to the next day the deployment may be patched (windows and
  freezes) plus `LOOKAHEAD_DAYS` (6);
- the value counts overdue and exploitation (as an expectation);
- the weight the target would open is subtracted.

A non-plain (package, version) slot is worth the summed positive scores of the pairs
proposing it. Slots are opened most valuable first. Rule 4 then fills any slot left. Last,
pairs not yet served join an open slot of their package for free, when that version still
helps them.

Two knobs were measured on seeds 1-3:
- Offering up to 4 targets per pair to the slots, instead of the best one, gave the same loss
  on every seed, so only the best is offered.
- `LOOKAHEAD_DAYS` 3, 6 and 10 gave 72.3 M, 70.7 M and 71.2 M.

## Domain timings at the worst data volume: `stress.py`

    python tools/stress.py                  # spread: 100 packages x 30 releases
    python tools/stress.py --skew 30 96     # skew: K packages x N releases each
    python tools/stress.py --skew 1 2900

Every shape uses spec §2's limits: 300 deployments, all patched every day, and 600
advisories. The packages take the four ecosystems in turn, so plans share slots.
- spread: each deployment runs 30 of 100 packages. This gives 54,000 open exposures.
- skew: K packages with N releases each, random ranges and random running releases. This
  gives 46,000-48,000 open exposures.

Measured in-process on the development machine while other seats' builds ran, so single
runs vary a lot. Each figure is the fastest of 5 or 20 runs, with the slowest in brackets.

| call (ms) | spread 100x30 | skew 30x96 | skew 10x290 | skew 1x2900 |
|---|---:|---:|---:|---:|
| plan, 1,000 slots | 99 (130) | 143 (153) | 122 (143) | 127 (143) |
| plan, 36 slots | 81 (115) | 139 (182) | 105 (273) | 104 (131) |
| release, then plan (index rebuilt) | 80 (111) | 180 (263) | 162 (313) | 125 (152) |
| publish an advisory (90 / 300 runners) | 0.2 (2.0) | 0.9 (3.3) | 1.8 (7.2) | 0.9 (2.6) |
| summary (running totals) | < 0.05 | < 0.05 | < 0.05 | < 0.05 |
| first page of 500 exposures (first sort) | 14 | 15 | 35 | 7 |
| `to_state` / `from_state` | 67 / 690 | 44 / 813 | 37 / 745 | 46 / 664 |

The CPU time of a plan (`time.process_time`, fastest of 5) was 78 ms (spread), 109 ms
(10x290), 109 ms (1x2900) and 141 ms (30x96).

Two things keep plans cheap:
- Deployments that run the same release with the same exposures and horizon share one
  computation of their scores.
- A sweep piece whose correction alone already exceeds the best penalty so far is skipped
  without a range-minimum query.
