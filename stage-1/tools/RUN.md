# Domain tools: plan quality and domain timings

These tools measure the domain engine (`exposure/domain`). The service does not need them at
run time. Run every command from the `stage-1` folder.

## Unit tests

    python -m unittest discover -s tests/domain

The tests use only the standard library (Python 3.11 or later). Last run: 34 tests, OK.

## Plan quality: `quarter_loss.py`

This tool plays seeded quarters of the challenge's simulator (`world_1.py`) against the
`Fleet` in-process. `in_process.py` stands in for the HTTP layer. Each quarter is played twice:
once with the service's planner, once with the starting policy of spec §14
(`starting_policy.py`). The tool prints each quarter's loss (spec §11) and the slowest plan.
The simulator's own checks run on every day of both plays: rules 3 and 4, the exposures
listed, and the final `audit`. So a quarter that finishes is also a check that the plans are
lawful.

    python tools/quarter_loss.py --tests <starfield-buildathon-2026>/challenges/exposure/test --seeds 1-8
    python tools/quarter_loss.py --tests <...>/challenges/exposure/test --seeds 1-3 --largest

The simulator module imports `httpx`, so run the tool with a Python that has `httpx`
installed (for example a venv with `pip install httpx`).

### Measured (2026-12-20, planner with `LOOKAHEAD_DAYS = 6`)

Default sizes: 200 deployments, 60 packages, 400 advisories, 90 days.

| seed | ours | starting policy | lower by |
|---:|---:|---:|---:|
| 1 | 37,248,591 | 71,929,400 | 48.2% |
| 2 | 33,022,607 | 71,666,129 | 53.9% |
| 3 | 33,556,624 | 79,355,806 | 57.7% |
| 4 | 34,148,635 | 65,829,032 | 48.1% |
| 5 | 27,364,849 | 69,922,675 | 60.9% |
| 6 | 24,253,084 | 60,184,221 | 59.7% |
| 7 | 37,866,433 | 80,301,721 | 52.8% |
| 8 | 31,017,809 | 59,820,337 | 48.2% |
| total | 258,478,632 | 559,009,321 | 53.8% |

Largest sizes (`world_1.largest()`): 300 deployments, 100 packages, 600 advisories, 180 days.

| seed | ours | starting policy | lower by |
|---:|---:|---:|---:|
| 1 | 122,169,852 | 237,703,958 | 48.6% |
| 2 | 72,378,441 | 183,097,991 | 60.5% |
| 3 | 124,251,577 | 245,860,043 | 49.5% |

Across all these quarters, the slowest plan took 27 ms in-process.

### How the planner was tuned

Each candidate upgrade is scored by the expected weight it removes over a horizon: the days
until the deployment's next window, plus `LOOKAHEAD_DAYS`. Seeds 1-3 picked the shape of the
horizon. Seeds 4-8 then checked the choice:

| horizon | seeds 1-3 | seeds 4-8 |
|---|---:|---:|
| next window only | 128.2 M | 181.1 M |
| 1 day (weight today) | 112.1 M | — |
| constant 7 days | 105.6 M | 154.8 M |
| next window + 4 | — | 154.9 M |
| next window + 6 | 103.8 M | 154.7 M |
| next window + 8 | — | 154.9 M |
| next window + 20 | 106.4 M | 160.2 M |

Offsets from +4 to +8 form a plateau. +6 sits in the middle of it.

As a reference point, with unlimited slots the same planner loses about 6-7 M per
default-size quarter (seeds 1-3). Most of the remaining loss comes from scarce slots, not from
exposures that cannot be fixed.

## Domain timings at the worst data volume: `stress.py`

    python tools/stress.py

This builds spec §2's largest volume, shaped as badly as possible for the planner:
- 300 deployments, all patched every day, each running 30 packages;
- 100 packages with 30 releases each (3,000 releases);
- 600 advisories that cover nearly every release.

The result is 54,000 open exposures and 9,000 candidate (deployment, package) pairs. Times
measured in-process on the development machine while other builds were running:

| call | ms |
|---|---:|
| plan (36 or 1,000 slots), best of 8 | 87-95 (single runs 120-290 under load) |
| summary | 17 |
| first page of 500 exposures (sorts all 54,000, then cached) | 13 |
| later page of 500 / one team's page | 0.5 / 1.2 |
| scan of 30 packages | 0.9 |
| advisory opening exposures on 90 deployments | 7.6 |
| `to_state` / `from_state` (54,000 exposures) | 26 / 400 |

Real quarters are much lighter: their slowest plan was 27 ms.
