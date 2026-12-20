# Domain tools: plan quality and domain timings

These tools measure the domain engine (`exposure/domain`). The service does not need them at
run time. Run every command from the `stage-1` folder.

## Unit tests

    python -m unittest discover -s tests/domain

The tests use only the standard library (Python 3.11 or later). Last run: 40 tests, OK.
`test_indexes.py` checks the planner's target search against a brute force over every newer
release, on 60 random fleets.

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

Across all these quarters, the slowest plan took 51 ms in-process (machine loaded).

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

    python tools/stress.py                  # spread: 100 packages x 30 releases
    python tools/stress.py --skew 30 96     # skew: K packages x N releases each
    python tools/stress.py --skew 1 2900

Every shape uses spec §2's limits: 300 deployments, all patched every day, and 600
advisories.
- spread: 3,000 releases; each deployment runs 30 packages; the advisories cover nearly every
  release. This gives 54,000 open exposures and 9,000 candidate (deployment, package) pairs.
- skew: K packages with N releases each; every deployment runs a random release of each one;
  every advisory has one random range. This gives 46,000-48,000 open exposures. It is the
  inspector's reproduction of finding B1.

The planner's cost follows a pair's held advisories, not the package's releases. Each
package's release order and advisory spans are indexed once per change (`catalog.index`). The
best target then comes from a range-minimum sweep (`planner._Scorer`). Publishing an advisory
tests only that advisory against each deployment running the package.

Measured in-process on the development machine, with other seats' builds running. Each
figure is the fastest of 5 or 20 runs, with the slowest in brackets.

| call | spread 100x30 | skew 30x96 | skew 10x290 | skew 1x2900 |
|---|---:|---:|---:|---:|
| plan, 1,000 slots | 97 (110) | 101 (245) | 93 (105) | 97 (106) |
| plan, 36 slots | 97 (116) | 101 (114) | 94 (104) | 97 (113) |
| release, then plan (index rebuilt) | 101 (107) | 114 (126) | 105 (112) | 107 (110) |
| publish an advisory (90 / 300 runners) | 0.2 (2.0) | 0.4 (0.8) | 0.4 (0.6) | 0.7 (2.6) |
| summary (running totals) | < 0.05 | < 0.05 | < 0.05 | < 0.05 |
| first page of 500 exposures (first sort after build) | 13 | 18 | 16 | 6 |
| later page of 500 / one team / one deployment | 0.7 / 0.3 / 0.1 | | | 0.4 / 0.2 / 0.1 |
| a scan that opens or closes 180 exposures, then a page of 500 | 4.3 (23) | | | 1.0 (4.6) |
| `to_state` / `from_state` | 36 / 457 | 26 / 405 | 28 / 406 | 35 / 527 |

The 30x96 and 10x290 columns come from the B1 fix (0f3f7ba). The other two columns were
measured again after the B3 fix.

The summary keeps running totals per fix-by day (`ledger.RiskLedger`), updated when an
exposure opens or closes, when an advisory is flagged exploited and when a criticality
changes. A summary call then costs the number of distinct fix-by days, not the number of
exposures. Before (0f3f7ba): 17-19 ms per call at 46,000-54,000 exposures, about 35 ms over
HTTP. `test_ledger.py` compares the totals with a full recount of spec §11 after every step of
40 random histories of releases, advisories, scans, flags, changes and day advances,
including after a `to_state`/`from_state` round trip.

The other read paths:
- The sorted list of open exposures is kept current as exposures open and close. It is no
  longer re-sorted after each write; it is sorted only on its first use after a
  `from_state`.
- A team's or one deployment's listing walks only those deployments' exposures, not the whole
  fleet.

Before the fix (c6e91df), on the same shapes:
- plan: about 90 ms (spread), 0.9-1.35 s (30x96), 2.2-2.7 s (10x290), about 20 s (1x2900);
- advisory publish with 90 runners: 44 ms.

Measured back to back on this machine, the spread plan took 95 ms (min of 10) before the fix
and 93-99 ms after it.

The fix changed no plan: the loss tables above came out identical on every seed after it.
The B3 fix changed no plan either: the same loss again on seeds 1-8 and largest 1-3.
Real quarters are much lighter than these shapes: their slowest plan was 51 ms, measured
while the machine was loaded.
