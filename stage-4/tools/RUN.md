# Domain tools, stage 4: plan quality and domain timings

These tools measure the domain engine (`exposure/domain`). The service does not need them at
run time. Run every command from the `stage-4` folder. In stage 4, Builder A owns the domain,
while Builder B is on hold. The sections after "Stage 4" are Builder B's stage-3 notes; they
describe the planner, which stage 4 keeps.

## Unit tests

    python -m unittest discover -s tests/domain

Standard library only (Python 3.11 or later). Last run: 67 tests, OK. The stage-4 cases are
in `test_stage4.py`:

- late scans: one that meets an advisory published after its day (but accepted before
  it), one that rewrites the days up to the next scan, and the 14-day limit;
- amendments that move coverage and fix-by days, withdrawals and the `withdrawn` refusals;
- exploit flags found late (`since`, `before_publication`) and as known before the flag;
- acceptances (weight 0, not overdue, `not_exposed`, plans leave them alone until `until`);
- the range of `known`.

`test_state.py` covers the version-4 document round trip (every `as_of` and `known` read
included), malformed documents, and reading a stage-3 document as facts with its floors.

## Stage 4: plan quality against the stage-4 starting policy

The stage-4 starting policy is stage 3's with exposures accepted on the plan's day left off.
`OpenExposures`, the fleet's view of open exposures for planners, leaves them out for both
planners, so `starting_policy.py` is unchanged. Every play is checked day by day by
world_4's rules 3 and 4, its exposures, and its audit.

    python tools/quarter_loss.py --tests <starfield-buildathon-2026>/challenges/exposure/test         --stage 4 --profile interrupted --seeds 1-3

Measured 2026-12-22, default sizes (200 deployments, 90 days), seeds 1–3:

| profile | ours | starting policy | lower by | per seed | slowest plan |
|---|---|---|---|---|---|
| standard | 280,979,440 | 635,200,832 | 55.8% | 47.5–60.2% | 258 ms |
| shared | 421,332,848 | 953,635,342 | 55.8% | 48.0–64.0% | 298 ms |
| staggered | 372,613,691 | 899,190,224 | 58.6% | 52.0–64.9% | 152 ms |
| interrupted | 489,306,479 | 1,023,794,381 | 52.2% | 47.2–58.9% | 173 ms |

The interrupted profile (teams that fail to carry out upgrades for days) needs nothing
special: a failed upgrade leaves the exposure open, and the next plan takes it again.

## Stage 3 notes (Builder B)

### Plan quality: `quarter_loss.py`

This tool plays seeded quarters of the challenge's simulator in-process, once with the
service's planner and once with the stage-3 starting policy (`starting_policy.py`, the
spec's "A starting policy"). The simulator's checks run on every day of both plays: rules 3
and 4 with requirement sets, the exposures with via, and the final `audit` with reads of the
past.

    python tools/quarter_loss.py --tests <starfield-buildathon-2026>/challenges/exposure/test \
        --seeds 1-3 --profile shared         # standard, shared or staggered
    python tools/quarter_loss.py --tests <...> --seeds 11 --largest --profile staggered

The simulator imports `httpx`, so run the tool with a Python that has it.

### Measured (2026-12-21), default sizes (200 deployments, 90 days)

| profile | seed | ours | starting policy | lower by |
|---|---:|---:|---:|---:|
| standard | 1 | 88,861,344 | 226,395,759 | 60.8% |
| standard | 2 | 88,357,438 | 188,795,925 | 53.2% |
| standard | 3 | 59,389,202 | 152,185,874 | 61.0% |
| shared | 1 | 125,630,935 | 323,625,810 | 61.2% |
| shared | 2 | 160,442,682 | 317,930,990 | 49.5% |
| shared | 3 | 80,610,725 | 249,145,729 | 67.7% |
| staggered | 1 | 108,593,169 | 316,092,810 | 65.7% |
| staggered | 2 | 133,397,905 | 302,201,889 | 55.9% |
| staggered | 3 | 72,065,264 | 229,803,563 | 68.6% |

In total, loss is 58.3% (standard), 58.8% (shared) and 63.0% (staggered) below the
starting policy.

Grouping equal bundles of several deployments into one ranked proposal raised the shared
profile's gain from 45.0% to 58.8%. That is the bundle wave, where many deployments with
equal windows move the same three packages.

### The planner (`planner.py`, `scoring.py`)

1. Each (deployment, package) with open exposures proposes its best target (`scoring`: the
   expected weight removed over the horizon). If that move alone breaks a requirement, the
   most valuable such pairs search for a bundle. `_mend` chases broken requirements the way
   the simulator's search does, best mends first, with up to 16 states per search. The
   searches are limited to `BUNDLE_SEARCHES` plus two per slot (counting at most 64 slots),
   then as many again while slots remain.
2. Proposals are ranked by value per new slot. The single moves to one shared slot are
   summed, and so are equal bundles of several deployments. Each joins only when rule 3
   allows it.
3. Rule 4: while slots remain, every package of a patchable deployment that the plan does
   not move yet tries the targets that close one of its exposures, newest first, with the
   exact search. That search shares a failure memo per deployment and a budget of 5,000
   states per plan. Requirement chains in the simulator need a handful of states.
4. Pairs not served join an open shared slot of their package, when rule 3 allows it.

## Timings

### Real quarters at the largest size (`world_3.largest(profile)`, 180 days, seed 11)

Played in-process with the simulator's full audit, which passes. `gc.freeze()` runs after
each day, as the service does (see below).

| profile | plan p50 | p90 | p99 | max |
|---|---:|---:|---:|---:|
| standard | 28 ms | 40 ms | 75 ms | 75 ms |
| shared | 23 ms | 33 ms | 55 ms | 61 ms |
| staggered | 26 ms | 32 ms | 47 ms | 59 ms |

Without the freeze, the slowest plans were mostly garbage collection. One plan took 530 ms,
of which a full gen-2 pass over the history-laden heap took 499 ms, and the planner itself
31 ms. Before this tuning, with the GC left alone, the max was 600-740 ms and the p50
59-82 ms.

### Worst shapes at spec §2's volume (`stress.py`)

300 deployments, 600 advisories and 54,000 open exposures. The `--requires` shape adds a
requirement from every release on the package four below it, in a narrow range, so fixes
chain through up to seven packages. In-process, fastest of 5, slowest in brackets:

| shape | plan, 36 slots | plan, 1,000 slots |
|---|---:|---:|
| spread 100x30 | 121-133 ms (176-187) | 142-197 ms (200-277) |
| skew 10x290 | 121 ms (176) | 142 ms (200) |
| spread with chained requires | 200 ms (323) | 452 ms (565) |

The chained-requires shape with 1,000 slots is the one plan over the 300 ms budget. It is
a deliberately extreme shape, built to make every fix a bundle seven packages deep.
