# Exposure — stage 4

The HTTP service of `challenges/exposure/spec/stage-1.md` to `stage-4.md`.

- **What it tracks:** which software each deployment runs, in four ecosystems (`plain`,
  `wren`, `heron`, `crane`), which advisories it is exposed to, and through which top-level
  packages (`via`). It also tracks yanked releases and frozen deployments.
- **Plans:** a daily patch plan that keeps every requirement between packages holding.
  Upgrades of one package to one version share a slot.
- **The past:** exposures, the summary and deployments can be read as they stood at the end
  of an earlier day (`as_of`), as known now or as known at the end of a later day (`known`).
- **Revisions and late news:** the feed amends and withdraws advisories and flags exploits
  from an earlier day (`since`). Scans may arrive up to 14 days late and rewrite the days
  they cover. Teams accept the risk of an exposure until a day.
- **Dashboard:** an operations dashboard at `/dashboard`.

Python 3.12 standard library only: the image installs nothing and needs no network at run
time.

## Build and start

From this folder (`stage-4/`):

```sh
docker build -t exposure-stage-4 .
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-4
curl http://localhost:8080/health        # {"status":"ok"} once ready
```

Then open <http://localhost:8080/dashboard> in a browser and enter the ops token.

The state lives in `/data` inside the container (override with `-e EXPOSURE_DATA=<folder>`).
It survives `docker restart`, including a kill that gives the process no time to shut down.
To keep the state across separate containers, mount a volume there: `-v exposure-data:/data`.

Without Docker (Python 3.12+), from this folder:

```sh
PORT=8080 EXPOSURE_DATA=./data python -m exposure
```

## Tests

```sh
python -m pytest tests          # needs pytest; the service itself needs nothing
```

- `tests/service/` checks the HTTP layer (routing, callers, validation, check order, retries,
  tokens, durability, export/import including stage-3 documents, yanks, freezes,
  amendments, withdrawals, acceptances, `since` and `known`, the server) against a stand-in
  fleet. `test_dashboard.py` drives the dashboard in Chromium through
  Playwright and is skipped when Playwright is not installed
  (`pip install playwright && python -m playwright install chromium`).
- `tests/domain/` checks the domain engine (`test_stage4.py`: late scans, revisions, flags
  found late, acceptances, `known`).
- `tools/quarter_loss.py --tests <kickoff>/challenges/exposure/test --profile <profile>`
  plays world_4 quarters in-process with this planner and with the stage-4 starting
  policy, audits each, and prints the losses (see `tools/RUN.md`).

## Layout

| Path | What it holds |
|---|---|
| `exposure/__main__.py` | Start-up: reads `PORT` and `EXPOSURE_DATA`, rebuilds the state, serves |
| `exposure/service/server.py` | Threaded HTTP/1.1 server (keep-alive, JSON bodies) |
| `exposure/service/app.py` | The request pipeline and the `/health`, `/_test/*` endpoints |
| `exposure/service/endpoints.py` | Each endpoint: allowed callers, path ids, validator, action |
| `exposure/service/validation.py` | Validation of bodies, headers and queries |
| `exposure/service/tokens.py` | Bearer tokens and the caller each acts as |
| `exposure/service/retries.py` | Completed responses per caller and `Idempotency-Key` |
| `exposure/service/journal.py` | Durable storage: base document, journal, checkpoints |
| `exposure/service/state.py` | The whole state and its export/import document |
| `exposure/service/dashboard/` | The dashboard page, script and stylesheet, served at `/dashboard` |
| `exposure/domain/fleet.py` | The domain: every operation and read, sequence numbers, `known` cutoffs |
| `exposure/domain/timeline.py` | One deployment's exposures replayed moment by moment (stage 4) |
| `exposure/domain/` (others) | Versions, catalog (advisories with revisions), deployments (scans by moment), planner, state document |

## How a request is handled

1. Route: unknown path `404 not_found`, known path with another method
   `405 method_not_allowed`.
2. `Authorization: Bearer <token>`: missing or unknown `401 unauthenticated`.
3. Caller rights: `403 forbidden` (feed: releases, yanks, advisories, amendments,
   withdrawals, exploited flags; scanner: scans; team: its own deployments, exposures,
   freezes and acceptances; ops: plans, changes, freezes, acceptances, tokens and every
   read).
4. Path ids: unknown, or another team's deployment to a team, `404 not_found`.
5. Body, then `Idempotency-Key` (1 to 200 characters): `422 validation_failed`. An
   amendment's ranges are checked in its advisory's ecosystem here. Then the deployment a
   freeze or an acceptance names: unknown, or another team's to a team, `404 not_found`.
6. Repeated key: same path and equal JSON body returns the first response, status and body;
   otherwise `409 idempotency_key_reuse`.
7. `409 stale_time` for a `day` below the highest accepted day (a scan: more than 14 below,
   or before the highest day of an imported stage-3 document), then the state checks
   (`withdrawn`, `already_exploited`, `before_publication`, `not_exposed`, and the earlier
   ones).

Every response from step 6 on is recorded under (caller, key). Callers are `feed`, `scanner`,
`ops` and each team, so keys survive a new token.

## Durability

`/data` holds three files:

- `base.json`: the state document of the last reset or import.
- `journal.log`: one JSON line per completed POST since then, with the request and its response.
- `checkpoint.json`: the fleet and tokens as of a journal line, written every 4,000 lines.

The fleet's part of these documents holds the facts in moment order (scans, advisory
revisions, flags, acceptances, sequence numbers) and each deployment's timeline. A restart
loads them and replays only the journal lines after the checkpoint.

No response is sent before its journal line has been `fsync`ed. Concurrent requests share one
`fsync` (group commit). In the container a forked child (at nice 10) writes the checkpoint
from a copy-on-write snapshot, so the service holds its lock only for the fork, 2–7 ms
measured. The child writes in 1 MB pieces, each fsynced, with short pauses, so the journal's
own `fsync` never queues behind more than one piece.
Without fork it uses a background thread. On start the service loads the base and the
checkpoint, replays the journal lines after the checkpoint through the same domain calls,
and drops a torn last line. That line was never answered.

The state lives until the next reset, so the service keeps it away from Python's cycle
collector (`exposure/service/memory.py`). `gc.freeze()` runs after start-up and every 100
journal lines and after a reset or import. Without this, a full collection over 180 days of
history paused every request for about half a second.

## Measured limits (spec §2)

Measured against the image run with `--cpus=2 --memory=3g`, on a Windows 11 / Docker Desktop
laptop that other agents were also using. Unless a row says otherwise, the client is Python
on the host, going through Docker Desktop's port proxy.

| What | Measured | Limit |
|---|---|---|
| Largest stage-4 quarter (`world_4.make_quarter(11, **world_4.largest())`: 300 deployments, 20 teams, 100 packages, 600 advisories with amendments and withdrawals, late scans, late exploit flags, acceptances, 180 days; 32,586 requests one at a time, then the simulator's audit; `measure_load.py … 4`) | audit passes; slowest response 0.26 s; whole run 310 s | 1 s per request |
| 1,000 requests in batches of 50 released together on that state: exposure pages of 500, summaries and deployments, half of them as of a past day and a quarter of those as known 3 days later; scans; releases | p50 0.147 s, p99 0.305 s, max 0.335 s | 1 s per request |
| `docker kill -s KILL`, then `docker start`, with 20,340 journal lines | healthy after 3.95 s, export unchanged | 60 s |
| Right after that restart: 50 reads of 50 different past days at once | exposure pages max 0.41 s, summaries 0.09 s, summaries as known 3 days later 0.53 s, pages as known 5 days later 0.50 s | 1 s per request |
| `docker kill -s KILL` at day 90 of a largest interrupted quarter (seed 703), then `docker start` | healthy after 4.4 s, export unchanged, 9,798 completed responses kept, the last request replays identically; the quarter then finished and passed its audit (slowest request 0.30 s) | 60 s |
| Export / import of the state after a largest quarter (29.5 MB) | 1.4 s / 3.4–4.0 s | 10 s |
| In-process, the largest quarter of each profile (standard, shared, staggered, interrupted; seed 1) played through the service with `world_4.audit(days="all")` | all pass; slowest request other than reset 0.19 s; reset of the full state 0.9 s | — |
| Before the stage-4 read work: cold summary of a past day, read as known at a new cutoff, mixed burst | 0.67 s, 0.95 s, 0.995 s | — |

Requests slower than 0.25 s are logged on stderr with their lock wait, work and disk time
(`docker logs <container>`).

Reproduce:

```sh
docker run -d --name exposure-load --cpus=2 --memory=3g -e PORT=8080 -p 18080:8080 exposure-stage-4
python tests/service/measure_load.py http://127.0.0.1:18080 <kickoff>/challenges/exposure/test 4 exposure-load
python tests/service/measure_publish.py http://127.0.0.1:18080
```

## Export and import

`GET /_test/export` returns `{"format": "exposure-state", "version": 4, "fleet": ...,
"tokens": ..., "retries": ..., "digest": ...}`. `digest` is the SHA-256 of the canonical JSON
of the other fields. `POST /_test/import` refuses anything whose format, version, digest or
structure does not hold (`422`, nothing changes). It replaces the whole state: fleet, tokens
held and ever held, completed responses and the highest accepted day.

The fleet section holds facts, not derived exposures. It has deployments with their settings
and their scans by moment (day, sequence number), releases, yanks, and advisories with their
revisions, withdrawal and exploit flag. It also has acceptances, changes, freezes, plans, the
sequence numbers and the floors. Exposures are worked out again from the facts on import and
on start.

It also accepts a document exported by the stage-3 service (`"version": 3`, same envelope and
digest). Its scans, publications and exploit flags are numbered in day order. Its advisories
were never amended or withdrawn, and it has no acceptances. A scan dated before its highest
day is `409 stale_time`, and a `known` before that day is `422`. The `as_of` floor it had is
kept. Documents of stages 1 and 2 are not read any more (`422`).

The quarter goes on from the exported day. Completed responses are kept byte for
byte, so a retry of a request made before the export gets exactly the earlier answer.

## Dashboard

`GET /dashboard` needs no token. It serves `index.html`, `dashboard.js` and `dashboard.css`
from `exposure/service/dashboard/`, all from this service. A Content-Security-Policy of
`default-src 'self'` keeps the page from loading anything from another host.

- Enter the ops token and press **Open** (or Enter). The page reads `GET /summary` and
  `GET /exposures?limit=50[&ecosystem=…]`. The token goes only in the `Authorization`
  header, never in a URL.
- The five summary figures are shown as plain decimal integers, exactly as the service sent
  them. Below them are the first 50 open exposures in the service's order: deployment,
  advisory, `ecosystem package`, version, fix-by day, and the state (`exploited`, else
  `overdue`, else `open`).
- **Ecosystem** filters the rows at once. **Refresh** reads again with the opened token and the
  current filter.
- A token that is not the ops token, or any failed read, shows only an error message. Every
  figure and row is hidden and cleared, and a later successful read hides the error.
- There are empty, loading and error states. The layout is responsive: on narrow screens
  each row becomes a card. The page is keyboard usable, its form controls are labelled, and
  all text is inserted as text, never as HTML.

Element ids for checks (`data-testid`): `dashboard-token`, `dashboard-open`,
`dashboard-refresh`, `dashboard-error`, `summary-day`, `summary-open-exposures`,
`summary-overdue`, `summary-exploited-open`, `summary-risk`, `exposures-ecosystem`,
`exposures` (its children are the rows), `exposure-{deployment_id}/{advisory_id}` and its
`-package`, `-version`, `-due` and `-state` cells. Each row also shows the exposure's
top-level packages in a `-via` cell (an extra, decision F6).

## Readings of the spec (conductor decisions D1-D17, E1-E10, F1-F7 and H1-H7, plus these)

- A JSON body with the same field twice, `NaN`/`Infinity`, or a body that is not UTF-8 is
  `422 validation_failed`.
- Path ids are percent-decoded. A path id that does not match the id pattern is simply unknown
  (`404`).
- The `Authorization` scheme `Bearer` is matched case-insensitively (`bearer x` works).
  Any other scheme counts as a missing token (`401`).
- `POST /tokens` checks `stale_time`, then the team (`404`), then `token_taken` (`409`).
- Before the first reset the service has no callers: every API request is `401`.
- `ecosystem` must be a string naming one of the four ecosystems. `null`, other types and
  other names are `422`. A version longer than 64 characters is `422` in every ecosystem.
- `POST /yanks` is validated like `POST /releases`. `unknown_release` and `already_yanked`
  are state checks, after `stale_time`.
- `POST /freezes`: `from` must be at least `day`, and `until` at least `from`. Overlapping
  freezes are allowed. A team's keys are the team's, whichever token it uses.
- `requires` on a release: a list of at most 10 objects of exactly `package` and `range`.
  Each names another package of the release's ecosystem, at most once, with a range checked
  as an advisory's range in that ecosystem. `null`, other types and unknown fields are `422`.
  `POST /yanks` takes no `requires`.
- `as_of` is written in decimal digits (`0`, `7`, `007`). A sign, a fraction, an empty value or
  a repeated `as_of` is `422`. So is a day below the history's first day (0, or the highest
  day of an imported stage-2 document) or above the highest accepted day. It is checked after
  `deployment_id`, `limit`, `after` and `ecosystem`. A team may read its own deployments and
  exposures as of a day. `GET /summary` stays ops only.
- `since` on an exploit flag is an integer from 0 to the flag's `day` (`422` otherwise). A
  withdrawn advisory is checked first (`409 withdrawn`), then `already_exploited`, then
  `before_publication`.
- An amendment's `ranges` replace all of the advisory's ranges, and its `severity` replaces
  the severity. A field left out keeps its value.
- `known` is written in decimal digits and needs `as_of`. It is checked after `as_of`, and
  must lie from `as_of` (and the floor of an imported stage-3 document) to the highest
  accepted day. `known` equal to the highest day reads as now. `GET /deployments` ignores
  `known`.
- Every accepted request gets a sequence number. A token change counts as a request, since
  "known at the end of day K" stops at the first request accepted with a day after K.

