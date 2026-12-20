# Exposure — stage 1

The HTTP service of `challenges/exposure/spec/stage-1.md`: which software each deployment
runs, which advisories it is exposed to, and a daily patch plan. Python 3.12 standard library
only: the image installs nothing and needs no network at run time.

## Build and start

From this folder (`stage-1/`):

```sh
docker build -t exposure-stage-1 .
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-1
curl http://localhost:8080/health        # {"status":"ok"} once ready
```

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
  tokens, durability, export/import, the server) against a stand-in fleet.
- `tests/domain/` checks the domain engine.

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
| `exposure/domain/` | The domain engine: versions, fleet, exposures, risk, plans |

## How a request is handled

1. Route: unknown path `404 not_found`, known path with another method
   `405 method_not_allowed`.
2. `Authorization: Bearer <token>`: missing or unknown `401 unauthenticated`.
3. Caller rights: `403 forbidden` (feed: releases, advisories, exploited flags; scanner: scans;
   team: its own deployments and exposures; ops: plans, changes, tokens and every read).
4. Path ids: unknown, or another team's deployment to a team, `404 not_found`.
5. Body, then `Idempotency-Key` (1 to 200 characters): `422 validation_failed`.
6. Repeated key: same path and equal JSON body returns the first response, status and body;
   otherwise `409 idempotency_key_reuse`.
7. `409 stale_time` for a `day` below the highest accepted day, then the state checks.

Every response from step 6 on is recorded under (caller, key). Callers are `feed`, `scanner`,
`ops` and each team, so keys survive a new token.

## Durability

`/data` holds `base.json` (the state document of the last reset or import), `journal.log`
(one JSON line per completed POST since then: the request and its response) and
`checkpoint.json` (the fleet and tokens as of a journal line, written every 1,000 lines in
the background). No response is sent before its journal line has been `fsync`ed. Concurrent
requests share one `fsync` (group commit). On start the service loads the base and the
checkpoint, replays the journal lines after the checkpoint through the same domain calls,
and drops a torn last line. That line was never answered.

## Measured limits (spec §2)

Measured with `tests/service/measure_load.py` against the image, run with `--cpus=2
--memory=3g` on a Windows 11 / Docker Desktop laptop. The client is Python on the host.

| What | Measured | Limit |
|---|---|---|
| Largest quarter (`world_1.largest()`: 300 deployments, 20 teams, 100 packages, 600 advisories, 180 days; 9,993 requests, one at a time) | slowest response 0.145 s, whole quarter 55 s | 1 s per request |
| 1,000 requests in batches of 50 released together (exposure pages of 500, summary, deployment, scans, releases) on that state | p50 0.114 s, p99 0.251 s, max 0.269 s | 1 s per request |
| 50 advisory publishes released together, 4 rounds, on 300 deployments × 30 of 100 packages × 30 releases (`measure_publish.py`) | p50 0.140 s, p99 0.314 s, max 0.316 s | 1 s per request |
| 50 mixed requests released together (exposure pages, summary, scans, releases, publishes), 4 rounds, same fleet | p50 0.204 s, p99 0.390 s, max 0.392 s | 1 s per request |
| `docker kill -s KILL`, then `docker start`, with 8,572 journal lines | healthy after 1.4 s, export unchanged | 60 s, every sent response stays true |
| Full journal replay of that quarter without a checkpoint (in-process) | 2.4 s | 60 s |
| `fsync` of one journal line in the container | 2.3 ms | — |

Reproduce:

```sh
docker run -d --name exposure-load --cpus=2 --memory=3g -e PORT=8080 -p 18080:8080 exposure-stage-1
python tests/service/measure_load.py http://127.0.0.1:18080 <kickoff>/challenges/exposure/test exposure-load
```

## Export and import

`GET /_test/export` returns `{"format": "exposure-state", "version": 1, "fleet": ...,
"tokens": ..., "retries": ..., "digest": ...}`. `digest` is the SHA-256 of the canonical JSON
of the other fields. `POST /_test/import` refuses anything whose format, version, digest or
structure does not hold (`422`, nothing changes). It replaces the whole state: fleet, tokens
held and ever held, completed responses and the highest accepted day.

## Readings of the spec (conductor decisions D1-D17, plus these)

- A JSON body with the same field twice, `NaN`/`Infinity`, or a body that is not UTF-8 is
  `422 validation_failed`.
- Path ids are percent-decoded. A path id that does not match the id pattern is simply unknown
  (`404`).
- The `Authorization` scheme `Bearer` is matched case-insensitively (`bearer x` works).
  Any other scheme counts as a missing token (`401`).
- `POST /tokens` checks `stale_time`, then the team (`404`), then `token_taken` (`409`).
- Before the first reset the service has no callers: every API request is `401`.
