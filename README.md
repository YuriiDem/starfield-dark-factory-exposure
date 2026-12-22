# Dark Factory: Exposure track

Entry for the Starfield x BAND "Dark Factory" hackathon, track **Exposure**.

- Track: `exposure`
- Stages: 1 to 4. Each stage folder was accepted by the inspector seat on a named commit and
  reads "claimed stage: N" in an isolated `harness check` run.

Four coding-agent seats in Band Desktop (a conductor, two builders and an inspector) built the
service stage by stage from one dispatch message. Every commit under `stage-N/` was made by a
seat. The only human commit is the seat mandates.

**Disclosure about human input.** The room contains 12 human messages, not one. The first is the
dispatch. The other eleven only say that work stopped (a Band server outage, a laptop power loss,
then repeated subscription usage limits) and ask the seats to carry on; they add no requirement,
design choice or verdict. This does not meet the "dispatch is the only human input" rule, and we
are saying so up front. See `FACTORY.md`.

## Contents

| Path | What it is |
|---|---|
| `FACTORY.md` | The factory: seats, how work flows, failures caught, cost and time, what we would change |
| `mandates/` | One generic mandate per seat; each starts with its harness, model and effort |
| `room.json` | The full Band room session of the submitted run, downloaded unchanged |
| `usage.json` | Tokens and time per model, from `python -m harness usage` |
| `stage-1/` … `stage-4/` | One complete service per stage: `Dockerfile`, `RUN.md`, source, tests and tools; each stage starts as a copy of the previous final one |

## Run a stage

Each stage builds from its own `Dockerfile` and is documented in its `RUN.md`:

```sh
docker build -t exposure-stage-1 stage-1
docker run --rm -e PORT=8080 -p 8080:8080 exposure-stage-1
curl http://localhost:8080/health
```

The services use the Python standard library only and need no network at run time.

## Reusing the factory

`mandates/` and `FACTORY.md` describe how the seats work, not what this task asks for; point them
at another problem by changing only the dispatch message.
