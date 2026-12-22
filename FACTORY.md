# Factory

Four seats in one Band Desktop room. The human sent one dispatch that names the working folder,
the result repository, the check command and the four requirement files. The seats did the rest,
stage by stage. Later human messages are listed under "Human input" below.

## Seats

| Seat | Harness | Model | Effort | Owns |
|---|---|---|---|---|
| Conductor | Claude Code | claude-sonnet-5-5 | high | Reads each stage's requirements, writes the numbered requirement list and decisions, names an owner for every shared concern, splits the work, writes handoffs, decides when a stage is final. Writes no product code |
| Builder A | Claude Code | claude-opus-5-5 | high | Assigned work items (service layer, dashboard, measurement tools), in its own git worktree; integrates by rebase and fast-forward |
| Builder B | Claude Code | claude-opus-5-5 | high | Assigned work items (domain engine and planner), same working rules |
| Inspector | Claude Code | claude-sonnet-5-5 | high | Builds the exact commit from clean, runs the checks (isolated for the final one), writes its own probes, ACCEPT or REJECT |

Mandates are in `mandates/`; they name nothing about the problem being solved.

### Setup

Each seat is a Band-owned Claude Code runtime on the host (`claude-code-cli` transport,
subscription login, `local_config` context, permission mode `auto`, the `Skill` tool disabled).
Its owner instructions are its mandate file:

```powershell
band agent create --session final-<seat> --name "<Seat>" --handle <seat> `
  --cwd <result-repo> --transport claude-code-cli --runtime-auth inherit `
  --runtime-model <model> --runtime-effort high --claude-context-mode local_config `
  --claude-disallowed-tool Skill --instructions-file <result-repo>\mandates\<seat>.md
```

Seats load the host's `~/.claude` hooks (a status hook and Band's own); there was no personal
`CLAUDE.md`. A small wrapper, `run_check.py`, kept on the host outside this repository, serialised
harness runs with a lock file so seats did not overload one machine.

## Design choices and why

- **A coordinator that writes no product code.** One seat holds the requirement list, the
  decisions and the definition of done, so the builders work from the same reading of the spec.
- **Two builders with separate files and worktrees.** The work can run in parallel without two
  seats editing the same file. Builder A owned the service layer and Builder B the domain engine.
- **A separate inspector.** The seat that accepts a commit did not write it. It builds from clean,
  writes its own probes and measures limits, because the shipped checks cover only part of the
  requirements. The first rejected commit had passed the shipped stage 1 checks.
- **Acceptance of a named commit.** "Stage done" refers to one hash, so a later change cannot
  slip in unreviewed.
- **Models.** Opus 5.5 went to the two seats that write code, the cheaper Sonnet 5.5 to
  coordination and review.
- **One owner for each shared concern.** The conductor names it before parallel work starts, so
  two seats do not each assume that the other handles validation, errors or durability.

## How work flowed

1. The conductor read a stage's requirements only when that stage started, wrote the numbered
   requirements and decisions, named one owner for each shared concern, and sent complete
   handoffs (in numbered parts for long specs).
2. Builders worked in parallel on separate files in their own worktrees and integrated into main
   after rebasing and running their tests and the shipped checks.
3. The inspector built the exact commit, ran the checks, probed beyond them, measured stated
   limits and compared quarter loss with the baseline.
4. A stage was final only on an ACCEPT for a named commit; the conductor then copied the folder
   forward and opened the next stage.

Results: the inspector accepted stages 1 to 4, and each reads "claimed stage: N" in an isolated
`harness run` on the shipped checks, which are only part of the judges' tests. Quarter loss below
the starting policy, on seeds nobody tuned on:

| Stage | Accepted commit | Loss below the starting policy |
|---|---|---|
| 1 | `9c04aca` | 52.9–54.4% |
| 2 | `e640019` | 59.9% default size, 63.2% largest |
| 3 | `883ee71` | 65.9% standard, 69.4% shared, 69.0% staggered |
| 4 | `57c54a2` | 64.8% standard, 56.5% shared, 64.9% staggered, 54.1% interrupted |

The stage 4 starting policy is Builder A's own implementation of the one the spec describes. The
slowest request in the four largest 180-day stage 4 quarters took 0.52 s against the 1 s limit.
Known risk: the first burst of 50 pages for different past days after idle took 0.86–0.98 s from
the host.

## Bad results the factory caught

The inspector rejected five commits, and each rejection changed the code.

- **Stage 1, planner time.** The inspector rejected the first candidate: plan time grew with the
  number of releases per package (about 20 s on a skewed fleet). Builder B changed the plan cost
  to follow held advisories instead; plan time fell to about 0.1 s. A second candidate was
  rejected for a slow summary.
- **A false alarm withdrawn.** The inspector reported a 422 on chunked bodies, reproduced it,
  found its own probe miscounted the bytes, and withdrew the finding.
- **Stage 3, latency tail.** Builder B traced 500 ms plan stalls to Python garbage collection over
  about 2.1 million retained history objects; Builder A froze the heap after each day (worst pause
  574 ms to 76 ms in process), and the planner was reworked afterwards.
- **Stage 3, cold reads.** The inspector rejected a candidate whose first reads of past days took
  2.1–2.7 s after a restart; Builder A reworked them before acceptance.
- **Stage 4, late scans.** A late scan missed an advisory that was published later by day but
  accepted earlier. The inspector's own oracle found it; the fix rebuilds on every late scan and
  has a regression test. The final commit passed 46,978 history checks with no failure.
- **Stage 4, final review.** A reworked read path led the conductor to ask the inspector to repeat
  the whole review, including the isolated check, on the new final hash.

## Cost and time

- Tokens (from `usage.json`, four seat sessions): Sonnet 414,851 output tokens, 140.8M cache
  reads; Opus 817,461 output tokens, 319.7M cache reads.
- Spend: Band Desktop shows $176 for the room. The seats ran on a subscription login.
- Wall clock: first dispatch 2026-12-19 14:01 UTC, final report 2026-12-22 14:44 UTC, about 73 h,
  of which most was waiting: Band server errors, a laptop power loss and sleep (about 12 h), and
  five-hour subscription usage limits.
- Almost all token cost is cache reads: every tool call re-reads each seat's long context.

## Human input (read this before scoring Agent Teamwork)

The room has 12 human text messages. The first is the dispatch. The other eleven were sent after
the work stopped, each with the same meaning: the interruption is over, nothing about the task
changed, check the repository and carry on. Causes: Band API errors (HTTP 500/503) at the start;
an unclean laptop shutdown; repeated five-hour subscription usage limits that ended every seat's
turn, after which seats do not wake on their own. The messages gave no requirement, design,
verdict or later-stage content, but they are human input beyond the dispatch.

There was one more intervention, outside the room's text messages. On 21 December, during stage 3,
the owner stopped Builder B in its own session. Builder B stayed on hold and never rejoined.
Builder A made the last stage 3 domain commits and all of stage 4, so stage 4 was built by one
builder and reviewed by the inspector, not shared between two builders.

## What went wrong and what we would change

- Seats cannot resume after a usage limit without a message. Next time: a dedicated key or plan
  with headroom, and a seat start that can resume without a human.
- Handoffs paste the full spec every time, and sessions run for days: shorter handoffs that point
  to files, a fresh session per stage and a short state file would cut cache reads sharply.
- Repeated 50-concurrent load measurements on one machine queued behind each other: run them once
  per work item, and never re-run a check another seat already ran on the same hash.
- Sonnet for the Builders' routine work and Opus only for the domain engine.
- An early planning run of stage 1 on a first mandate set had a 0.85 s write latency against a 1 s
  limit; the mandates now ask for measurement under worst-case concurrency with a margin.
- On Windows the harness passed backslash paths into its Linux runner container in isolated mode;
  we ran with a one-line local fix (`as_posix()`) in `harness/cli.py`.
- A first launch of the judged room was interrupted by the power loss before any code was
  written; the same room was resumed, not recreated.
