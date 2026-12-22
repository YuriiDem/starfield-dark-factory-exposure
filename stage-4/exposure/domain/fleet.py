"""The fleet: the whole domain state of the service and every operation on it.

Contract with the HTTP layer (stage-1/2/3/4-plan.md, "Interface"):
- No I/O, no locking, no clocks, no randomness: the same calls give the same state, so the
  service can rebuild the fleet by replaying its journal of commands.
- Inputs arrive already validated for type, shape and regex by the caller; the fleet still
  guards every domain rule and raises `DomainError` before changing anything.
- Every mutator carries `day`, refuses a day below `highest_day` with 409 `stale_time` (a
  scan: more than 14 below), and on success raises `highest_day` to `day`. Requests the fleet
  does not execute (new tokens) call `accept_day` once they succeed.
- Every accepted request gets the next sequence number. Facts (scans, advisory revisions,
  exploit flags, acceptances) keep theirs, so they apply at moments (day, seq), and a read of
  what was known at the end of day K counts only the requests numbered below the first
  accepted with a day after K (stage 4).
- A package is (ecosystem, name); versions compare in the ecosystem's order, and a version
  written another way is the same version (`versions.order_key`).
- Each deployment's exposures are a `Timeline` worked out from its scans and the revisions
  of its packages' advisories; reads of any day derive from it.
- Returned dicts are fresh JSON-able objects shaped as the spec's response bodies (without the
  outer `{"deployment": ...}` wrapper).
"""
from __future__ import annotations

import bisect
from collections import OrderedDict
from dataclasses import replace

from . import graph
from . import state as state_document
from .catalog import Advisory, Catalog, Package
from .deployments import Deployment
from .errors import DomainError
from .exposures import Exposure
from .planner import plan_upgrades
from .risk import EXPLOITED_FACTOR, OVERDUE_FACTOR, fix_by
from .timeline import Timeline, rebuild
from .versions import ECOSYSTEMS, is_range, is_version

__all__ = ["Fleet", "DomainError"]

MOST_REQUIRES = 10
LATE_SCAN_DAYS = 14                 # stage 4: how far below the highest day a scan may be
CUTOFF_CACHE = 2048                 # timelines worked out for reads of what was known
READ_CACHE = 8                      # (day, cutoff) read groups whose rows are kept


class OpenExposures:  # pylint: disable=too-few-public-methods
    """What the planner reads: each deployment's open exposures, with fix-by days from the
    advisories' severities now, leaving out those accepted on the plan's day."""

    def __init__(self, fleet: "Fleet", day: int):
        self._fleet, self._day = fleet, day

    def of(self, deployment_id: str) -> dict[str, Exposure]:
        """The open exposures of a deployment the plan should close, by advisory id."""
        fleet = self._fleet
        timeline = fleet.timelines.get(deployment_id)
        if timeline is None:
            return {}
        found = {}
        for advisory_id, record in timeline.held.items():
            if fleet.accepted_until(deployment_id, advisory_id, self._day) is None:
                severity = fleet.catalog.advisories[advisory_id].severity
                found[advisory_id] = replace(record, fix_by=fix_by(record.opened_day, severity))
        return found


class Fleet:  # pylint: disable=too-many-instance-attributes,too-many-public-methods
    """Teams, deployments, releases, yanks, advisories, scans, freezes, acceptances,
    exposures and plans."""

    def __init__(self, team_ids: list[str], deployments: list[Deployment]):
        self.team_ids = list(team_ids)
        self.deployments = {d.deployment_id: d for d in deployments}
        self.catalog = Catalog()
        self.timelines: dict[str, Timeline] = {}
        self.runners: dict[Package, set[str]] = {}   # package -> deployments running it now
        self.plans: dict[int, dict] = {}
        self.changes: list[dict] = []                # every change, in order
        self.freezes: list[dict] = []                # every freeze, in order
        self.acceptances: dict[tuple[str, str], list[tuple[int, int, int]]] = {}  # (from, until, seq)
        self.planner = plan_upgrades                 # tools swap in a reference policy
        self.history_floor = 0                       # no reads of the past before this day
        self.scan_floor = 0                          # no scans dated before this day
        self.known_floor = 0                         # no reads of what was known before it
        self.seq = 0                                 # the last request's sequence number
        self.jumps: list[tuple[int, int]] = []       # (new highest day, seq of its request)
        self._highest = 0
        self._team_ids = set(team_ids)
        self._team_deployments: dict[str, list[str]] = {t: [] for t in team_ids}
        for deployment_id in sorted(self.deployments):     # a team's, in id order
            self._team_deployments[self.deployments[deployment_id].team_id].append(deployment_id)
        self._version = 0                            # moves on with every accepted request
        self._rows: OrderedDict[tuple, dict[str, list[dict]]] = OrderedDict()
        # (day, cutoff) -> deployment -> rows; the latest READ_CACHE groups only
        self._summaries: dict[tuple, dict] = {}      # (day, cutoff) -> summary
        self._cached_at = 0
        self._cutoff_timelines: dict[tuple[str, int], Timeline] = {}

    # ---- construction and transfer ----------------------------------------------------

    @classmethod
    def from_reset(cls, body: dict) -> "Fleet":
        """A fleet from a validated `/_test/reset` body; only `teams` (ids) and `deployments`
        are read, tokens belong to the service. Highest day 0, nothing else."""
        return cls([t["team_id"] for t in body["teams"]],
                   [Deployment(d["deployment_id"], d["team_id"], d["criticality"],
                               list(d["windows"])) for d in body["deployments"]])

    def to_state(self) -> dict:
        """The whole state as a JSON-able dict (one section per kind of record)."""
        return state_document.dump(self)

    @classmethod
    def from_state(cls, document: dict, *, version: int = 4) -> "Fleet":
        """The fleet `to_state` described (`version` 4), or the fleet a stage-3 service
        described (`version` 3: never amended or withdrawn, no acceptances; no scans dated
        and no reads of what was known before its highest day). ValueError for a malformed
        document."""
        return state_document.load(cls, document, version)

    def restored(self) -> None:
        """Work out what derives from the facts once a state document is read: who runs
        what, top-level packages, and every deployment's exposures."""
        self.runners = {}
        for deployment in self.deployments.values():
            for key in deployment.packages:
                self.runners.setdefault(key, set()).add(deployment.deployment_id)
            deployment.via = graph.via(deployment.packages, self.requires)
            self.timelines[deployment.deployment_id] = rebuild(deployment, self.catalog,
                                                               self.requires)

    # ---- days and sequence numbers ----------------------------------------------------

    @property
    def highest_day(self) -> int:
        """The highest `day` accepted with a 200 or 201 (spec §3)."""
        return self._highest

    def accept_day(self, day: int) -> int:
        """Accept a request of `day`: give it the next sequence number and raise the highest
        accepted day to `day` (never lowers it). Returns the number. Call it once nothing can
        refuse the request, before its change."""
        self.seq += 1
        if day > self._highest:
            self.jumps.append((day, self.seq))
            self._highest = day
        self._version += 1
        return self.seq

    def prepare_reads(self) -> None:
        """Nothing to work out ahead: reads derive from the timelines, which `restored`
        builds when a state is read (kept for the service's start-up call)."""

    def check_day(self, day: int) -> None:
        """Raise 409 `stale_time` when `day` is below the highest accepted day."""
        if day < self._highest:
            raise DomainError(409, "stale_time",
                              f"day {day} is before day {self._highest}, already accepted")

    def check_scan_day(self, day: int) -> None:
        """Raise 409 `stale_time` for a scan dated more than 14 days below the highest
        accepted day, or before the day an imported stage-3 document ended."""
        if day < self._highest - LATE_SCAN_DAYS or day < self.scan_floor:
            raise DomainError(409, "stale_time",
                              f"a scan may be dated from day "
                              f"{max(self._highest - LATE_SCAN_DAYS, self.scan_floor)} on")

    def cutoff(self, known: int) -> int | None:
        """The sequence number of the first request accepted with a day after `known`:
        what was known at the end of day `known` is everything numbered below it (None:
        everything so far)."""
        at = bisect.bisect_right([day for day, _ in self.jumps], known)
        return self.jumps[at][1] if at < len(self.jumps) else None

    # ---- lookups ----------------------------------------------------------------------

    def has_team(self, team_id: str) -> bool:
        """Whether `team_id` is a team of the reset."""
        return team_id in self._team_ids

    def has_deployment(self, deployment_id: str) -> bool:
        """Whether `deployment_id` is a deployment of the reset."""
        return deployment_id in self.deployments

    def team_of(self, deployment_id: str) -> str:
        """The team that owns a known deployment."""
        return self._deployment(deployment_id).team_id

    def has_advisory(self, advisory_id: str) -> bool:
        """Whether an advisory with this id has been published."""
        return advisory_id in self.catalog.advisories

    def requires(self, package: Package, version: str) -> list[dict]:
        """What the release of `package` at `version` requires: [{"package", "range"}]."""
        return self.catalog.requires(package, version)

    def accepted_until(self, deployment_id: str, advisory_id: str, day: int,
                       cutoff: int | None = None) -> int | None:
        """The highest `until` of the acceptances of the pair covering `day` (as known
        before request `cutoff`), or None (stage 4, Accepted risk)."""
        return max((until for start, until, seq in self.acceptances.get(
            (deployment_id, advisory_id), ()) if start <= day <= until
            and (cutoff is None or seq < cutoff)), default=None)

    # ---- feed -------------------------------------------------------------------------

    def release(self, ecosystem: str, package: str, version: str, day: int,  # pylint: disable=too-many-arguments,too-many-positional-arguments
                requires: list[dict] | None = None) -> dict:
        """Publish a release. -> {"ecosystem", "package", "version", "day", "requires"}.
        409 `already_released` when the same version is released."""
        _require_version(ecosystem, version)
        requires = [] if requires is None else requires
        _require_requirements(ecosystem, package, requires)
        self.check_day(day)
        if self.catalog.is_released((ecosystem, package), version):
            raise DomainError(409, "already_released",
                              f"{ecosystem} {package} {version} is released")
        self.accept_day(day)
        self.catalog.add_release((ecosystem, package), version, day, requires)
        return {"ecosystem": ecosystem, "package": package, "version": version, "day": day,
                "requires": [{"package": r["package"], "range": dict(r["range"])}
                             for r in requires]}

    def yank(self, ecosystem: str, package: str, version: str, day: int) -> dict:
        """Yank a release. -> {"ecosystem", "package", "version" as released, "day"}.
        409 `unknown_release`, 409 `already_yanked`."""
        _require_version(ecosystem, version)
        self.check_day(day)
        release = self.catalog.release_of((ecosystem, package), version)
        if release is None:
            raise DomainError(409, "unknown_release",
                              f"{ecosystem} {package} {version} is not released")
        if release.yanked_day is not None:
            raise DomainError(409, "already_yanked",
                              f"{ecosystem} {package} {release.version} was yanked on day "
                              f"{release.yanked_day}")
        self.accept_day(day)
        self.catalog.yank((ecosystem, package), version, day)
        return dict(self.catalog.yanks[-1])

    def advise(self, advisory_id: str, ecosystem: str, package: str,  # pylint: disable=too-many-arguments,too-many-positional-arguments
               ranges: list[dict], severity: int, likelihood: int, day: int) -> dict:
        """Publish an advisory and open its exposures. -> the advisory record.
        409 `already_exists`."""
        _require_coverage(ecosystem, ranges, severity)
        if not 0 <= likelihood <= 1000:
            raise DomainError(422, "validation_failed", "not a valid advisory")
        self.check_day(day)
        if self.has_advisory(advisory_id):
            raise DomainError(409, "already_exists", f"advisory {advisory_id} exists")
        seq = self.accept_day(day)
        advisory = Advisory(advisory_id, ecosystem, package, [dict(r) for r in ranges],
                            severity, likelihood, day)
        advisory.revise(day, seq, ranges, severity)
        self.catalog.add_advisory(advisory)
        self._advisory_moment(advisory, (day, seq))
        return advisory.record()

    def amend(self, advisory_id: str, day: int, ranges: list[dict] | None = None,
              severity: int | None = None) -> dict:
        """New ranges and/or severity from `day` on (stage 4). -> the advisory record.
        404 `not_found`, 409 `withdrawn`."""
        advisory = self._advisory(advisory_id)
        if ranges is None and severity is None:
            raise DomainError(422, "validation_failed", "an amendment needs ranges or severity")
        new_ranges = advisory.ranges if ranges is None else ranges
        new_severity = advisory.severity if severity is None else severity
        _require_coverage(advisory.ecosystem, new_ranges, new_severity)
        self.check_day(day)
        _require_not_withdrawn(advisory)
        seq = self.accept_day(day)
        advisory.revise(day, seq, new_ranges, new_severity)
        advisory.amended_day = day
        self.catalog.changed(advisory.key)
        self._advisory_moment(advisory, (day, seq))
        return advisory.record()

    def withdraw(self, advisory_id: str, day: int) -> dict:
        """The advisory exposes nothing from `day` on (stage 4). -> the advisory record.
        404 `not_found`, 409 `withdrawn`."""
        advisory = self._advisory(advisory_id)
        self.check_day(day)
        _require_not_withdrawn(advisory)
        seq = self.accept_day(day)
        advisory.withdrawn = (day, seq)
        self.catalog.changed(advisory.key)
        self._advisory_moment(advisory, (day, seq))
        return advisory.record()

    def flag_exploited(self, advisory_id: str, day: int, since: int | None = None) -> dict:
        """Flag an advisory exploited from `since` (or `day`) on. -> the advisory record.
        404 `not_found`, 409 `withdrawn`, 409 `already_exploited`, 409
        `before_publication`."""
        advisory = self._advisory(advisory_id)
        if since is not None and not 0 <= since <= day:
            raise DomainError(422, "validation_failed", "since must be 0 to the flag's day")
        self.check_day(day)
        _require_not_withdrawn(advisory)
        if advisory.exploited_day is not None:
            raise DomainError(409, "already_exploited",
                              f"advisory {advisory_id} is flagged exploited from day "
                              f"{advisory.exploited_day}")
        if since is not None and since < advisory.published_day:
            raise DomainError(409, "before_publication",
                              f"advisory {advisory_id} was published on day "
                              f"{advisory.published_day}")
        advisory.flag_seq = self.accept_day(day)
        advisory.exploited_day = day if since is None else since
        return advisory.record()

    # ---- scanner, teams and ops -------------------------------------------------------

    def scan(self, deployment_id: str, day: int,
             packages: list[tuple[str, str, str]]) -> dict:
        """What a deployment runs from moment (day, seq) on, until a later scan: `packages`
        [(ecosystem, package, version)], no package twice. A scan may be dated up to 14
        days before the highest day (stage 4, Late scans). -> the deployment record.
        409 `stale_time`, 409 `unknown_release`."""
        deployment = self._deployment(deployment_id)
        running = {(e, p): v for e, p, v in packages}
        if len(running) != len(packages) or \
                not all(is_version(e, v) for e, _, v in packages):
            raise DomainError(422, "validation_failed", "not a valid scan")
        self.check_scan_day(day)
        for key, version in running.items():
            if not self.catalog.is_released(key, version):
                raise DomainError(409, "unknown_release", f"{key[0]} {key[1]} {version} "
                                                          f"is not released")
        late = day < self._highest            # later moments may exist: rebuild
        seq = self.accept_day(day)
        for key in deployment.packages:
            self.runners[key].discard(deployment_id)
        deployment.scanned(day, seq, running)
        for key in deployment.packages:
            self.runners.setdefault(key, set()).add(deployment_id)
        deployment.via = graph.via(deployment.packages, self.requires)
        timeline = self.timelines.get(deployment_id)
        if timeline is not None and not late:
            timeline.apply((day, seq), self.catalog, self.requires, running)
        else:
            # Moments after a late scan's (advisories published or amended since, a later
            # scan) apply to what it reports: the deployment is worked out again.
            self.timelines[deployment_id] = rebuild(deployment, self.catalog, self.requires)
        return deployment.record()

    def change(self, deployment_id: str, day: int, criticality: int | None = None,
               windows: list[int] | None = None) -> dict:
        """Give a deployment new criticality and/or windows. -> the deployment record."""
        deployment = self._deployment(deployment_id)
        if (criticality is None and windows is None) \
                or (criticality is not None and not 1 <= criticality <= 5) \
                or (windows is not None and (not windows or len(set(windows)) != len(windows)
                                             or not all(0 <= w <= 6 for w in windows))):
            raise DomainError(422, "validation_failed", "not a valid change")
        self.check_day(day)
        self.accept_day(day)
        deployment.change(day, criticality, windows)
        self.changes.append({"deployment_id": deployment_id, "day": day,
                             "criticality": criticality,
                             "windows": None if windows is None else list(windows)})
        return deployment.record()

    def freeze(self, deployment_id: str, from_day: int, until_day: int, day: int) -> dict:
        """Freeze a deployment from `from_day` to `until_day`, both included.
        -> {"deployment_id", "from", "until", "day"}."""
        deployment = self._deployment(deployment_id)
        if not day <= from_day <= until_day:
            raise DomainError(422, "validation_failed", "a freeze needs day <= from <= until")
        self.check_day(day)
        self.accept_day(day)
        deployment.freezes.append((from_day, until_day))
        record = {"deployment_id": deployment_id, "from": from_day, "until": until_day,
                  "day": day}
        self.freezes.append(record)
        return dict(record)

    def accept(self, deployment_id: str, advisory_id: str, until: int, day: int) -> dict:
        """Accept the risk of an open exposure from `day` to `until` (stage 4). ->
        {"deployment_id", "advisory_id", "from", "until"}. 404 `not_found` for an unknown
        deployment, 409 `not_exposed` when the deployment has no open exposure to the
        advisory."""
        self._deployment(deployment_id)
        if until < day:
            raise DomainError(422, "validation_failed", "until must be at least day")
        self.check_day(day)
        timeline = self.timelines.get(deployment_id)
        if timeline is None or advisory_id not in timeline.held:
            raise DomainError(409, "not_exposed",
                              f"{deployment_id} has no open exposure to {advisory_id}")
        seq = self.accept_day(day)
        self.acceptances.setdefault((deployment_id, advisory_id), []).append((day, until, seq))
        return {"deployment_id": deployment_id, "advisory_id": advisory_id, "from": day,
                "until": until}

    def plan(self, day: int, slots: int) -> dict:
        """Make the plan of `day`. -> {"day", "slots", "upgrades": [{"deployment_id",
        "ecosystem", "package", "version"}]} with upgrades in (deployment_id, ecosystem,
        package) order. 409 `already_planned`."""
        if not 0 <= slots <= 1000:
            raise DomainError(422, "validation_failed", "slots must be 0 to 1000")
        self.check_day(day)
        if day in self.plans:
            raise DomainError(409, "already_planned", f"day {day} already has a plan")
        deployments = [self.deployments[d] for d in sorted(self.deployments)]
        upgrades = self.planner(self.catalog, deployments, OpenExposures(self, day), day, slots)
        self.accept_day(day)
        plan = {"day": day, "slots": slots, "upgrades": [u.record() for u in upgrades]}
        self.plans[day] = plan
        return _copy_plan(plan)

    # ---- reads ------------------------------------------------------------------------

    def get_deployment(self, deployment_id: str, as_of: int | None = None) -> dict:
        """-> {"deployment_id", "team_id", "criticality", "windows", "packages",
        "last_scan_day"}, now or at the end of day `as_of` (as known now)."""
        deployment = self._deployment(deployment_id)
        self._read(as_of, None)
        return deployment.record(as_of)

    def get_advisory(self, advisory_id: str) -> dict:
        """-> the advisory record. 404 `not_found`."""
        return self._advisory(advisory_id).record()

    def summary(self, as_of: int | None = None, known: int | None = None) -> dict:
        """-> {"day", "open_exposures", "overdue", "exploited_open", "risk"} (spec §11), now
        or at the end of day `as_of` with weights on that day, as known now or at the end
        of day `known`."""
        day, cutoff = self._read(as_of, known)
        self._fresh()
        found = self._summaries.get((day, cutoff))
        if found is None:
            totals = {"open_exposures": 0, "overdue": 0, "exploited_open": 0, "risk": 0}
            for deployment_id in sorted(self.deployments):
                criticality = self.deployments[deployment_id].criticality_on(day)
                for row in self._rows_of(deployment_id, day, cutoff):
                    totals["open_exposures"] += 1
                    totals["overdue"] += row["overdue"]
                    totals["exploited_open"] += row["exploited"]
                    totals["risk"] += self._weight(row, criticality, day)
            found = self._summaries[(day, cutoff)] = {"day": day, **totals}
        return dict(found)

    def list_exposures(self, team_id: str | None = None, deployment_id: str | None = None,  # pylint: disable=too-many-arguments
                       ecosystem: str | None = None, limit: int = 100,
                       after: tuple[str, str] | None = None, as_of: int | None = None,
                       known: int | None = None) -> dict:
        """-> {"exposures": [...], "has_more": bool}: open exposures in (deployment_id,
        advisory_id) order, now or at the end of day `as_of` (as known now, or at the end of
        day `known`), only `team_id`'s deployments, `deployment_id`'s and packages in
        `ecosystem` when given, starting after the pair `after`. 404 `not_found` for an
        unknown deployment or another team's, then 422 for an `as_of` or `known` out of
        range."""
        if deployment_id is not None and (
                not self.has_deployment(deployment_id)
                or (team_id is not None and self.team_of(deployment_id) != team_id)):
            raise DomainError(404, "not_found", f"no deployment {deployment_id}")
        day, cutoff = self._read(as_of, known)
        self._fresh()
        after = None if after is None else tuple(after)
        if deployment_id is not None:
            ids = [deployment_id]
        elif team_id is not None:
            ids = self._team_deployments[team_id]
        else:
            ids = sorted(self.deployments)
        start = 0 if after is None else bisect.bisect_left(ids, after[0])
        page: list[dict] = []
        for listed in ids[start:]:
            for row in self._rows_of(listed, day, cutoff):
                if (after is None or (listed, row["advisory_id"]) > after) and \
                        (ecosystem is None or row["ecosystem"] == ecosystem):
                    page.append(dict(row, via=list(row["via"])))
                    if len(page) > limit:
                        return {"exposures": page[:limit], "has_more": True}
        return {"exposures": page, "has_more": False}

    # ---- internals --------------------------------------------------------------------

    def _read(self, as_of: int | None, known: int | None) -> tuple[int, int | None]:
        """(day read, cutoff) of a read: now, or the end of day `as_of`, as known now or at
        the end of day `known` (F3: `as_of` or `known` equal to the highest day is now).
        422 when either is out of range or `known` comes without `as_of`."""
        if as_of is None:
            if known is not None:
                raise DomainError(422, "validation_failed", "known needs as_of")
            return self._highest, None
        if not self.history_floor <= as_of <= self._highest:
            raise DomainError(422, "validation_failed",
                              f"as_of must be {self.history_floor} to {self._highest}")
        if known is None:
            return as_of, None
        if not max(as_of, self.known_floor) <= known <= self._highest:
            raise DomainError(422, "validation_failed",
                              f"known must be {max(as_of, self.known_floor)} to "
                              f"{self._highest}")
        return as_of, self.cutoff(known)

    def _fresh(self) -> None:
        """Drop the cached rows and summaries once a request changed anything."""
        if self._cached_at != self._version:
            self._rows.clear()
            self._summaries.clear()
            self._cached_at = self._version

    def _rows_of(self, deployment_id: str, day: int, cutoff: int | None) -> list[dict]:
        """The rows of a deployment's exposures open at the end of `day`, by advisory id,
        as known before request `cutoff` (None: now). Cached until the next change, for the
        latest few days read only: a read of every past day must not keep them all."""
        group = self._rows.get((day, cutoff))
        if group is None:
            group = self._rows[(day, cutoff)] = {}
            while len(self._rows) > READ_CACHE:
                self._rows.popitem(last=False)
        else:
            self._rows.move_to_end((day, cutoff))
        found = group.get(deployment_id)
        if found is None:
            timeline = self._timeline(deployment_id, day, cutoff)
            found = group[deployment_id] = sorted(
                (self._row(record, day, cutoff) for record in
                 (timeline.records if timeline is not None else ()) if record.open_at(day)),
                key=lambda row: row["advisory_id"])
        return found

    def _timeline(self, deployment_id: str, day: int, cutoff: int | None) -> Timeline | None:
        """The deployment's timeline, or, when a scan accepted from request `cutoff` on is
        dated at most `day`, the timeline worked out without the requests from `cutoff` on.
        Only a late scan can change a day already ended; every other later request is dated
        after it."""
        current = self.timelines.get(deployment_id)
        if cutoff is None:
            return current
        deployment = self.deployments[deployment_id]
        if not any(seq >= cutoff and scan_day <= day for scan_day, seq, _ in deployment.scans):
            return current
        found = self._cutoff_timelines.get((deployment_id, cutoff))   # never goes stale:
        if found is None:                                  # later requests number higher
            if len(self._cutoff_timelines) >= CUTOFF_CACHE:
                self._cutoff_timelines.clear()
            found = self._cutoff_timelines[(deployment_id, cutoff)] = rebuild(
                deployment, self.catalog, self.requires, cutoff)
        return found

    def _row(self, record: Exposure, day: int, cutoff: int | None) -> dict:
        """An exposure as the API shows it at the end of `day`, as known before `cutoff`."""
        advisory = self.catalog.advisories[record.advisory_id]
        version, via = record.seen_at(day)
        due = fix_by(record.opened_day, advisory.severity_on(day))
        exploited_day = advisory.exploited_known(cutoff)
        until = self.accepted_until(record.deployment_id, record.advisory_id, day, cutoff)
        return {"deployment_id": record.deployment_id, "advisory_id": record.advisory_id,
                "ecosystem": record.ecosystem, "package": record.package, "version": version,
                "via": list(via), "opened_day": record.opened_day, "fix_by": due,
                "exploited": exploited_day is not None and exploited_day <= day,
                "overdue": day > due and until is None, "accepted_until": until}

    def _weight(self, row: dict, criticality: int, day: int) -> int:
        """A row's weight on `day` (§11 with stage 4: accepted is 0, severity of `day`)."""
        if row["accepted_until"] is not None:
            return 0
        severity = self.catalog.advisories[row["advisory_id"]].severity_on(day)
        return (criticality * severity * (EXPLOITED_FACTOR if row["exploited"] else 1)
                * (OVERDUE_FACTOR if row["overdue"] else 1))

    def _advisory_moment(self, advisory: Advisory, at: tuple[int, int]) -> None:
        """An advisory changed at moment `at`: every deployment running its package now
        is brought up to that moment (it is later than all of theirs)."""
        for deployment_id in sorted(self.runners.get(advisory.key, ())):
            self.timelines[deployment_id].apply(at, self.catalog, self.requires,
                                                advisory_id=advisory.advisory_id)

    def _deployment(self, deployment_id: str) -> Deployment:
        found = self.deployments.get(deployment_id)
        if found is None:
            raise DomainError(404, "not_found", f"no deployment {deployment_id}")
        return found

    def _advisory(self, advisory_id: str) -> Advisory:
        found = self.catalog.advisories.get(advisory_id)
        if found is None:
            raise DomainError(404, "not_found", f"no advisory {advisory_id}")
        return found


def _require_coverage(ecosystem: str, ranges: list[dict], severity: int) -> None:
    if ecosystem not in ECOSYSTEMS or not 1 <= len(ranges) <= 10 \
            or not all(is_range(ecosystem, r) for r in ranges) or not 0 <= severity <= 100:
        raise DomainError(422, "validation_failed", "not a valid advisory")


def _require_not_withdrawn(advisory: Advisory) -> None:
    if advisory.withdrawn is not None:
        raise DomainError(409, "withdrawn",
                          f"advisory {advisory.advisory_id} was withdrawn on day "
                          f"{advisory.withdrawn_day}")


def _require_version(ecosystem: str, version: str) -> None:
    if not is_version(ecosystem, version):
        raise DomainError(422, "validation_failed", f"not a {ecosystem} version: {version!r}")


def _require_requirements(ecosystem: str, package: str, requires: list) -> None:
    """A release's `requires`: at most 10 {"package", "range"}, other packages, each once."""
    names = [r.get("package") if isinstance(r, dict) else None for r in requires] \
        if isinstance(requires, list) else None
    if names is None or len(requires) > MOST_REQUIRES or package in names \
            or len(set(names)) != len(names) \
            or not all(isinstance(r, dict) and set(r) == {"package", "range"}
                       and isinstance(r["package"], str) and is_range(ecosystem, r["range"])
                       for r in requires):
        raise DomainError(422, "validation_failed", "not a valid requires")


def _copy_plan(plan: dict) -> dict:
    return {**plan, "upgrades": [dict(u) for u in plan["upgrades"]]}
