"""The fleet: the whole domain state of the service and every operation on it.

Contract with the HTTP layer (stage-1-plan.md and stage-2-plan.md, "Interface"):
- No I/O, no locking, no clocks, no randomness: the same calls give the same state, so the
  service can rebuild the fleet by replaying its journal of commands.
- Inputs arrive already validated for type, shape and regex by the caller; the fleet still
  guards every domain rule and raises `DomainError` before changing anything.
- Every mutator carries `day`, refuses a day below `highest_day` with 409 `stale_time`, and on
  success raises `highest_day` to `day` itself. Requests the fleet does not execute (new
  tokens) call `accept_day` once they succeed.
- A package is (ecosystem, name); versions compare in the ecosystem's order, and a version
  written another way is the same version (`versions.order_key`).
- Returned dicts are fresh JSON-able objects shaped as the spec's response bodies (without the
  outer `{"deployment": ...}` wrapper).
"""
from __future__ import annotations

import bisect
import itertools
from typing import Iterator

from . import state as state_document
from .catalog import Advisory, Catalog, Package
from .deployments import Deployment
from .errors import DomainError
from .exposures import Exposure, ExposureBook
from .planner import plan_upgrades
from .risk import EXPLOITED_FACTOR, fix_by
from .versions import ECOSYSTEMS, inside, is_range, is_version

__all__ = ["Fleet", "DomainError"]


class Fleet:  # pylint: disable=too-many-instance-attributes,too-many-public-methods
    """Teams, deployments, releases, yanks, advisories, scans, freezes, exposures and plans."""

    def __init__(self, team_ids: list[str], deployments: list[Deployment]):
        self.team_ids = list(team_ids)
        self.deployments = {d.deployment_id: d for d in deployments}
        self.catalog = Catalog()
        self.exposures = ExposureBook(self._base_of)
        self.runners: dict[Package, set[str]] = {}   # package -> deployments running it
        self.plans: dict[int, dict] = {}
        self.scans: list[dict] = []                  # every scan, in order
        self.changes: list[dict] = []                # every change, in order
        self.freezes: list[dict] = []                # every freeze, in order
        self.planner = plan_upgrades                 # tools swap in a reference policy
        self._highest = 0
        self._team_ids = set(team_ids)
        self._team_deployments: dict[str, list[str]] = {t: [] for t in team_ids}
        for deployment_id in sorted(self.deployments):     # a team's, in id order
            self._team_deployments[self.deployments[deployment_id].team_id].append(deployment_id)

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
    def from_state(cls, document: dict, *, version: int = 2) -> "Fleet":
        """The fleet `to_state` described (`version` 2), or the fleet a stage-1 service
        described (`version` 1: every package in `plain`). ValueError for a malformed
        document."""
        return state_document.load(cls, document, version)

    # ---- days -------------------------------------------------------------------------

    @property
    def highest_day(self) -> int:
        """The highest `day` accepted with a 200 or 201 (spec §3)."""
        return self._highest

    def accept_day(self, day: int) -> None:
        """Raise the highest accepted day to `day` (never lowers it)."""
        self._highest = max(self._highest, day)

    def check_day(self, day: int) -> None:
        """Raise 409 `stale_time` when `day` is below the highest accepted day."""
        if day < self._highest:
            raise DomainError(409, "stale_time",
                              f"day {day} is before day {self._highest}, already accepted")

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

    # ---- feed -------------------------------------------------------------------------

    def release(self, ecosystem: str, package: str, version: str, day: int) -> dict:
        """Publish a release. -> {"ecosystem", "package", "version", "day"}.
        409 `already_released` when the same version is released."""
        _require_version(ecosystem, version)
        self.check_day(day)
        if self.catalog.is_released((ecosystem, package), version):
            raise DomainError(409, "already_released",
                              f"{ecosystem} {package} {version} is released")
        self.catalog.add_release((ecosystem, package), version, day)
        self.accept_day(day)
        return {"ecosystem": ecosystem, "package": package, "version": version, "day": day}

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
        self.catalog.yank((ecosystem, package), version, day)
        self.accept_day(day)
        return dict(self.catalog.yanks[-1])

    def advise(self, advisory_id: str, ecosystem: str, package: str,  # pylint: disable=too-many-arguments,too-many-positional-arguments
               ranges: list[dict], severity: int, likelihood: int, day: int) -> dict:
        """Publish an advisory and open its exposures. -> the advisory record.
        409 `already_exists`."""
        if ecosystem not in ECOSYSTEMS or not 1 <= len(ranges) <= 10 \
                or not all(is_range(ecosystem, r) for r in ranges) \
                or not 0 <= severity <= 100 or not 0 <= likelihood <= 1000:
            raise DomainError(422, "validation_failed", "not a valid advisory")
        self.check_day(day)
        if self.has_advisory(advisory_id):
            raise DomainError(409, "already_exists", f"advisory {advisory_id} exists")
        advisory = Advisory(advisory_id, ecosystem, package, [dict(r) for r in ranges],
                            severity, likelihood, day)
        self.catalog.add_advisory(advisory)
        due = fix_by(day, severity)
        for deployment_id in sorted(self.runners.get(advisory.key, ())):   # only this one
            version = self.deployments[deployment_id].packages[advisory.key]
            if inside(ecosystem, version, advisory.ranges):
                self.exposures.open_one(Exposure(deployment_id, advisory_id, ecosystem,
                                                 package, version, day, due))
        self.accept_day(day)
        return advisory.record()

    def flag_exploited(self, advisory_id: str, day: int) -> dict:
        """Flag an advisory exploited on `day`. -> the advisory record.
        404 `not_found`, 409 `already_exploited`."""
        advisory = self._advisory(advisory_id)
        self.check_day(day)
        if advisory.exploited_day is not None:
            raise DomainError(409, "already_exploited",
                              f"advisory {advisory_id} was flagged on day "
                              f"{advisory.exploited_day}")
        advisory.exploited_day = day
        self.exposures.rebase(self.exposures.of_advisory(advisory_id))
        self.accept_day(day)
        return advisory.record()

    # ---- scanner, teams and ops -------------------------------------------------------

    def scan(self, deployment_id: str, day: int,
             packages: list[tuple[str, str, str]]) -> dict:
        """Replace what a deployment runs with `packages` [(ecosystem, package, version)],
        no package twice, and open/close its exposures. -> the deployment record.
        409 `unknown_release`."""
        deployment = self._deployment(deployment_id)
        running = {(e, p): v for e, p, v in packages}
        if len(running) != len(packages) or \
                not all(is_version(e, v) for e, _, v in packages):
            raise DomainError(422, "validation_failed", "not a valid scan")
        self.check_day(day)
        for key, version in running.items():
            if not self.catalog.is_released(key, version):
                raise DomainError(409, "unknown_release", f"{key[0]} {key[1]} {version} "
                                                          f"is not released")
        for key in deployment.packages:
            self.runners[key].discard(deployment_id)
        for key in running:
            self.runners.setdefault(key, set()).add(deployment_id)
        deployment.packages = running
        deployment.last_scan_day = day
        self._reconcile(deployment, day)
        self.scans.append({"deployment_id": deployment_id, "day": day,
                           "packages": [list(p) for p in packages]})
        self.accept_day(day)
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
        if criticality is not None:
            deployment.criticality = criticality
            self.exposures.rebase(list(self.exposures.of(deployment_id).values()))
        if windows is not None:
            deployment.windows = list(windows)
        self.changes.append({"deployment_id": deployment_id, "day": day,
                             "criticality": criticality,
                             "windows": None if windows is None else list(windows)})
        self.accept_day(day)
        return deployment.record()

    def freeze(self, deployment_id: str, from_day: int, until_day: int, day: int) -> dict:
        """Freeze a deployment from `from_day` to `until_day`, both included.
        -> {"deployment_id", "from", "until", "day"}."""
        deployment = self._deployment(deployment_id)
        if not day <= from_day <= until_day:
            raise DomainError(422, "validation_failed", "a freeze needs day <= from <= until")
        self.check_day(day)
        deployment.freezes.append((from_day, until_day))
        record = {"deployment_id": deployment_id, "from": from_day, "until": until_day,
                  "day": day}
        self.freezes.append(record)
        self.accept_day(day)
        return dict(record)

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
        upgrades = self.planner(self.catalog, deployments, self.exposures, day, slots)
        plan = {"day": day, "slots": slots, "upgrades": [u.record() for u in upgrades]}
        self.plans[day] = plan
        self.accept_day(day)
        return _copy_plan(plan)

    # ---- reads ------------------------------------------------------------------------

    def get_deployment(self, deployment_id: str) -> dict:
        """-> {"deployment_id", "team_id", "criticality", "windows", "packages",
        "last_scan_day"}."""
        return self._deployment(deployment_id).record()

    def get_advisory(self, advisory_id: str) -> dict:
        """-> the advisory record. 404 `not_found`."""
        return self._advisory(advisory_id).record()

    def summary(self) -> dict:
        """-> {"day", "open_exposures", "overdue", "exploited_open", "risk"} (spec §11)."""
        return {"day": self._highest, **self.exposures.ledger.totals(self._highest)}

    def list_exposures(self, team_id: str | None = None, deployment_id: str | None = None,  # pylint: disable=too-many-arguments
                       ecosystem: str | None = None, limit: int = 100,
                       after: tuple[str, str] | None = None) -> dict:
        """-> {"exposures": [...], "has_more": bool}: open exposures in (deployment_id,
        advisory_id) order, only `team_id`'s deployments, `deployment_id`'s and packages in
        `ecosystem` when given, starting after the pair `after`. 404 `not_found` for an
        unknown deployment or another team's."""
        if deployment_id is not None and (
                not self.has_deployment(deployment_id)
                or (team_id is not None and self.team_of(deployment_id) != team_id)):
            raise DomainError(404, "not_found", f"no deployment {deployment_id}")
        after = None if after is None else tuple(after)
        if deployment_id is not None:
            pairs = self._pairs_of([deployment_id], after)
        elif team_id is not None:
            pairs = self._pairs_of(self._team_deployments[team_id], after)
        else:
            order = self.exposures.ordered()
            start = 0 if after is None else bisect.bisect_right(order, after)
            pairs = itertools.islice(order, start, None)
        if ecosystem is not None:
            pairs = (p for p in pairs if self.exposures.get(*p).ecosystem == ecosystem)
        page = list(itertools.islice(pairs, limit + 1))
        return {"exposures": [self._exposure_row(self.exposures.get(*p)) for p in page[:limit]],
                "has_more": len(page) > limit}

    # ---- internals --------------------------------------------------------------------

    def _pairs_of(self, deployment_ids: list[str],
                  after: tuple[str, str] | None) -> Iterator[tuple[str, str]]:
        """The open (deployment, advisory) pairs of `deployment_ids` (sorted), after `after`.
        Costs the exposures of the deployments listed, not of the fleet."""
        start = 0 if after is None else bisect.bisect_left(deployment_ids, after[0])
        for deployment_id in deployment_ids[start:]:
            for advisory_id in sorted(self.exposures.of(deployment_id)):
                if after is None or (deployment_id, advisory_id) > after:
                    yield deployment_id, advisory_id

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

    def _reconcile(self, deployment: Deployment, day: int) -> None:
        """Open and close a deployment's exposures for what it runs now (spec §1 rule 2)."""
        holding = {}
        for key, version in deployment.packages.items():
            for advisory_id in sorted(self.catalog.covering(key, version)):
                holding[advisory_id] = (key, version)
        self.exposures.reconcile(
            deployment.deployment_id, holding, day,
            lambda advisory_id, opened: fix_by(
                opened, self.catalog.advisories[advisory_id].severity))

    def _base_of(self, exposure: Exposure) -> tuple[int, bool]:
        """(base weight, exploited) of an open exposure for the summary's ledger: criticality
        x severity x the exploitation factor, without the overdue factor."""
        advisory = self.catalog.advisories[exposure.advisory_id]
        exploited = advisory.exploited_day is not None
        return (self.deployments[exposure.deployment_id].criticality * advisory.severity
                * (EXPLOITED_FACTOR if exploited else 1)), exploited

    def _exposure_row(self, exposure: Exposure) -> dict:
        advisory = self.catalog.advisories[exposure.advisory_id]
        return {"deployment_id": exposure.deployment_id, "advisory_id": exposure.advisory_id,
                "ecosystem": exposure.ecosystem, "package": exposure.package,
                "version": exposure.version, "opened_day": exposure.opened_day,
                "fix_by": exposure.fix_by, "exploited": advisory.exploited_day is not None,
                "overdue": self._highest > exposure.fix_by}


def _require_version(ecosystem: str, version: str) -> None:
    if not is_version(ecosystem, version):
        raise DomainError(422, "validation_failed", f"not a {ecosystem} version: {version!r}")


def _copy_plan(plan: dict) -> dict:
    return {**plan, "upgrades": [dict(u) for u in plan["upgrades"]]}
