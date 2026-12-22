"""One deployment's exposures over time (stage-4 spec, Exposures over time).

Requests take effect at moments (day, seq): by day, and by the order the service accepted
them within a day. A deployment runs, at a moment, what its last scan up to that moment
reported; an advisory covers, at a moment, the ranges of its last revision up to then, and
nothing before its publication or after its withdrawal. An exposure runs from the moment the
deployment runs a covered version until the moment that stops; it then closes, and holding
again later is a new exposure.

`Timeline.apply` brings the exposures up to a new latest moment (a scan, or a change of one
advisory). `rebuild` works them out from the first scan on, which a late scan needs, and
which reads of what was known at an earlier time need with the later requests left out.
"""
from __future__ import annotations

from typing import Callable

from . import graph
from .catalog import Catalog, Moment, Package
from .deployments import Deployment
from .exposures import Exposure
from .risk import fix_by

Requires = Callable[[Package, str], list[dict]]


class Timeline:
    """Every exposure a deployment ever had, in opening order, and those open now."""

    def __init__(self, deployment_id: str):
        self.deployment_id = deployment_id
        self.records: list[Exposure] = []
        self.held: dict[str, Exposure] = {}            # advisory id -> open now
        self.running: dict[Package, str] | None = None  # None before the first scan
        self.via: dict[Package, list[str]] = {}
        self.last: Moment = (-1, -1)

    def apply(self, at: Moment, catalog: Catalog, requires: Requires,  # pylint: disable=too-many-arguments,too-many-positional-arguments
              running: dict[Package, str] | None = None, advisory_id: str | None = None,
              via: dict[Package, list[str]] | None = None) -> None:
        """Bring the exposures up to moment `at` (later than every moment applied): a scan
        reporting `running` (its top-level packages `via`, when known), or a change of the
        advisory `advisory_id`."""
        day = at[0]
        if running is not None:
            before = self.running or {}
            self.running = running
            self.via = graph.via(running, requires) if via is None else via
            # Only packages whose version changed can open or close an exposure: the others'
            # advisories are as they were at the last moment (each change of one is a moment
            # of its own). Those exposures still take the new via.
            moved = {key for key in set(running) | set(before)
                     if running.get(key) != before.get(key)}
            check = {a.advisory_id for key in moved for a in catalog.advisories_of(key)}
            check |= {a for a, record in self.held.items() if record.key in moved}
            for advisory_id_held, record in self.held.items():
                if advisory_id_held not in check:
                    _note(record, day, record.version, list(self.via.get(record.key, [])))
        elif self.running is None:                 # nothing runs before the first scan
            return
        else:
            check = {advisory_id}
        self.last = at
        for changed in sorted(check):
            advisory = catalog.advisories[changed]
            key = advisory.key
            version = self.running.get(key)
            then = None if version is None else advisory.covers_at(at, version)
            record = self.held.get(changed)
            if then is None or not then[0]:
                if record is not None:
                    record.closed_day = day
                    del self.held[changed]
                continue
            via = list(self.via.get(key, []))
            if record is None:
                record = Exposure(self.deployment_id, changed, key[0], key[1], version, day,
                                  fix_by(day, then[1]), via=via)
                record.history = []
                self.held[changed] = record
                self.records.append(record)
            _note(record, day, version, via)


def _note(record: Exposure, day: int, version: str, via: list[str]) -> None:
    """The version and via an exposure has at the end of `day`, as of the latest moment."""
    change = [day, version, via]
    if record.history and record.history[-1][0] == day:
        record.history.pop()
    if not record.history or record.history[-1][1:] != change[1:]:
        record.history.append(change)
    record.version, record.via = record.history[-1][1], list(record.history[-1][2])


def rebuild(deployment: Deployment, catalog: Catalog, requires: Requires,
            scans_before: int | None = None) -> Timeline:
    """A deployment's exposures worked out from its first scan, moment by moment, with each
    advisory of a package it ever ran as it was at each moment. With `scans_before`, only the
    scans accepted before request number `scans_before` count (every advisory change does:
    the ones after it are dated after every day that such a read asks about)."""
    moments: list[tuple[int, int, dict | None, str | None]] = [
        (day, seq, packages, None) for day, seq, packages in deployment.scans
        if scans_before is None or seq < scans_before]
    for key in sorted(deployment.ever_ran):
        for advisory in catalog.advisories_of(key):
            moments += [(day, seq, None, advisory.advisory_id)
                        for day, seq, _, _ in advisory.revisions]
            if advisory.withdrawn is not None:
                moments.append((*advisory.withdrawn, None, advisory.advisory_id))
    timeline = Timeline(deployment.deployment_id)
    for day, seq, packages, advisory_id in sorted(moments, key=lambda m: m[:2]):
        via = None if packages is None else deployment.via_of((day, seq), packages, requires)
        timeline.apply((day, seq), catalog, requires, packages, advisory_id, via)
    return timeline
