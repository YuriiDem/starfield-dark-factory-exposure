"""What reads of past days keep between requests (stage 3 Reading the past, stage 4).

Reads of now are kept per deployment and dropped for the deployments a request touches (a
scan, a change, an acceptance, an advisory's change or flag for those running its package),
and all of them when the highest day moves on.

A day the highest day has moved past changes only through a late scan (its deployment, from
the scan's day on) or an exploit flag found late (its advisory's exposures, from `since` on):
every other request is dated at or after the highest day. So the rows and the summary totals
of past days are kept across requests and dropped only for what those two change. A read as
known at an earlier time (a cutoff) never changes at all.

`totals_over` works out a deployment's summary totals for a span of days in one pass over its
exposures: the fleet keeps them for every past day, so a summary of any day only adds them up.
"""
from __future__ import annotations

from collections import OrderedDict

from .risk import EXPLOITED_FACTOR, OVERDUE_FACTOR, fix_by
from .timeline import Timeline

Totals = tuple[int, int, int, int]          # open exposures, overdue, exploited open, risk
NOTHING: Totals = (0, 0, 0, 0)
ROW_GROUPS = 16                             # (day, cutoff) groups of rows kept
KNOWN_SUMMARIES = 512                       # summaries as known at a cutoff kept


class ReadCache:  # pylint: disable=too-few-public-methods
    """Rows and totals of days read, and what drops them."""

    def __init__(self) -> None:
        self.now_day = -1                   # the highest day the "now" entries are of
        self.now_rows: dict[str, list[dict]] = {}
        self.now_totals: dict[str, Totals] = {}
        self.now_summary: dict | None = None
        self.exposed: dict[str, set[str]] | None = None      # advisory -> deployments ever
        self.past_rows: OrderedDict[tuple, dict[str, list[dict]]] = OrderedDict()
        self.totals: dict[str, dict[int, Totals]] = {}       # deployment -> day -> totals
        self.known: OrderedDict[tuple, dict] = OrderedDict()  # (day, cutoff) -> summary

    def rows_group(self, day: int, cutoff: int | None) -> dict[str, list[dict]]:
        """The kept rows of a past day (or a cutoff), by deployment, made on first use."""
        key = (day, cutoff)
        group = self.past_rows.get(key)
        if group is None:
            group = self.past_rows[key] = {}
            while len(self.past_rows) > ROW_GROUPS:
                self.past_rows.popitem(last=False)
        else:
            self.past_rows.move_to_end(key)
        return group

    def keep_known(self, key: tuple, summary: dict) -> None:
        """Keep a summary as known at a cutoff (it never changes)."""
        self.known[key] = summary
        while len(self.known) > KNOWN_SUMMARIES:
            self.known.popitem(last=False)

    def forget(self, deployment_ids, from_day: int) -> None:
        """Drop what the current view says of `deployment_ids` (None: every deployment) on
        `from_day` and later."""
        for (day, cutoff), group in self.past_rows.items():
            if cutoff is None and day >= from_day:
                if deployment_ids is None:
                    group.clear()
                else:
                    for deployment_id in deployment_ids:
                        group.pop(deployment_id, None)
        for deployment_id in (self.totals if deployment_ids is None else deployment_ids):
            days = self.totals.get(deployment_id)
            if days:
                for day in [d for d in days if d >= from_day]:
                    del days[day]


def totals_over(fleet, timeline: Timeline | None, deployment_id: str, start: int,  # pylint: disable=too-many-arguments,too-many-locals,too-many-positional-arguments
                end: int, cutoff: int | None = None) -> dict[int, Totals]:
    """A deployment's summary totals on each day from `start` to `end` (excluded), as known
    before request `cutoff` (None: now), from the exposures of `timeline`."""
    counts = {day: [0, 0, 0, 0] for day in range(start, end)}
    deployment = fleet.deployments[deployment_id]
    criticality = {day: deployment.criticality_on(day) for day in range(start, end)}
    for record in (timeline.records if timeline is not None else ()):
        first = max(start, record.opened_day)
        last = end if record.closed_day is None else min(end, record.closed_day)
        if first >= last:
            continue
        advisory = fleet.catalog.advisories[record.advisory_id]
        exploited_day = advisory.exploited_known(cutoff)
        exploited_from = last if exploited_day is None else exploited_day
        accepted = (record.deployment_id, record.advisory_id) in fleet.acceptances
        changes = [(d, s) for d, _, _, s in advisory.revisions[1:]]   # later severities
        severity = advisory.severity_on(first)
        position = sum(1 for d, _ in changes if d <= first)
        due = fix_by(record.opened_day, severity)
        for day in range(first, last):
            while position < len(changes) and changes[position][0] <= day:
                severity = changes[position][1]
                due = fix_by(record.opened_day, severity)
                position += 1
            exploited = day >= exploited_from
            until = fleet.accepted_until(record.deployment_id, record.advisory_id, day,
                                         cutoff) if accepted else None
            overdue = day > due and until is None
            found = counts[day]
            found[0] += 1
            found[1] += overdue
            found[2] += exploited
            if until is None:
                found[3] += (criticality[day] * severity
                             * (EXPLOITED_FACTOR if exploited else 1)
                             * (OVERDUE_FACTOR if overdue else 1))
    return {day: tuple(found) for day, found in counts.items()}


def totals_of_open(fleet, deployment_id: str, held: dict[str, int], day: int,
                   cutoff: int | None) -> Totals:
    """A deployment's summary totals on `day` from its open exposures there (advisory id ->
    opened day), as known before request `cutoff`."""
    found = [0, 0, 0, 0]
    criticality = fleet.deployments[deployment_id].criticality_on(day)
    for advisory_id, opened_day in held.items():
        advisory = fleet.catalog.advisories[advisory_id]
        severity = advisory.severity_on(day)
        due = fix_by(opened_day, severity)
        exploited_day = advisory.exploited_known(cutoff)
        exploited = exploited_day is not None and exploited_day <= day
        until = fleet.accepted_until(deployment_id, advisory_id, day, cutoff)
        overdue = day > due and until is None
        found[0] += 1
        found[1] += overdue
        found[2] += exploited
        if until is None:
            found[3] += (criticality * severity * (EXPLOITED_FACTOR if exploited else 1)
                         * (OVERDUE_FACTOR if overdue else 1))
    return tuple(found)


def add(totals: list[int], more: Totals, sign: int = 1) -> None:
    """Add (or with `sign` -1, take away) one deployment's totals."""
    for index, value in enumerate(more):
        totals[index] += sign * value


def summary_of(day: int, totals: list[int]) -> dict:
    """The summary record of `day` with these totals."""
    return {"day": day, "open_exposures": totals[0], "overdue": totals[1],
            "exploited_open": totals[2], "risk": totals[3]}
