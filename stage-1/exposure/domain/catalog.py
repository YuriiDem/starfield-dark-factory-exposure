"""What the feed has published: releases and advisories, and which advisories cover which
released versions."""
from __future__ import annotations

import bisect
from dataclasses import dataclass

from .versions import Version, inside, parse


@dataclass
class Advisory:  # pylint: disable=too-many-instance-attributes
    """A published advisory (spec §7)."""
    advisory_id: str
    package: str
    ranges: list[dict]
    severity: int
    likelihood: int
    published_day: int
    exploited_day: int | None = None

    def record(self) -> dict:
        """The advisory as the API shows it."""
        return {"advisory_id": self.advisory_id, "package": self.package,
                "ranges": [dict(r) for r in self.ranges], "severity": self.severity,
                "likelihood": self.likelihood, "published_day": self.published_day,
                "exploited_day": self.exploited_day}


@dataclass(frozen=True)
class Target:
    """A released version of a package and the advisories whose ranges contain it."""
    key: Version
    version: str
    covered_by: frozenset[str]


class Catalog:
    """Releases and advisories, indexed by package."""

    def __init__(self) -> None:
        self.releases: dict[str, dict[str, int]] = {}       # package -> version -> day
        self.advisories: dict[str, Advisory] = {}
        self._by_package: dict[str, list[Advisory]] = {}
        self._targets: dict[str, list[Target]] = {}         # cache, oldest first

    # ---- releases ---------------------------------------------------------------------

    def is_released(self, package: str, version: str) -> bool:
        """Whether this package and version have been released."""
        return version in self.releases.get(package, {})

    def add_release(self, package: str, version: str, day: int) -> None:
        """Record a release (the caller checked it is new)."""
        self.releases.setdefault(package, {})[version] = day
        self._targets.pop(package, None)

    def newer_targets(self, package: str, version: str) -> list[Target]:
        """The released versions of `package` newer than `version`, oldest first."""
        table = self._table(package)
        start = bisect.bisect_right([t.key for t in table], parse(version))
        return table[start:]

    # ---- advisories -------------------------------------------------------------------

    def add_advisory(self, advisory: Advisory) -> None:
        """Record an advisory (the caller checked its id is new)."""
        self.advisories[advisory.advisory_id] = advisory
        self._by_package.setdefault(advisory.package, []).append(advisory)
        self._targets.pop(advisory.package, None)

    def advisories_of(self, package: str) -> list[Advisory]:
        """The advisories of `package`, in publication order."""
        return self._by_package.get(package, [])

    def covering(self, package: str, version: str) -> frozenset[str]:
        """The ids of the advisories of `package` whose ranges contain `version`."""
        if self.is_released(package, version):
            table = self._table(package)
            at = bisect.bisect_left([t.key for t in table], parse(version))
            return table[at].covered_by
        return frozenset(a.advisory_id for a in self.advisories_of(package)
                         if inside(version, a.ranges))

    def _table(self, package: str) -> list[Target]:
        table = self._targets.get(package)
        if table is None:
            advisories = self.advisories_of(package)
            table = sorted(
                (Target(parse(v), v, frozenset(a.advisory_id for a in advisories
                                               if inside(v, a.ranges)))
                 for v in self.releases.get(package, {})), key=lambda t: t.key)
            self._targets[package] = table
        return table
