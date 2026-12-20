"""What the feed has published: releases and advisories, and which advisories cover which
versions.

Per package, `index` holds the releases in version order and, for each advisory, the spans
of release positions its ranges cover. It is built on first use and dropped when the package
gets a new release or advisory, so its cost is paid once per change, not once per query."""
from __future__ import annotations

import bisect
from dataclasses import dataclass, field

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


@dataclass
class PackageIndex:
    """A package's releases in version order (oldest at position 0) and, per advisory, the
    disjoint, sorted spans [low, high) of release positions inside its ranges."""
    keys: list[Version]
    versions: list[str]
    spans: dict[str, list[tuple[int, int]]]
    covering: dict[str, frozenset[str]] = field(default_factory=dict)   # memo per version

    def newer_than(self, version: str) -> int:
        """The position of the oldest release newer than `version` (len when none is)."""
        return bisect.bisect_right(self.keys, parse(version))


class Catalog:
    """Releases and advisories, indexed by package."""

    def __init__(self) -> None:
        self.releases: dict[str, dict[str, int]] = {}       # package -> version -> day
        self.advisories: dict[str, Advisory] = {}
        self._by_package: dict[str, list[Advisory]] = {}
        self._indexes: dict[str, PackageIndex] = {}

    # ---- releases ---------------------------------------------------------------------

    def is_released(self, package: str, version: str) -> bool:
        """Whether this package and version have been released."""
        return version in self.releases.get(package, {})

    def add_release(self, package: str, version: str, day: int) -> None:
        """Record a release (the caller checked it is new)."""
        self.releases.setdefault(package, {})[version] = day
        self._indexes.pop(package, None)

    # ---- advisories -------------------------------------------------------------------

    def add_advisory(self, advisory: Advisory) -> None:
        """Record an advisory (the caller checked its id is new)."""
        self.advisories[advisory.advisory_id] = advisory
        self._by_package.setdefault(advisory.package, []).append(advisory)
        self._indexes.pop(advisory.package, None)

    def advisories_of(self, package: str) -> list[Advisory]:
        """The advisories of `package`, in publication order."""
        return self._by_package.get(package, [])

    def covering(self, package: str, version: str) -> frozenset[str]:
        """The ids of the advisories of `package` whose ranges contain `version`."""
        memo = self.index(package).covering
        found = memo.get(version)
        if found is None:
            found = frozenset(a.advisory_id for a in self.advisories_of(package)
                              if inside(version, a.ranges))
            memo[version] = found
        return found

    # ---- the index --------------------------------------------------------------------

    def index(self, package: str) -> PackageIndex:
        """The package's release order and advisory spans (see the module docstring)."""
        found = self._indexes.get(package)
        if found is None:
            ordered = sorted(self.releases.get(package, {}), key=parse)
            keys = [parse(v) for v in ordered]
            found = PackageIndex(keys, ordered, {a.advisory_id: _spans(keys, a.ranges)
                                                 for a in self.advisories_of(package)})
            self._indexes[package] = found
        return found


def _spans(keys: list[Version], ranges: list[dict]) -> list[tuple[int, int]]:
    """The release positions inside `ranges`, as disjoint sorted spans [low, high)."""
    pieces = []
    for r in ranges:
        low = 0 if r["introduced"] is None else bisect.bisect_left(keys, parse(r["introduced"]))
        high = len(keys) if r["fixed"] is None else bisect.bisect_left(keys, parse(r["fixed"]))
        if low < high:
            pieces.append((low, high))
    merged: list[tuple[int, int]] = []
    for low, high in sorted(pieces):
        if merged and low <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], high))
        else:
            merged.append((low, high))
    return merged
