"""What the feed has published: releases, yanks and advisories, and which advisories cover
which versions. A package is its ecosystem and its name together: `Package`.

Releases are kept by order key, so a version written another way finds the same release
(stage-2 spec, Versions); each keeps the text it was released as.

Per package, `index` holds the releases a plan may move to (released, not yanked) in version
order and, for each advisory, the spans of those positions its ranges cover. It is built on
first use and dropped when the package gets a release, a yank or an advisory."""
from __future__ import annotations

import bisect
from dataclasses import dataclass, field

from .versions import inside, order_key

Package = tuple[str, str]                       # (ecosystem, package name)


@dataclass
class Advisory:  # pylint: disable=too-many-instance-attributes
    """A published advisory (stage-1 spec §7)."""
    advisory_id: str
    ecosystem: str
    package: str
    ranges: list[dict]
    severity: int
    likelihood: int
    published_day: int
    exploited_day: int | None = None

    @property
    def key(self) -> Package:
        """The advisory's package."""
        return self.ecosystem, self.package

    def record(self) -> dict:
        """The advisory as the API shows it."""
        return {"advisory_id": self.advisory_id, "ecosystem": self.ecosystem,
                "package": self.package, "ranges": [dict(r) for r in self.ranges],
                "severity": self.severity, "likelihood": self.likelihood,
                "published_day": self.published_day, "exploited_day": self.exploited_day}


@dataclass
class Release:
    """A release, as it was released, with what it requires: [{"package", "range"}], each a
    package of its ecosystem."""
    version: str
    day: int
    requires: list[dict] = field(default_factory=list)
    yanked_day: int | None = None


@dataclass
class PackageIndex:
    """A package's targets (released, not yanked) in version order, oldest at position 0,
    and per advisory the disjoint, sorted spans [low, high) of target positions inside its
    ranges."""
    keys: list[tuple]
    versions: list[str]
    spans: dict[str, list[tuple[int, int]]]

    def newer_than(self, ecosystem: str, version: str) -> int:
        """The position of the oldest target newer than `version` (len when none is)."""
        return bisect.bisect_right(self.keys, order_key(ecosystem, version))


class Catalog:
    """Releases, yanks and advisories, indexed by package."""

    def __init__(self) -> None:
        self.releases: dict[Package, dict[tuple, Release]] = {}   # by order key
        self.advisories: dict[str, Advisory] = {}
        self.yanks: list[dict] = []                               # every yank, in order
        self._by_package: dict[Package, list[Advisory]] = {}
        self._indexes: dict[Package, PackageIndex] = {}
        self._covering: dict[Package, dict[tuple, frozenset[str]]] = {}   # memo
        self._requires: dict[tuple[Package, str], list[dict]] = {}        # memo by text
        self._ranges_on: dict[Package, set[tuple]] = {}   # required -> (introduced, fixed)

    # ---- releases and yanks -----------------------------------------------------------

    def release_of(self, package: Package, version: str) -> Release | None:
        """The release that is the same version as `version`, if any."""
        return self.releases.get(package, {}).get(order_key(package[0], version))

    def ranges_on(self, package: Package) -> list[tuple]:
        """Every range (introduced, fixed) any release requires `package` in, sorted."""
        return sorted(self._ranges_on.get(package, ()), key=repr)

    def is_released(self, package: Package, version: str) -> bool:
        """Whether the same version of this package has been released."""
        return self.release_of(package, version) is not None

    def requires(self, package: Package, version: str) -> list[dict]:
        """What the release that is the same version as `version` requires ([] when it is
        not released)."""
        key = (package, version)
        found = self._requires.get(key)
        if found is None:
            release = self.release_of(package, version)
            found = self._requires[key] = release.requires if release is not None else []
        return found

    def add_release(self, package: Package, version: str, day: int,
                    requires: list[dict] | None = None) -> None:
        """Record a release (the caller checked it is new and `requires` valid)."""
        self._requires = {k: v for k, v in self._requires.items() if k[0] != package}
        for wanted in requires or ():
            self._ranges_on.setdefault((package[0], wanted["package"]), set()).add(
                (wanted["range"]["introduced"], wanted["range"]["fixed"]))
        self.releases.setdefault(package, {})[order_key(package[0], version)] = Release(
            version, day, [{"package": r["package"], "range": dict(r["range"])}
                           for r in requires or ()])
        self._indexes.pop(package, None)

    def yank(self, package: Package, version: str, day: int) -> Release:
        """Yank the release that is the same version (the caller checked it is released and
        not yanked). Returns it."""
        release = self.release_of(package, version)
        release.yanked_day = day
        self.yanks.append({"ecosystem": package[0], "package": package[1],
                           "version": release.version, "day": day})
        self._indexes.pop(package, None)
        return release

    # ---- advisories -------------------------------------------------------------------

    def add_advisory(self, advisory: Advisory) -> None:
        """Record an advisory (the caller checked its id is new)."""
        self.advisories[advisory.advisory_id] = advisory
        self._by_package.setdefault(advisory.key, []).append(advisory)
        self._indexes.pop(advisory.key, None)
        self._covering.pop(advisory.key, None)

    def advisories_of(self, package: Package) -> list[Advisory]:
        """The advisories of `package`, in publication order."""
        return self._by_package.get(package, [])

    def covering(self, package: Package, version: str) -> frozenset[str]:
        """The ids of the advisories of `package` whose ranges contain `version`."""
        memo = self._covering.setdefault(package, {})
        key = order_key(package[0], version)
        found = memo.get(key)
        if found is None:
            found = memo[key] = frozenset(
                a.advisory_id for a in self.advisories_of(package)
                if inside(package[0], version, a.ranges))
        return found

    # ---- the index --------------------------------------------------------------------

    def index(self, package: Package) -> PackageIndex:
        """The package's targets and advisory spans (see the module docstring)."""
        found = self._indexes.get(package)
        if found is None:
            targets = sorted((k, r.version) for k, r in self.releases.get(package, {}).items()
                             if r.yanked_day is None)
            keys = [k for k, _ in targets]
            found = PackageIndex(keys, [v for _, v in targets],
                                 {a.advisory_id: _spans(package[0], keys, a.ranges)
                                  for a in self.advisories_of(package)})
            self._indexes[package] = found
        return found


def _spans(ecosystem: str, keys: list[tuple], ranges: list[dict]) -> list[tuple[int, int]]:
    """The target positions inside `ranges`, as disjoint sorted spans [low, high)."""
    pieces = []
    for r in ranges:
        low = 0 if r["introduced"] is None else \
            bisect.bisect_left(keys, order_key(ecosystem, r["introduced"]))
        high = len(keys) if r["fixed"] is None else \
            bisect.bisect_left(keys, order_key(ecosystem, r["fixed"]))
        if low < high:
            pieces.append((low, high))
    merged: list[tuple[int, int]] = []
    for low, high in sorted(pieces):
        if merged and low <= merged[-1][1]:
            merged[-1] = (merged[-1][0], max(merged[-1][1], high))
        else:
            merged.append((low, high))
    return merged
