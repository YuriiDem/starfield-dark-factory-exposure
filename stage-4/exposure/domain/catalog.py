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


Moment = tuple[int, int]                        # (day, seq): when a request took effect


@dataclass
class Advisory:  # pylint: disable=too-many-instance-attributes
    """A published advisory (stage-1 spec §7; stage 4: amended, withdrawn, flagged late).

    `revisions` is [(day, seq, ranges, severity)] in moment order, the publication first;
    `ranges` and `severity` are the latest. `withdrawn` is the moment of its withdrawal.
    `flag_seq` is the sequence number of the exploit flag, for reads of what was known."""
    advisory_id: str
    ecosystem: str
    package: str
    ranges: list[dict]
    severity: int
    likelihood: int
    published_day: int
    exploited_day: int | None = None
    revisions: list[tuple] = field(default_factory=list)
    amended_day: int | None = None
    withdrawn: Moment | None = None
    flag_seq: int | None = None
    _covers: dict = field(default_factory=dict, repr=False, compare=False)  # memo
    @property
    def key(self) -> Package:
        """The advisory's package."""
        return self.ecosystem, self.package

    @property
    def withdrawn_day(self) -> int | None:
        """The day of the withdrawal, or None."""
        return None if self.withdrawn is None else self.withdrawn[0]

    def revise(self, day: int, seq: int, ranges: list[dict], severity: int) -> None:
        """New ranges and severity from moment (day, seq) on (the publication first)."""
        self.ranges, self.severity = [dict(r) for r in ranges], severity
        self.revisions.append((day, seq, self.ranges, severity))

    def covering_at(self, at: Moment) -> tuple[list[dict], int] | None:
        """(ranges, severity) at moment `at`, or None before publication or once withdrawn."""
        if self.withdrawn is not None and self.withdrawn <= at:
            return None
        found = None
        for day, seq, ranges, severity in self.revisions:
            if (day, seq) > at:
                break
            found = (ranges, severity)
        return found

    def covers_at(self, at: Moment, version: str) -> tuple[bool, int] | None:
        """(whether its ranges at moment `at` contain `version`, its severity then), or None
        before publication or once withdrawn. Remembered per revision and version."""
        if self.withdrawn is not None and self.withdrawn <= at:
            return None
        index = -1
        for position, (day, seq, _, _) in enumerate(self.revisions):
            if (day, seq) > at:
                break
            index = position
        if index < 0:
            return None
        key = (index, version)
        found = self._covers.get(key)
        if found is None:
            found = self._covers[key] = inside(self.ecosystem, version,
                                               self.revisions[index][2])
        return found, self.revisions[index][3]

    def severity_on(self, day: int) -> int:
        """The severity at the end of `day` (the publication's before it)."""
        found = self.revisions[0][3]
        for revision_day, _, _, severity in self.revisions:
            if revision_day > day:
                break
            found = severity
        return found

    def exploited_known(self, cutoff: int | None) -> int | None:
        """`exploited_day` as known before the request numbered `cutoff` (None: now)."""
        if cutoff is None or (self.flag_seq is not None and self.flag_seq < cutoff):
            return self.exploited_day
        return None

    def record(self) -> dict:
        """The advisory as the API shows it."""
        return {"advisory_id": self.advisory_id, "ecosystem": self.ecosystem,
                "package": self.package, "ranges": [dict(r) for r in self.ranges],
                "severity": self.severity, "likelihood": self.likelihood,
                "published_day": self.published_day, "exploited_day": self.exploited_day,
                "amended_day": self.amended_day, "withdrawn_day": self.withdrawn_day}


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
        self.changed(advisory.key)

    def changed(self, package: Package) -> None:
        """Forget what was worked out for a package whose advisories changed."""
        self._indexes.pop(package, None)
        self._covering.pop(package, None)

    def advisories_of(self, package: Package) -> list[Advisory]:
        """The advisories of `package`, in publication order."""
        return self._by_package.get(package, [])

    def covering(self, package: Package, version: str) -> frozenset[str]:
        """The ids of the advisories of `package` whose ranges contain `version` now
        (withdrawn advisories cover nothing)."""
        memo = self._covering.setdefault(package, {})
        key = order_key(package[0], version)
        found = memo.get(key)
        if found is None:
            found = memo[key] = frozenset(
                a.advisory_id for a in self.advisories_of(package)
                if a.withdrawn is None and inside(package[0], version, a.ranges))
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
                                  for a in self.advisories_of(package)
                                  if a.withdrawn is None})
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
