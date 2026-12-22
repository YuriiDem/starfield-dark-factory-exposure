"""The daily patch plan (stage-1 spec §1 rules 3 and 4, §10; stage-2 Plans, Yanked releases,
Freezes; stage-3 Plans).

Hard rules: only deployments in their windows and not frozen, only packages they run, only
released, not yanked versions newer than the running one, at most one upgrade per
(deployment, package), at most `slots` slots, and once a deployment's upgrades are carried
out together, every requirement of or on an upgraded package holds (rule 3). A slot is one
(package, version) for `wren`, `heron` and `crane`, shared by every deployment moving there;
each `plain` upgrade is a slot of its own. Rule 4: while slots remain, no set of upgrades of
one deployment that rule 3 allows to join the plan may close an open exposure.

Choice (`scoring` values each target):
1. Each (deployment, package) with open exposures proposes its best target. When that move
   alone breaks a requirement, the most valuable such pairs (`BUNDLE_SEARCHES` plus two per
   slot) look for the moves of other packages of the deployment it needs (`_mend`, which
   chases broken requirements as the simulator's search does, best moves first, bounded).
2. Proposals are taken most valuable per slot first: a shared slot is worth the summed
   scores of the single-move proposals for it, a bundle its own value per new slot. A
   proposal joins only if the deployment's upgrades stay consistent and the slots allow.
3. While slots remain, every open exposure that some allowed set of upgrades of its
   deployment would close gets such a set (`_mend`, exact up to `FILL_SEARCH` states per
   plan, far beyond what requirement chains of real releases need), so rule 4 holds.
4. Pairs not served join an open shared slot of their package, free, when that helps.
Scores are exact integers and ties are broken by ids and positions, so the same state always
gives the same plan (the service replays plans from its journal).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Callable, Iterable

from . import graph
from .catalog import Catalog, Package
from .deployments import Deployment
from .exposures import Exposure, ExposureBook
from .scoring import PairScore, Scorer

PROPOSAL_SEARCH = 16        # states a proposal's bundle search may visit (rule 4's is exact)
BUNDLE_SEARCHES = 32        # best pairs needing a bundle that get a search, beyond 2 x slots
MOST_SLOTS_SEARCHED = 64    # slots beyond this add no more bundle searches
FILL_SEARCH = 5_000         # states rule 4's search may visit in one plan (exact below it)

SlotKey = tuple             # (0, deployment, ecosystem, package, position) for plain,
                            # (1, ecosystem, package, position) for a shared slot
Moves = dict                # package -> target position, one deployment's upgrades


@dataclass(frozen=True)
class Upgrade:
    """One planned upgrade, naming the release as it was released."""
    deployment_id: str
    ecosystem: str
    package: str
    version: str

    def record(self) -> dict:
        """The upgrade as the API shows it."""
        return {"deployment_id": self.deployment_id, "ecosystem": self.ecosystem,
                "package": self.package, "version": self.version}


def plan_upgrades(catalog: Catalog, deployments: Iterable[Deployment], book: ExposureBook,
                  day: int, slots: int) -> list[Upgrade]:
    """The upgrades of `day`'s plan, in (deployment_id, ecosystem, package) order."""
    scorer = Scorer(catalog, day)
    patchable = [d for d in deployments if d.can_patch(day)]
    plan = _Plan(catalog, slots)
    pairs: dict[tuple[str, Package], PairScore] = {}
    for deployment in patchable:
        for package, exposures in sorted(_by_package(book.of(deployment.deployment_id)).items()):
            scored = scorer.pair(deployment, package, exposures)
            if scored is not None:
                pairs[(deployment.deployment_id, package)] = scored
    by_id = {d.deployment_id: d for d in patchable}

    def value(deployment: Deployment, package: Package, position: int) -> int:
        pair = pairs.get((deployment.deployment_id, package))
        if pair is not None:
            return pair.value_at(position)
        return -scorer.opening_cost(deployment, package, position)

    _take_proposals(plan, by_id, pairs, value)                        # 1 and 2
    budget = _Budget(FILL_SEARCH)
    for deployment in patchable:                                      # 3. rule 4
        _close_what_remains(plan, deployment, book.of(deployment.deployment_id), budget)
    _add_free_riders(plan, by_id, pairs)                              # 4
    upgrades = [Upgrade(d, *package, catalog.index(package).versions[position])
                for d, moves in plan.chosen.items() for package, position in moves.items()]
    return sorted(upgrades, key=lambda u: (u.deployment_id, u.ecosystem, u.package))


def _by_package(held: dict[str, Exposure]) -> dict[Package, dict[str, Exposure]]:
    grouped: dict[Package, dict[str, Exposure]] = {}
    for advisory_id, exposure in held.items():
        grouped.setdefault((exposure.ecosystem, exposure.package), {})[advisory_id] = exposure
    return grouped


class _Plan:
    """The plan being built: each deployment's upgrades and the slots they take."""

    def __init__(self, catalog: Catalog, slots: int):
        self.catalog, self.slots = catalog, slots
        self.chosen: dict[str, Moves] = {}
        self.taken: set[SlotKey] = set()
        self._requirements: dict[str, dict] = {}            # deployment -> _required_by
        self._newer: dict[tuple[str, Package], range] = {}  # memo of `newer`
        self._kinds: dict[tuple[Package, int], tuple] = {}   # memo of `kind`
        self._chosen_requires: dict[str, dict] = {}         # deployment -> required -> upgrades

    def slot(self, deployment_id: str, package: Package, position: int) -> SlotKey:
        """The slot an upgrade takes."""
        if package[0] == "plain":
            return 0, deployment_id, *package, position
        return 1, *package, position

    def new_slots(self, deployment_id: str, moves: Moves) -> set[SlotKey]:
        """The slots `moves` would add."""
        return {self.slot(deployment_id, p, at) for p, at in moves.items()} - self.taken

    def fits(self, deployment_id: str, moves: Moves) -> bool:
        """Whether the plan with `moves` takes at most `slots` slots."""
        return len(self.taken) + len(self.new_slots(deployment_id, moves)) <= self.slots

    def newer(self, deployment: Deployment, package: Package) -> range:
        """The positions of the targets newer than the release the deployment runs."""
        key = (deployment.deployment_id, package)
        found = self._newer.get(key)
        if found is None:
            index = self.catalog.index(package)
            found = self._newer[key] = range(
                index.newer_than(package[0], deployment.packages[package]), len(index.keys))
        return found

    def kind(self, deployment_id: str, package: Package, position: int) -> tuple:
        """What a search can tell of moving to this target: what its release requires, which
        of the ranges any release requires the package in contain it, and whether its slot
        is taken. Two targets of the same kind lead to the same search, so once one fails
        the other need not be tried."""
        key = (package, position)
        found = self._kinds.get(key)
        if found is None:
            version = self.catalog.index(package).versions[position]
            requires = tuple((r["package"], r["range"]["introduced"], r["range"]["fixed"])
                             for r in self.catalog.requires(package, version))
            inside_ranges = tuple(
                graph.holds(package[0], version, {"introduced": low, "fixed": high})
                for low, high in self.catalog.ranges_on(package))
            found = self._kinds[key] = (package, requires, inside_ranges)
        return found, self.slot(deployment_id, package, position) in self.taken

    def full(self) -> bool:
        """Whether every slot is taken."""
        return len(self.taken) >= self.slots

    def planned(self, deployment_id: str, package: Package) -> bool:
        """Whether the plan already upgrades this package of this deployment."""
        return package in self.chosen.get(deployment_id, {})

    def broken(self, deployment: Deployment, moves: Moves) -> tuple | None:
        """The first requirement (by requiring, then required package) of or on a moved
        package that breaks once the deployment's upgrades and `moves` are carried out, as
        (holder, required, range), or None (rule 3, as the simulator's `World.broken`
        checks). The deployment's upgrades already in the plan were checked when they were
        added, so only requirements of the packages in `moves` and those on them can break:
        from what runs, or from an upgrade in the plan."""
        deployment_id = deployment.deployment_id
        chosen = self.chosen.get(deployment_id, {})
        running = deployment.packages

        def version_of(package: Package) -> str | None:
            if package in moves:
                return self.catalog.index(package).versions[moves[package]]
            if package in chosen:
                return self.catalog.index(package).versions[chosen[package]]
            return running.get(package)

        found = []
        for package in moves:
            version = version_of(package)
            for wanted in self.catalog.requires(package, version):
                required = (package[0], wanted["package"])
                if not graph.holds(package[0], version_of(required), wanted["range"]):
                    found.append((package, required, wanted["range"]))
            for holder, wanted in self._required_by(deployment).get(package, ()):
                if holder not in moves and holder not in chosen                         and not graph.holds(package[0], version, wanted):
                    found.append((holder, package, wanted))
            for holder, wanted in self._chosen_requires.get(deployment_id, {}).get(package, ()):
                if holder not in moves and not graph.holds(package[0], version, wanted):
                    found.append((holder, package, wanted))
        return min(found, key=lambda f: (f[0], f[1])) if found else None

    def _required_by(self, deployment: Deployment) -> dict:
        """package -> [(running package that requires it, range)], from what runs now."""
        found = self._requirements.get(deployment.deployment_id)
        if found is None:
            found = {}
            for holder in sorted(deployment.packages):
                for wanted in self.catalog.requires(holder, deployment.packages[holder]):
                    found.setdefault((holder[0], wanted["package"]), []).append(
                        (holder, wanted["range"]))
            self._requirements[deployment.deployment_id] = found
        return found

    def allows(self, deployment: Deployment, moves: Moves) -> bool:
        """Whether rule 3 lets `moves` join the plan: new packages only, within the slots,
        every requirement holding."""
        return not any(self.planned(deployment.deployment_id, p) for p in moves) \
            and self.fits(deployment.deployment_id, moves) and self.broken(deployment, moves) is None

    def add(self, deployment: Deployment, moves: Moves) -> None:
        """Add `moves` (the caller checked `allows`)."""
        self.taken |= self.new_slots(deployment.deployment_id, moves)
        self.chosen.setdefault(deployment.deployment_id, {}).update(moves)
        on = self._chosen_requires.setdefault(deployment.deployment_id, {})
        for package, position in moves.items():
            version = self.catalog.index(package).versions[position]
            for wanted in self.catalog.requires(package, version):
                on.setdefault((package[0], wanted["package"]), []).append(
                    (package, wanted["range"]))


def _newer(plan: _Plan, deployment: Deployment, package: Package) -> range:
    """The target positions a package of the deployment may move to: newer than what runs,
    and only when it runs and is not upgraded by the plan yet."""
    if package not in deployment.packages or plan.planned(deployment.deployment_id, package):
        return range(0)
    return plan.newer(deployment, package)


class _Budget:
    """How many more search states may be visited."""

    def __init__(self, states: int):
        self.left = states

    def spend(self) -> bool:
        """Take one state; False once none is left."""
        self.left -= 1
        return self.left >= 0


def _mend(plan: _Plan, deployment: Deployment, start: Moves,  # pylint: disable=too-many-arguments
          budget: _Budget, rank: Callable[[Package, int], int] | None = None,
          failed: set[frozenset] | None = None) -> Moves | None:
    """A set of upgrades of `deployment` containing `start` that rule 3 lets join the plan,
    or None. A broken requirement is mended by moving the required package into the range or
    the requiring one to any newer target, each package at most once (the simulator's search:
    exact while `budget` lasts). `rank` orders the mends, best first. `failed` collects the
    states known to lead nowhere; they stay so while the deployment's upgrades in the plan
    do not change, since the plan only gets fuller."""
    seen: set[frozenset] = set() if failed is None else failed

    def search(moves: Moves) -> Moves | None:
        state = frozenset(moves.items())
        if state in seen or not budget.spend():
            return None
        seen.add(state)
        if any(plan.planned(deployment.deployment_id, p) for p in moves) \
                or not plan.fits(deployment.deployment_id, moves):
            return None
        problem = plan.broken(deployment, moves)
        if problem is None:
            return moves
        holder, required, wanted = problem
        index = plan.catalog.index(required)
        options = [(required, at) for at in _newer(plan, deployment, required)
                   if required not in moves
                   and graph.holds(required[0], index.versions[at], wanted)]
        options += [(holder, at) for at in _newer(plan, deployment, holder) if holder not in moves]
        if rank is not None:
            options.sort(key=lambda o: (-rank(*o), o))
        tried = set()
        for package, at in options:
            kind = plan.kind(deployment.deployment_id, package, at)
            if kind in tried:
                continue                        # an equivalent target already failed here
            tried.add(kind)
            found = search({**moves, package: at})
            if found is not None:
                return found
        return None

    return search(dict(start))


def _take_proposals(plan: _Plan, deployments: dict[str, Deployment],
                    pairs: dict[tuple[str, Package], PairScore],
                    value: Callable[[Deployment, Package, int], int]) -> None:
    """Steps 1 and 2 of the module docstring. Pairs whose best move needs a bundle get their
    search in order of score: first `BUNDLE_SEARCHES` plus two per slot (up to
    `MOST_SLOTS_SEARCHED` slots), then as many again,
    a chunk at a time, while slots remain (step 3 covers the rest)."""
    groups: dict[SlotKey, list[tuple[str, Moves, int]]] = {}     # single moves by slot
    needs_more = []                       # pairs whose best move alone breaks a requirement
    for (deployment_id, package), pair in sorted(pairs.items()):
        if pair.best[0] <= 0:
            continue
        single = {package: pair.best[1]}
        if plan.broken(deployments[deployment_id], single) is None:
            groups.setdefault(plan.slot(deployment_id, package, pair.best[1]), []).append(
                (deployment_id, single, pair.best[0]))
        else:
            needs_more.append((-pair.best[0], deployment_id, package))
    needs_more.sort()
    ranked = [(sum(w for _, _, w in rows), 0, slot, rows) for slot, rows in groups.items()]
    first = BUNDLE_SEARCHES + 2 * min(plan.slots, MOST_SLOTS_SEARCHED)
    ranked += _bundles(plan, deployments, pairs, value, needs_more[:first])
    _take(plan, deployments, ranked)
    for at in range(first, min(len(needs_more), 2 * first), BUNDLE_SEARCHES):
        if plan.full():
            break
        _take(plan, deployments, _bundles(plan, deployments, pairs, value,
                                          needs_more[at:at + BUNDLE_SEARCHES]))


def _bundles(plan: _Plan, deployments: dict[str, Deployment],  # pylint: disable=too-many-arguments,too-many-positional-arguments
             pairs: dict[tuple[str, Package], PairScore],
             value: Callable[[Deployment, Package, int], int], wanted: list) -> list:
    """Ranked bundle proposals of the pairs `wanted` [(-score, deployment, package)]. Equal
    bundles of several deployments (the same packages to the same versions) take the same
    slots, so they are ranked together by their summed value per slot."""
    by_slots: dict[tuple, list[tuple[str, Moves, int]]] = {}
    for _, deployment_id, package in wanted:
        deployment = deployments[deployment_id]
        moves = _mend(plan, deployment, {package: pairs[(deployment_id, package)].best[1]},
                      _Budget(PROPOSAL_SEARCH), rank=lambda p, at, d=deployment: value(d, p, at))
        if moves is None:
            continue
        worth = sum(value(deployment, p, at) for p, at in moves.items())
        if worth > 0:
            slots = tuple(sorted(plan.slot(deployment_id, p, at) for p, at in moves.items()))
            by_slots.setdefault(slots, []).append((deployment_id, moves, worth))
    return [(sum(w for _, _, w in rows) / max(1, len(set(slots) - plan.taken)), 1, slots, rows)
            for slots, rows in by_slots.items()]


def _take(plan: _Plan, deployments: dict[str, Deployment], ranked: list) -> None:
    """Add ranked proposals, most valuable per slot first, while rule 3 allows them (once
    the slots are used, only those that need no new slot)."""
    ranked.sort(key=lambda r: (-r[0], r[1], r[2]))
    for _, _, _, rows in ranked:
        for deployment_id, moves, _ in rows:
            if plan.allows(deployments[deployment_id], moves):
                plan.add(deployments[deployment_id], moves)


def _close_what_remains(plan: _Plan, deployment: Deployment, held: dict[str, Exposure],
                        budget: _Budget) -> None:
    """Step 3 (rule 4): while slots remain, give each package of the deployment with open
    exposures that the plan does not move yet a set of upgrades that closes one of them, if
    any exists. Its targets are those outside the ranges of at least one of its open
    advisories (any of them closes something), newest first. Repeats for the deployment
    after each addition, since its new upgrades can make more sets possible; other
    deployments' sets only get dearer as the plan grows."""
    changed, failed = True, set()
    while changed and not plan.full():
        changed = False
        for package, exposures in sorted(_by_package(held).items()):
            if plan.full():
                return
            if plan.planned(deployment.deployment_id, package):
                continue
            spans = plan.catalog.index(package).spans
            everywhere = _common([spans.get(a, []) for a in sorted(exposures)])
            tried = set()
            for at in reversed(_outside(_newer(plan, deployment, package), everywhere)):
                kind = plan.kind(deployment.deployment_id, package, at) + (
                    tuple(sorted(a for a in exposures if not any(
                        low <= at < high for low, high in spans.get(a, ())))),)
                if kind in tried:
                    continue                        # an equivalent target already failed
                tried.add(kind)
                moves = _mend(plan, deployment, {package: at}, budget, failed=failed)
                if moves is not None:
                    plan.add(deployment, moves)
                    failed.clear()                 # the deployment's upgrades changed
                    changed = True
                    break


def _common(span_lists: list[list[tuple[int, int]]]) -> list[tuple[int, int]]:
    """The positions inside every list of disjoint sorted spans, as such spans."""
    common = span_lists[0] if span_lists else []
    for spans in span_lists[1:]:
        merged, i, j = [], 0, 0
        while i < len(common) and j < len(spans):
            low, high = max(common[i][0], spans[j][0]), min(common[i][1], spans[j][1])
            if low < high:
                merged.append((low, high))
            if common[i][1] < spans[j][1]:
                i += 1
            else:
                j += 1
        common = merged
    return common


def _outside(positions: range, spans: list[tuple[int, int]]) -> list[int]:
    """The positions of `positions` inside none of `spans`."""
    out, at = [], positions.start
    for low, high in spans:
        out.extend(range(at, min(low, positions.stop)))
        at = max(at, high)
    out.extend(range(at, positions.stop))
    return out


def _add_free_riders(plan: _Plan, deployments: dict[str, Deployment],
                     pairs: dict[tuple[str, Package], PairScore]) -> None:
    """Step 4: each pair not served joins an open shared slot of its package that helps it,
    when rule 3 allows the single move."""
    open_positions: dict[Package, list[int]] = {}
    for slot in sorted(s for s in plan.taken if s[0] == 1):
        open_positions.setdefault((slot[1], slot[2]), []).append(slot[3])
    for (deployment_id, package), pair in sorted(pairs.items()):
        if plan.planned(deployment_id, package) or package not in open_positions:
            continue
        deployment = deployments[deployment_id]
        options = []
        for position in open_positions[package]:
            score = pair.score_at(position)
            if score is not None and score > 0:
                options.append((score, position))
        for score, position in sorted(options, reverse=True):
            if plan.allows(deployment, {package: position}):
                plan.add(deployment, {package: position})
                break
