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
1. Each (deployment, package) with open exposures proposes its best target, together with
   the moves of other packages of that deployment that its requirements need (`_mend`, which
   chases broken requirements as the simulator's search does, best moves first).
2. Proposals are taken most valuable per slot first: a shared slot is worth the summed
   scores of the single-move proposals for it, a bundle its own value per new slot. A
   proposal joins only if the deployment's upgrades stay consistent and the slots allow.
3. While slots remain, every open exposure that some allowed set of upgrades of its
   deployment would close gets such a set (`_mend` without a bound: exact), so rule 4 holds.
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

PROPOSAL_SEARCH = 64        # states a proposal's search may visit (rule 4's is exact)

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
    for deployment in patchable:                                      # 3. rule 4
        _close_what_remains(plan, deployment, book.of(deployment.deployment_id))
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

    def full(self) -> bool:
        """Whether every slot is taken."""
        return len(self.taken) >= self.slots

    def planned(self, deployment_id: str, package: Package) -> bool:
        """Whether the plan already upgrades this package of this deployment."""
        return package in self.chosen.get(deployment_id, {})

    def broken(self, deployment: Deployment, moves: Moves) -> tuple | None:
        """The first requirement (by requiring, then required package) of or on a moved
        package that breaks once the deployment's upgrades and `moves` are carried out, as
        (holder, required, range), or None: `graph.broken`, looking only at requirements of
        moved packages and at those on them."""
        mine = {**self.chosen.get(deployment.deployment_id, {}), **moves}
        versions = {p: self.catalog.index(p).versions[at] for p, at in mine.items()}
        running = deployment.packages
        found = []
        for package in mine:
            for wanted in self.catalog.requires(package, versions[package]):
                required = (package[0], wanted["package"])
                there = versions.get(required, running.get(required))
                if not graph.holds(package[0], there, wanted["range"]):
                    found.append((package, required, wanted["range"]))
            for holder, wanted in self._required_by(deployment).get(package, ()):
                if holder not in mine and                         not graph.holds(package[0], versions[package], wanted):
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


def _newer(plan: _Plan, deployment: Deployment, package: Package) -> range:
    """The target positions a package of the deployment may move to: newer than what runs,
    and only when it runs and is not upgraded by the plan yet."""
    if package not in deployment.packages or plan.planned(deployment.deployment_id, package):
        return range(0)
    index = plan.catalog.index(package)
    return range(index.newer_than(package[0], deployment.packages[package]), len(index.keys))


def _mend(plan: _Plan, deployment: Deployment, start: Moves,  # pylint: disable=too-many-arguments
          rank: Callable[[Package, int], int] | None = None,
          budget: int | None = None) -> Moves | None:
    """A set of upgrades of `deployment` containing `start` that rule 3 lets join the plan,
    or None. A broken requirement is mended by moving the required package into the range or
    the requiring one to any newer target, each package at most once (the simulator's search:
    exact when `budget` is None). `rank` orders the mends, best first."""
    seen: set[frozenset] = set()

    def search(moves: Moves) -> Moves | None:
        state = frozenset(moves.items())
        if state in seen or (budget is not None and len(seen) >= budget):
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
        for package, at in options:
            found = search({**moves, package: at})
            if found is not None:
                return found
        return None

    return search(dict(start))


def _take_proposals(plan: _Plan, deployments: dict[str, Deployment],
                    pairs: dict[tuple[str, Package], PairScore],
                    value: Callable[[Deployment, Package, int], int]) -> None:
    """Steps 1 and 2 of the module docstring."""
    groups: dict[SlotKey, list[tuple[str, Moves, int]]] = {}     # single moves by slot
    bundles: list[tuple[str, Moves, int]] = []
    for (deployment_id, package), pair in sorted(pairs.items()):
        deployment = deployments[deployment_id]
        moves = _mend(plan, deployment, {package: pair.best[1]},
                      rank=lambda p, at, d=deployment: value(d, p, at), budget=PROPOSAL_SEARCH)
        if moves is None:
            continue
        worth = sum(value(deployment, p, at) for p, at in moves.items())
        if worth <= 0:
            continue
        if len(moves) == 1:
            groups.setdefault(plan.slot(deployment_id, package, pair.best[1]), []).append(
                (deployment_id, moves, worth))
        else:
            bundles.append((deployment_id, moves, worth))
    ranked = [(sum(w for _, _, w in rows), 0, slot, rows) for slot, rows in groups.items()]
    ranked += [(worth / len(plan.new_slots(d, moves)), 1, (d, sorted(moves)), [(d, moves, worth)])
               for d, moves, worth in bundles]
    ranked.sort(key=lambda r: (-r[0], r[1], r[2]))
    for _, _, _, rows in ranked:
        if plan.full():
            break
        for deployment_id, moves, _ in rows:
            if plan.allows(deployments[deployment_id], moves):
                plan.add(deployments[deployment_id], moves)


def _close_what_remains(plan: _Plan, deployment: Deployment,
                        held: dict[str, Exposure]) -> None:
    """Step 3 (rule 4): while slots remain, give each open exposure of the deployment whose
    package the plan does not move yet a set of upgrades that closes it, if any exists.
    Repeats for the deployment after each addition, since its new upgrades can make more
    sets possible; other deployments' sets only get dearer as the plan grows."""
    changed = True
    while changed and not plan.full():
        changed = False
        for advisory_id in sorted(held):
            exposure = held[advisory_id]
            if plan.full():
                return
            if plan.planned(deployment.deployment_id, exposure.key):
                continue
            index = plan.catalog.index(exposure.key)
            spans = index.spans.get(advisory_id, ())
            for at in _newer(plan, deployment, exposure.key):
                if any(low <= at < high for low, high in spans):
                    continue                                  # does not close it
                moves = _mend(plan, deployment, {exposure.key: at})
                if moves is not None:
                    plan.add(deployment, moves)
                    changed = True
                    break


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
