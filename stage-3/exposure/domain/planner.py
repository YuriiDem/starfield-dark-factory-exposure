"""The daily patch plan (stage-1 spec §1 rules 3 and 4, §10; stage-2 Plans, Yanked releases,
Freezes).

Hard rules: only deployments in their windows and not frozen, only packages they run, only
released, not yanked versions newer than the running one, at most one upgrade per
(deployment, package), at most `slots` slots, and every slot used while some upgrade would
still close an open exposure. A slot is one (package, version) for `wren`, `heron` and
`crane`, shared by every deployment moving there; each `plain` upgrade is a slot of its own.

Choice (`scoring` values each target of each (deployment, package)):
1. Each (deployment, package) pair proposes its best target. Each slot candidate (a non-plain
   package and version, or one plain upgrade) is worth the sum of the positive scores of the
   pairs proposing it; slots are opened most valuable first, serving those pairs.
2. While slots remain, every pair with a closing target not yet served gets its best target,
   so rule 4 holds by construction (a target in a slot already open costs nothing).
3. Once the slots are used, every pair not served joins an open slot of its package whose
   version still helps it: those upgrades are free.
Every candidate here closes at least one open exposure. Scores are exact integers and every
tie is broken by ids and positions, so the same state always gives the same plan (the service
replays plans from its journal).
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Iterable

from .catalog import Catalog, Package
from .deployments import Deployment
from .exposures import Exposure, ExposureBook
from .scoring import PairScore, Scorer

SlotKey = tuple             # (0, deployment, ecosystem, package, position) for plain,
                            # (1, ecosystem, package, position) for a shared slot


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
    scorer, pairs = Scorer(catalog, day), []
    for deployment in deployments:
        held = book.of(deployment.deployment_id)
        if not held or not deployment.can_patch(day):
            continue
        for package, exposures in sorted(_by_package(held).items()):
            scored = scorer.pair(deployment, package, exposures)
            if scored is not None:
                pairs.append(scored)
    chosen = _choose(pairs, slots)
    upgrades = [Upgrade(pairs[i].deployment_id, *pairs[i].package,
                        catalog.index(pairs[i].package).versions[position])
                for i, position in chosen.items()]
    return sorted(upgrades, key=lambda u: (u.deployment_id, u.ecosystem, u.package))


def _by_package(held: dict[str, Exposure]) -> dict[Package, dict[str, Exposure]]:
    grouped: dict[Package, dict[str, Exposure]] = {}
    for advisory_id, exposure in held.items():
        grouped.setdefault((exposure.ecosystem, exposure.package), {})[advisory_id] = exposure
    return grouped


def _slot(pair: PairScore, position: int) -> SlotKey:
    if pair.package[0] == "plain":
        return 0, pair.deployment_id, *pair.package, position
    return 1, *pair.package, position


def _choose(pairs: list[PairScore], slots: int) -> dict[int, int]:
    """pair index -> target position, taking at most `slots` slots."""
    members: dict[SlotKey, list[tuple[int, int]]] = {}       # slot -> [(pair, score)]
    for i, pair in enumerate(pairs):
        score, position = pair.best
        members.setdefault(_slot(pair, position), []).append((i, score))
    worth = {slot: sum(score for _, score in rows if score > 0) for slot, rows in members.items()}
    served: dict[int, int] = {}
    opened: set[SlotKey] = set()
    for slot in sorted((s for s in members if worth[s] > 0), key=lambda s: (-worth[s], s)):
        if len(opened) >= slots:                              # 1. the most valuable slots
            break
        opened.add(slot)
        served.update((i, slot[-1]) for i, score in members[slot] if score > 0)
    for i in sorted(range(len(pairs)), key=lambda i: (-pairs[i].best[0], i)):
        if len(opened) >= slots:                              # 2. rule 4: fill every slot
            break
        if i not in served:
            served[i] = pairs[i].best[1]
            opened.add(_slot(pairs[i], pairs[i].best[1]))
    _add_free_riders(pairs, served, opened)                   # 3. free upgrades
    return served


def _add_free_riders(pairs: list[PairScore], served: dict[int, int],
                     opened: set[SlotKey]) -> None:
    """Serve each pair not served yet by an open shared slot of its package that helps it."""
    open_positions: dict[Package, list[int]] = {}
    for slot in sorted(s for s in opened if s[0] == 1):
        open_positions.setdefault((slot[1], slot[2]), []).append(slot[3])
    for i, pair in enumerate(pairs):
        if i in served or pair.package not in open_positions:
            continue
        best = None
        for position in open_positions[pair.package]:
            score = pair.score_at(position)
            if score is not None and score > 0 and (best is None or (score, position) > best):
                best = (score, position)
        if best is not None:
            served[i] = best[1]
