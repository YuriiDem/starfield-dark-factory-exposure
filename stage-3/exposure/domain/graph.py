"""Requirements between the packages a deployment runs (stage-3 spec, Requirements and
Top-level packages)."""
from __future__ import annotations

from typing import Callable

from .versions import inside

Package = tuple[str, str]                       # (ecosystem, package name)
Requires = Callable[[Package, str], list[dict]]  # what the release of (package, version) requires


def holds(ecosystem: str, version: str | None, wanted: dict) -> bool:
    """Whether a requirement's range `wanted` holds for `version` (None: not running)."""
    return version is not None and inside(ecosystem, version, [wanted])


def edges(running: dict[Package, str], requires: Requires) -> dict[Package, list[Package]]:
    """For each running package, the running packages its release requires (holding or not)."""
    return {key: [dep for dep in ((key[0], r["package"]) for r in requires(key, version))
                  if dep in running]
            for key, version in running.items()}


def via(running: dict[Package, str], requires: Requires) -> dict[Package, list[str]]:
    """For each running package, the names of the top-level packages that reach it along
    requirements, in package order: itself when no running package requires it."""
    graph = edges(running, requires)
    required = {dep for deps in graph.values() for dep in deps}
    reached: dict[Package, set[str]] = {key: set() for key in running}
    for top in sorted(set(running) - required):
        seen, stack = set(), [top]
        while stack:
            key = stack.pop()
            if key not in seen:
                seen.add(key)
                reached[key].add(top[1])
                stack.extend(graph[key])
    return {key: sorted(names) for key, names in reached.items()}


def broken(running: dict[Package, str], moved: set[Package],
           requires: Requires) -> tuple[Package, Package, dict] | None:
    """The first requirement on or of a package in `moved` that does not hold when the
    deployment runs `running`, as (requiring package, required package, range), in package
    order; None when all hold (stage-3 spec, rule 3)."""
    for key in sorted(running):
        for wanted in requires(key, running[key]):
            dep = (key[0], wanted["package"])
            if (key in moved or dep in moved) and \
                    not holds(key[0], running.get(dep), wanted["range"]):
                return key, dep, wanted["range"]
    return None
