"""Versions and ranges (spec §3)."""
from __future__ import annotations

import functools
import re

_VERSION = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")

Version = tuple[int, int, int]


def is_version(text: object) -> bool:
    """Whether `text` is a version: MAJOR.MINOR.PATCH, no leading zeros, at most 9 digits."""
    return isinstance(text, str) and _VERSION.fullmatch(text) is not None


@functools.lru_cache(maxsize=65536)
def parse(text: str) -> Version:
    """A version as numbers that compare as the spec orders versions. ValueError otherwise."""
    found = _VERSION.fullmatch(text) if isinstance(text, str) else None
    if found is None:
        raise ValueError(f"not a version: {text!r}")
    major, minor, patch = (int(part) for part in found.groups())
    return major, minor, patch


def is_range(candidate: object) -> bool:
    """Whether `candidate` is a range: exactly `introduced` and `fixed`, each a version or
    null, and `introduced` older than `fixed` when both are versions."""
    if not isinstance(candidate, dict) or set(candidate) != {"introduced", "fixed"}:
        return False
    introduced, fixed = candidate["introduced"], candidate["fixed"]
    if not all(bound is None or is_version(bound) for bound in (introduced, fixed)):
        return False
    return introduced is None or fixed is None or parse(introduced) < parse(fixed)


def inside(version: str, ranges: list[dict]) -> bool:
    """Whether `version` lies inside any of `ranges`."""
    at = parse(version)
    return any((r["introduced"] is None or at >= parse(r["introduced"]))
               and (r["fixed"] is None or at < parse(r["fixed"])) for r in ranges)
