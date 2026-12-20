"""Versions and ranges in the four ecosystems (stage-2 spec, Versions; stage-1 spec §3).

`order_key(ecosystem, text)` turns a version into a value that sorts exactly as the
ecosystem orders its versions. Two texts are the same version when their keys are equal."""
from __future__ import annotations

import functools
import re
from typing import Any

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
LONGEST = 64                                    # characters of a version, in every ecosystem

_NUMBER = r"(?:0|[1-9][0-9]{0,8})"
_PLAIN = re.compile(rf"({_NUMBER})\.({_NUMBER})\.({_NUMBER})")
_IDENTIFIERS = r"[0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*"
_WREN = re.compile(rf"({_NUMBER})\.({_NUMBER})\.({_NUMBER})(?:-({_IDENTIFIERS}))?"
                   rf"(?:\+{_IDENTIFIERS})?")
_HERON = re.compile(rf"(?:({_NUMBER})!)?({_NUMBER}(?:\.{_NUMBER}){{0,4}})"
                    rf"(?:(a|b|rc)({_NUMBER})|\.(post|dev)({_NUMBER}))?")
_CRANE = re.compile(rf"(?:({_NUMBER}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
_CRANE_RUNS = re.compile(r"([^0-9]*)([0-9]*)")
_HERON_SUFFIX = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}
_CRANE_END = ((0,), 0)                          # a part's end: an empty run of each kind


def order_key(ecosystem: str, text: Any) -> tuple:
    """What a version of `ecosystem` sorts by. ValueError for an unknown ecosystem, text
    that is not a version of it, non-ASCII text, or more than 64 characters."""
    if ecosystem not in _KEYS or not isinstance(text, str):
        raise ValueError(f"not a {ecosystem} version: {text!r}")
    return _cached_key(ecosystem, text)


def is_version(ecosystem: str, text: Any) -> bool:
    """Whether `text` is a version of `ecosystem`."""
    try:
        order_key(ecosystem, text)
    except ValueError:
        return False
    return True


def is_range(ecosystem: str, candidate: Any) -> bool:
    """Whether `candidate` is a range of `ecosystem`: exactly `introduced` and `fixed`, each
    a version or null, and `introduced` older than `fixed` when both are versions."""
    if not isinstance(candidate, dict) or set(candidate) != {"introduced", "fixed"}:
        return False
    introduced, fixed = candidate["introduced"], candidate["fixed"]
    if not all(bound is None or is_version(ecosystem, bound) for bound in (introduced, fixed)):
        return False
    return introduced is None or fixed is None or \
        order_key(ecosystem, introduced) < order_key(ecosystem, fixed)


def inside(ecosystem: str, version: str, ranges: list[dict]) -> bool:
    """Whether `version` lies inside any of `ranges`, in `ecosystem`'s order."""
    at = order_key(ecosystem, version)
    return any((r["introduced"] is None or at >= order_key(ecosystem, r["introduced"]))
               and (r["fixed"] is None or at < order_key(ecosystem, r["fixed"]))
               for r in ranges)


@functools.lru_cache(maxsize=131072)
def _cached_key(ecosystem: str, text: str) -> tuple:
    if len(text) > LONGEST or not text.isascii():
        raise ValueError(f"not a {ecosystem} version: {text!r}")
    return _KEYS[ecosystem](text)


def _match(pattern: re.Pattern, text: str, ecosystem: str) -> re.Match:
    found = pattern.fullmatch(text)
    if found is None:
        raise ValueError(f"not a {ecosystem} version: {text!r}")
    return found


def _plain(text: str) -> tuple:
    return tuple(int(n) for n in _match(_PLAIN, text, "plain").groups())


def _wren(text: str) -> tuple:
    """(core, 1 without a pre-release else 0, pre-release identifiers). A numeric identifier
    is (1, number), an alphanumeric one (0, text): numeric is newer. Build metadata is
    dropped."""
    found = _match(_WREN, text, "wren")
    core = tuple(int(n) for n in found.groups()[:3])
    if found[4] is None:
        return core, 1, ()
    identifiers = []
    for identifier in found[4].split("."):
        if identifier.isdigit():
            if re.fullmatch(_NUMBER, identifier) is None:
                raise ValueError(f"not a wren version: {text!r}")
            identifiers.append((1, int(identifier)))
        else:
            identifiers.append((0, identifier))
    return core, 0, tuple(identifiers)


def _heron(text: str) -> tuple:
    """(epoch, release without trailing zeros, suffix rank, suffix number)."""
    epoch, release, pre, pre_number, other, other_number = _match(_HERON, text, "heron").groups()
    numbers = [int(n) for n in release.split(".")]
    while numbers and numbers[-1] == 0:
        numbers.pop()
    kind, number = (pre, pre_number) if pre else (other, other_number)
    return int(epoch or 0), tuple(numbers), _HERON_SUFFIX[kind], int(number or 0)


def _crane(text: str) -> tuple:
    """(epoch, upstream runs, revision runs); a missing revision is `0`."""
    epoch, upstream, revision = _match(_CRANE, text, "crane").groups()
    if re.search(r"[0-9]{10}", upstream + (revision or "")):
        raise ValueError(f"not a crane version: {text!r}")
    return int(epoch or 0), _crane_part(upstream), _crane_part(revision or "0")


def _crane_part(text: str) -> tuple:
    """Alternating (non-digit run, digit run) pairs. A non-digit run is its characters'
    weights then 0 for its end: `~` (-1) < end (0) < letters (their code) < `.` < `+`. A
    digit run is its number (empty: 0). Trailing empty pairs are dropped, then one end
    added, so parts that differ only by empty runs are equal."""
    pairs = [(tuple(_crane_weight(c) for c in letters) + (0,), int(digits or 0))
             for letters, digits in _CRANE_RUNS.findall(text) if letters or digits]
    while pairs and pairs[-1] == _CRANE_END:
        pairs.pop()
    return (*pairs, _CRANE_END)


def _crane_weight(char: str) -> int:
    return {"~": -1, ".": 1000, "+": 1001}.get(char, ord(char))


_KEYS = {"plain": _plain, "wren": _wren, "heron": _heron, "crane": _crane}
