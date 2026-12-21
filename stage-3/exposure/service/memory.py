"""When Python's cycle collector may look at the state.

At full volume with 180 days of history the state holds about two million tracked objects, and
a full collection over them pauses every thread for about 0.5 s (more on a slower machine).
Almost all of them live until the next reset, so they are moved out of the collector's sight
(`gc.freeze`, which costs next to nothing) after start-up and every 100 changes. Collections
then only walk the objects made since. Objects that die are still freed by reference counting; only
cyclic garbage that was frozen waits until a reset or import, which collects everything once.
"""
from __future__ import annotations

import gc

SETTLE_EVERY = 100        # journal lines between two `settle` calls


def settle() -> None:
    """Hide everything alive now from later collections."""
    gc.freeze()


def start_over() -> None:
    """After the whole state was replaced: collect what the old one left, then settle."""
    gc.unfreeze()
    gc.collect()
    gc.freeze()
