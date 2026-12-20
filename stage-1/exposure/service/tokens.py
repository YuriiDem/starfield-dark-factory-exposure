"""Bearer tokens and the callers they act as (§5).

A caller is `feed`, `scanner`, `ops` or `team:<team_id>`. Each caller holds exactly one token at
a time. A token that any caller holds or has held is taken for good, even after it is replaced.
"""
from __future__ import annotations

from .errors import ApiError

FEED, SCANNER, OPS = "feed", "scanner", "ops"
TEAM_PREFIX = "team:"


def team_caller(team_id: str) -> str:
    """The caller name of a team."""
    return TEAM_PREFIX + team_id


def team_of_caller(caller: str) -> str | None:
    """The team id of a team caller, or None for feed, scanner and ops."""
    return caller[len(TEAM_PREFIX):] if caller.startswith(TEAM_PREFIX) else None


def role_of(caller: str) -> str:
    """The kind of caller: feed, scanner, ops or team."""
    return "team" if caller.startswith(TEAM_PREFIX) else caller


class Tokens:
    """Which caller each live token acts as, and every token ever held."""

    def __init__(self, holders: dict[str, str], taken: set[str]):
        self.holders = dict(holders)                            # token -> caller
        self.current = {caller: token for token, caller in self.holders.items()}
        self.taken = set(taken) | set(self.holders)

    @classmethod
    def from_reset(cls, body: dict) -> "Tokens":
        """The tokens of a validated reset body."""
        holders = {body["feed_token"]: FEED, body["scanner_token"]: SCANNER,
                   body["ops_token"]: OPS}
        holders.update({team["token"]: team_caller(team["team_id"]) for team in body["teams"]})
        return cls(holders, set())

    def caller(self, token: str | None) -> str | None:
        """The caller a token acts as, or None for a missing or unknown token."""
        return self.holders.get(token) if token is not None else None

    def check_free(self, token: str) -> None:
        """Refuse a token that any caller holds or has held: 409 `token_taken`."""
        if token in self.taken:
            raise ApiError(409, "token_taken", "that token is or has been held by a caller")

    def give(self, caller: str, token: str) -> None:
        """Give `caller` the new token `token`; its old token becomes unknown."""
        self.check_free(token)
        old = self.current.get(caller)
        if old is not None:
            del self.holders[old]
        self.holders[token] = caller
        self.current[caller] = token
        self.taken.add(token)

    def to_state(self) -> dict:
        """A JSON-able description of the tokens."""
        return {"holders": dict(sorted(self.holders.items())), "taken": sorted(self.taken)}

    @classmethod
    def from_state(cls, state) -> "Tokens":
        """The tokens `to_state` described. Raises ValueError for a malformed description."""
        if not isinstance(state, dict) or set(state) != {"holders", "taken"}:
            raise ValueError("tokens: not a token description")
        holders, taken = state["holders"], state["taken"]
        if not isinstance(holders, dict) or not isinstance(taken, list) or \
                not all(isinstance(t, str) and t for t in taken) or \
                not all(isinstance(t, str) and t and isinstance(c, str)
                        for t, c in holders.items()):
            raise ValueError("tokens: malformed")
        if len(set(holders.values())) != len(holders):
            raise ValueError("tokens: a caller holds two tokens")
        if any(role_of(c) not in (FEED, SCANNER, OPS, "team") for c in holders.values()):
            raise ValueError("tokens: unknown caller")
        return cls(holders, set(taken))
