"""Completed responses kept per caller and `Idempotency-Key` (§12, decision D7).

A record holds the path and a digest of the canonical JSON body of the first request, and the
response it got. A repeat with the same path and body gets that response again; the same key
with another path or body is 409 `idempotency_key_reuse`.
"""
from __future__ import annotations

import hashlib
import json
from dataclasses import dataclass

from .errors import ApiError


def body_digest(body) -> str:
    """The SHA-256 of a JSON body in canonical form: equal JSON gives an equal digest."""
    canonical = json.dumps(body, sort_keys=True, separators=(",", ":"), ensure_ascii=False)
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


@dataclass(frozen=True)
class Record:
    """The first request made with a key, and the response it got."""
    path: str
    digest: str
    status: int
    response: dict

    def to_row(self, caller: str, key: str) -> list:
        """The record as a JSON-able row."""
        return [caller, key, self.path, self.digest, self.status, self.response]


class Retries:
    """Every completed response, by (caller, key)."""

    def __init__(self):
        self.records: dict[tuple[str, str], Record] = {}

    def find(self, caller: str, key: str, path: str, digest: str) -> Record | None:
        """The record of a repeat, None for a new key, or 409 `idempotency_key_reuse` for a
        key first used on another path or with another body."""
        record = self.records.get((caller, key))
        if record is None:
            return None
        if record.path != path or record.digest != digest:
            raise ApiError(409, "idempotency_key_reuse",
                           "this Idempotency-Key was used with another request")
        return record

    def remember(self, caller: str, key: str, record: Record) -> None:
        """Keep the response of a new key."""
        self.records[(caller, key)] = record

    def to_state(self) -> list:
        """Every record as a JSON-able row, in a stable order."""
        return [record.to_row(caller, key)
                for (caller, key), record in sorted(self.records.items())]

    @classmethod
    def from_state(cls, rows) -> "Retries":
        """The records `to_state` described. Raises ValueError for malformed rows."""
        if not isinstance(rows, list):
            raise ValueError("retries: not a list")
        made = cls()
        for row in rows:
            made.add_row(row)
        return made

    def add_row(self, row) -> None:
        """Keep one record given as a row. Raises ValueError for a malformed row."""
        if not isinstance(row, list) or len(row) != 6:
            raise ValueError("retries: malformed row")
        caller, key, path, digest, status, response = row
        if not all(isinstance(v, str) for v in (caller, key, path, digest)) or \
                type(status) is not int or not isinstance(response, dict):  # pylint: disable=unidiomatic-typecheck
            raise ValueError("retries: malformed row")
        self.records[(caller, key)] = Record(path, digest, status, response)
