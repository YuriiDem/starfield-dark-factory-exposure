"""The whole state of the service and its transfer document (§13, decisions D15 and E8).

The document is a plain JSON object keyed by section, so a later stage can add sections:
`{"format": "exposure-state", "version": 3, "fleet": ..., "tokens": ..., "retries": ...,
"digest": ...}`. The digest is the SHA-256 of the canonical JSON of every other field; an
import refuses a document whose digest, format, version or structure does not hold.

Stage-1 and stage-2 services exported the same envelope with `"version": 1` and `2`; such
documents are imported too. Their fleet is read by the domain (stage 1: every package in
`plain`; stage 2: releases require nothing, and the past can be read from the imported highest
day on). Their completed responses are kept exactly as they were, so a retry of a request made
before the export gets them again.
"""
from __future__ import annotations

import hashlib
import json

from ..domain.fleet import Fleet
from .retries import Retries
from .tokens import Tokens

FORMAT = "exposure-state"
VERSION = 3
READABLE_VERSIONS = (1, 2, 3)   # stage 1's and stage 2's documents, and this stage's own
SECTIONS = ("format", "version", "fleet", "tokens", "retries", "digest")


def canonical(value) -> bytes:
    """`value` as canonical JSON bytes."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"),
                      ensure_ascii=False).encode("utf-8")


def digest_of(document: dict) -> str:
    """The digest of a document: SHA-256 of every field but `digest`, canonically."""
    return hashlib.sha256(canonical({k: v for k, v in document.items() if k != "digest"})
                          ).hexdigest()


def seal(sections: dict) -> dict:
    """The transfer document of `sections`: the sections and their digest."""
    return {**sections, "digest": digest_of(sections)}


class State:  # pylint: disable=too-few-public-methods
    """The fleet, the tokens and the completed responses of §12."""

    def __init__(self, fleet: Fleet, tokens: Tokens, retries: Retries):
        self.fleet = fleet
        self.tokens = tokens
        self.retries = retries

    @classmethod
    def from_reset(cls, body: dict) -> "State":
        """The state right after a validated reset."""
        return cls(Fleet.from_reset(body), Tokens.from_reset(body), Retries())

    def sections(self) -> dict:
        """The transfer document of this state without its digest: fresh objects that later
        changes to the state leave alone."""
        return {"format": FORMAT, "version": VERSION, "fleet": self.fleet.to_state(),
                "tokens": self.tokens.to_state(), "retries": self.retries.to_state()}

    def to_document(self) -> dict:
        """The transfer document of this state."""
        return seal(self.sections())

    @classmethod
    def from_document(cls, document) -> "State":
        """The state a transfer document describes. Raises ValueError for any document this
        service did not produce."""
        if not isinstance(document, dict) or set(document) != set(SECTIONS):
            raise ValueError("not an exposure state document")
        version = document["version"]
        if document["format"] != FORMAT or type(version) is not int or \
                version not in READABLE_VERSIONS:  # pylint: disable=unidiomatic-typecheck
            raise ValueError("unknown document format or version")
        if document["digest"] != digest_of(document):
            raise ValueError("the document's digest does not match its content")
        try:
            fleet = Fleet.from_state(document["fleet"], version=version)
        except (TypeError, KeyError, AttributeError) as error:
            raise ValueError(f"fleet: {error}") from None
        return cls(fleet, Tokens.from_state(document["tokens"]),
                   Retries.from_state(document["retries"]))
