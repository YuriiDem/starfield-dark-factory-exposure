"""The fleet: the whole domain state of the service and every operation on it.

Contract with the HTTP layer (stage-1-plan.md, "Interface"):
- No I/O, no locking, no clocks, no randomness: the same calls give the same state, so the
  service can rebuild the fleet by replaying its journal of commands.
- Inputs arrive already validated for type, shape and regex by the caller; the fleet still
  guards every domain rule and raises `DomainError` before changing anything.
- Every mutator carries `day`, refuses a day below `highest_day` with 409 `stale_time`, and on
  success raises `highest_day` to `day` itself. Requests the fleet does not execute (new
  tokens) call `accept_day` once they succeed.
- Returned dicts are fresh JSON-able objects shaped as the spec's response bodies (without the
  outer `{"deployment": ...}` wrapper unless noted).
"""
from __future__ import annotations

from .errors import DomainError

__all__ = ["Fleet", "DomainError"]


class Fleet:
    """Teams, deployments, releases, advisories, scans, exposures and plans."""

    # ---- construction and transfer ----------------------------------------------------

    @classmethod
    def from_reset(cls, body: dict) -> "Fleet":
        """A fleet from a validated `/_test/reset` body; only `teams` (ids) and `deployments`
        are read, tokens belong to the service. Highest day 0, nothing else."""
        raise NotImplementedError

    def to_state(self) -> dict:
        """The whole state as a JSON-able dict (one section per kind of record)."""
        raise NotImplementedError

    @classmethod
    def from_state(cls, state: dict) -> "Fleet":
        """The fleet `to_state` described. Raises ValueError for a malformed document."""
        raise NotImplementedError

    # ---- days -------------------------------------------------------------------------

    @property
    def highest_day(self) -> int:
        """The highest `day` accepted with a 200 or 201 (spec §3)."""
        raise NotImplementedError

    def accept_day(self, day: int) -> None:
        """Raise the highest accepted day to `day` (never lowers it)."""
        raise NotImplementedError

    def check_day(self, day: int) -> None:
        """Raise 409 `stale_time` when `day` is below the highest accepted day."""
        raise NotImplementedError

    # ---- lookups ----------------------------------------------------------------------

    def has_team(self, team_id: str) -> bool:
        """Whether `team_id` is a team of the reset."""
        raise NotImplementedError

    def has_deployment(self, deployment_id: str) -> bool:
        """Whether `deployment_id` is a deployment of the reset."""
        raise NotImplementedError

    def team_of(self, deployment_id: str) -> str:
        """The team that owns a known deployment."""
        raise NotImplementedError

    def has_advisory(self, advisory_id: str) -> bool:
        """Whether an advisory with this id has been published."""
        raise NotImplementedError

    # ---- feed -------------------------------------------------------------------------

    def release(self, package: str, version: str, day: int) -> dict:
        """Publish a release. -> {"package", "version", "day"}. 409 `already_released`."""
        raise NotImplementedError

    def advise(self, advisory_id: str, package: str, ranges: list[dict],  # pylint: disable=too-many-arguments,too-many-positional-arguments
               severity: int, likelihood: int, day: int) -> dict:
        """Publish an advisory and open its exposures. -> the advisory record (spec §7).
        409 `already_exists`."""
        raise NotImplementedError

    def flag_exploited(self, advisory_id: str, day: int) -> dict:
        """Flag an advisory exploited on `day`. -> the advisory record.
        404 `not_found`, 409 `already_exploited`."""
        raise NotImplementedError

    # ---- scanner and ops --------------------------------------------------------------

    def scan(self, deployment_id: str, day: int, packages: list[tuple[str, str]]) -> dict:
        """Replace what a deployment runs with `packages` [(package, version)], duplicate-free,
        and open/close its exposures. -> the deployment record. 409 `unknown_release`."""
        raise NotImplementedError

    def change(self, deployment_id: str, day: int, criticality: int | None = None,
               windows: list[int] | None = None) -> dict:
        """Give a deployment new criticality and/or windows. -> the deployment record."""
        raise NotImplementedError

    def plan(self, day: int, slots: int) -> dict:
        """Make the plan of `day`. -> {"day", "slots", "upgrades": [{"deployment_id",
        "package", "version"}]} with upgrades in (deployment_id, package) order.
        409 `already_planned`."""
        raise NotImplementedError

    # ---- reads ------------------------------------------------------------------------

    def get_deployment(self, deployment_id: str) -> dict:
        """-> {"deployment_id", "team_id", "criticality", "windows", "packages",
        "last_scan_day"}."""
        raise NotImplementedError

    def get_advisory(self, advisory_id: str) -> dict:
        """-> {"advisory_id", "package", "ranges", "severity", "likelihood", "published_day",
        "exploited_day"}. 404 `not_found`."""
        raise NotImplementedError

    def summary(self) -> dict:
        """-> {"day", "open_exposures", "overdue", "exploited_open", "risk"} (spec §11)."""
        raise NotImplementedError

    def list_exposures(self, team_id: str | None = None, deployment_id: str | None = None,
                       limit: int = 100, after: tuple[str, str] | None = None) -> dict:
        """-> {"exposures": [...], "has_more": bool}: open exposures in (deployment_id,
        advisory_id) order, only `team_id`'s deployments when given, only `deployment_id`'s
        when given, starting after the pair `after`. 404 `not_found` for an unknown
        deployment or another team's."""
        raise NotImplementedError
