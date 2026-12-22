"""A small fleet for the domain tests."""
from exposure.domain.fleet import Fleet


def reset_body(deployments=(("d1", "t1", 3, [0]), ("d2", "t2", 5, [0, 3]),
                            ("d3", "t1", 1, [0, 1, 2, 3, 4, 5, 6]))) -> dict:
    """A reset body: (deployment_id, team_id, criticality, windows) per deployment."""
    teams = sorted({team for _, team, _, _ in deployments} | {"t1", "t2"})
    return {"teams": [{"team_id": t, "token": f"tok-{t}"} for t in teams],
            "deployments": [{"deployment_id": d, "team_id": t, "criticality": c,
                             "windows": list(w)} for d, t, c, w in deployments],
            "feed_token": "f", "scanner_token": "s", "ops_token": "o"}


def fleet(**kwargs) -> Fleet:
    """A reset fleet."""
    return Fleet.from_reset(reset_body(**kwargs))


def released(f: Fleet, package: str, *versions: str, day: int = 0,
             ecosystem: str = "plain") -> None:
    """Release `versions` of `package` in `ecosystem` on `day`."""
    for version in versions:
        f.release(ecosystem, package, version, day)


def advise(f: Fleet, advisory_id: str, introduced, fixed, *, package="libz", severity=50,  # pylint: disable=too-many-arguments
           likelihood=100, day=0, ecosystem="plain") -> dict:
    """Publish an advisory with one range."""
    return f.advise(advisory_id, ecosystem, package,
                    [{"introduced": introduced, "fixed": fixed}], severity, likelihood, day)


def open_of(f: Fleet, deployment_id: str) -> dict:
    """A deployment's open exposures now, by advisory id."""
    timeline = f.timelines.get(deployment_id)
    return {} if timeline is None else timeline.held
