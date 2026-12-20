"""Measure 50 concurrent advisory publishes on the spec's largest fleet (not a pytest check).

    python tests/service/measure_publish.py <base-url> [<rounds>]

Resets 20 teams and 300 deployments, releases 30 versions of each of 100 packages, and scans
every deployment running 30 of them. Then, per round, releases 50 advisory publishes together
(each on its own package, covering most of its versions) followed by 50 mixed requests
(exposure pages, summaries, scans, releases, publishes). Reports the latency spread of each.
"""
from __future__ import annotations

import random
import statistics
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import httpx

FEED, SCANNER, OPS = "feed", "scanner", "ops"
PACKAGES = [f"lib{i:03}" for i in range(100)]
DEPLOYMENTS = [f"d{i:03}" for i in range(300)]


def build(client: httpx.Client) -> None:
    """The largest volume of spec §2: 300 deployments x 30 packages of 100, 3,000 releases."""
    reset = {"teams": [{"team_id": f"t{i:02}", "token": f"team-{i:02}"} for i in range(20)],
             "deployments": [{"deployment_id": d, "team_id": f"t{i % 20:02}",
                              "criticality": 1 + i % 5, "windows": list(range(7))}
                             for i, d in enumerate(DEPLOYMENTS)],
             "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS}
    assert client.post("/_test/reset", json=reset, timeout=10).status_code == 204
    key = iter(range(10 ** 9))
    for package in PACKAGES:
        for minor in range(30):
            client.post("/releases", json={"package": package, "version": f"1.{minor}.0",
                                           "day": 0},
                        headers={"Authorization": f"Bearer {FEED}",
                                 "Idempotency-Key": f"b{next(key)}"})
    rng = random.Random(7)
    for deployment in DEPLOYMENTS:
        packages = [{"package": p, "version": f"1.{rng.randrange(30)}.0"}
                    for p in sorted(rng.sample(PACKAGES, 30))]
        client.post(f"/deployments/{deployment}/scans", json={"day": 0, "packages": packages},
                    headers={"Authorization": f"Bearer {SCANNER}",
                             "Idempotency-Key": f"b{next(key)}"})


def spread(times: list[float]) -> dict:
    """p50, p99 and max of `times`, in seconds."""
    times = sorted(times)
    return {"requests": len(times), "p50_s": round(statistics.median(times), 3),
            "p99_s": round(times[max(0, int(len(times) * 0.99) - 1)], 3),
            "max_s": round(times[-1], 3)}


def together(pool: ThreadPoolExecutor, send, indices: range) -> list[float]:
    """Send `send(i)` for every index at once (released by a barrier); the latencies."""
    barrier = threading.Barrier(len(indices))

    def timed(index: int) -> float:
        barrier.wait()
        started = time.monotonic()
        resp = send(index)
        assert resp.status_code < 500, (resp.status_code, resp.text[:200])
        return time.monotonic() - started

    return list(pool.map(timed, indices))


def main() -> None:
    """Build the fleet, then measure the rounds."""
    base_url = sys.argv[1]
    rounds = int(sys.argv[2]) if len(sys.argv) > 2 else 4
    client = httpx.Client(base_url=base_url, timeout=10,
                          limits=httpx.Limits(max_connections=100))
    started = time.monotonic()
    build(client)
    print("built in", round(time.monotonic() - started, 1), "s", flush=True)

    def publish(index: int) -> httpx.Response:
        return client.post("/advisories", json={
            "advisory_id": f"P{index}", "package": PACKAGES[index % 100],
            "ranges": [{"introduced": "1.0.0", "fixed": "1.20.0"}], "severity": 50 + index % 50,
            "likelihood": 5, "day": 1}, headers={"Authorization": f"Bearer {FEED}",
                                                  "Idempotency-Key": f"p{index}"})

    def mixed(index: int) -> httpx.Response:
        ops = {"Authorization": f"Bearer {OPS}"}
        kind = index % 5
        if kind == 0:
            return client.get("/exposures", params={"limit": 500}, headers=ops)
        if kind == 1:
            return client.get("/summary", headers=ops)
        if kind == 2:
            deployment = DEPLOYMENTS[index % 300]
            return client.post(f"/deployments/{deployment}/scans", json={
                "day": 1, "packages": [{"package": p, "version": "1.5.0"} for p in PACKAGES[:30]]},
                headers={"Authorization": f"Bearer {SCANNER}", "Idempotency-Key": f"s{index}"})
        if kind == 3:
            return client.post("/releases", json={"package": PACKAGES[index % 100],
                                                   "version": f"2.0.{index}", "day": 1},
                               headers={"Authorization": f"Bearer {FEED}",
                                        "Idempotency-Key": f"r{index}"})
        return publish(10_000 + index)

    publishes, mix = [], []
    with ThreadPoolExecutor(50) as pool:
        for round_ in range(rounds):
            publishes += together(pool, publish, range(round_ * 50, round_ * 50 + 50))
            mix += together(pool, mixed, range(round_ * 50, round_ * 50 + 50))
    print("50 publishes at once:", spread(publishes), flush=True)
    print("50 mixed at once:", spread(mix), flush=True)
    client.close()


if __name__ == "__main__":
    main()
