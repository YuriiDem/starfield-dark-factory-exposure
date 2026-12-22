"""Measure the running service against spec §2's limits (not a pytest check).

    python tests/service/measure_load.py <base-url> <challenge-test-folder> <stage> [<container>]

1. Plays the largest quarter `world_1.largest()` allows through the challenge's simulator of
   `<stage>` (`world_<stage>.py`) and reports the slowest response.
2. Sends 50 requests at a time (reads and writes mixed; from stage 3 on, half the reads ask
   for an earlier day with `as_of`) on top of that state and reports the latency spread.
3. With a container name: kills the container (SIGKILL), starts it, and reports the time to
   the first healthy response and whether the export is unchanged.
4. From stage 4, right after that restart: 50 reads of 50 different past days at once, for
   exposure pages, summaries, and both as known a few days later.
"""
from __future__ import annotations

import importlib
import statistics
import subprocess
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import httpx


def play_quarter(base_url: str, world, sizes: dict) -> dict:
    """Phase 1: the largest quarter, sequentially, as the scorer plays it."""
    quarter = world.make_quarter(11, **sizes)
    service = world.Http(base_url)
    started = time.monotonic()
    played = world.World(quarter, service)
    played.play()
    world.audit(played)
    result = {"days": played.result.days, "calls": service.calls,
              "slowest_s": round(service.slowest, 3), "loss": played.result.loss,
              "seconds": round(time.monotonic() - started, 1)}
    service.close()
    return {"result": result, "world": played}


def burst(base_url: str, played, rounds: int = 20, past_reads: bool = False,  # pylint: disable=too-many-arguments
          known_reads: bool = False) -> dict:
    """Phase 2: batches of 50 requests released together by a barrier, over one shared
    connection pool, as the challenge's checks send them."""
    ops, feed, scanner = played.ops, played.feed, played.scanner
    day = played.accepted
    deployments = sorted(played.deployments)
    client = httpx.Client(base_url=base_url, timeout=5,
                          limits=httpx.Limits(max_connections=100))

    def past(index: int) -> dict:
        if not past_reads or index % 2 == 0:
            return {}
        as_of = (index * 37) % (day + 1)
        if known_reads and index % 4 == 1:          # also as known a few days later
            return {"as_of": as_of, "known": min(day, as_of + 3)}
        return {"as_of": as_of}

    def request(index: int) -> httpx.Response:
        kind, deployment = index % 5, deployments[index % len(deployments)]
        if kind == 0:
            return client.get("/exposures", params={"limit": 500, **past(index)},
                              headers={"Authorization": f"Bearer {ops}"})
        if kind == 1:
            return client.get("/summary", params=past(index),
                              headers={"Authorization": f"Bearer {ops}"})
        if kind == 2:
            return client.get(f"/deployments/{deployment}",
                              params={k: v for k, v in past(index).items() if k != "known"},
                              headers={"Authorization": f"Bearer {ops}"})
        if kind == 3:
            packages = [{**played.named(p), "version": v} for p, v in
                        sorted((played.reported[deployment] or {}).items())]
            return client.post(f"/deployments/{deployment}/scans",
                               json={"day": day, "packages": packages},
                               headers={"Authorization": f"Bearer {scanner}",
                                        "Idempotency-Key": f"burst-scan-{index}"})
        return client.post("/releases", json={
            "package": "zz-load", "version": f"1.0.{index}", "day": day},
            headers={"Authorization": f"Bearer {feed}",
                     "Idempotency-Key": f"burst-release-{index}"})

    def timed(index: int, barrier: threading.Barrier) -> float:
        barrier.wait()
        started = time.monotonic()
        resp = request(index)
        assert resp.status_code in (200, 201), (resp.status_code, resp.text[:200])
        return time.monotonic() - started

    times = []
    with ThreadPoolExecutor(50) as pool:
        for round_ in range(rounds):
            barrier = threading.Barrier(50)
            times += pool.map(lambda i, b=barrier: timed(i, b),
                              range(round_ * 50, (round_ + 1) * 50))
    client.close()
    times.sort()
    return {"requests": len(times), "p50_s": round(statistics.median(times), 3),
            "p99_s": round(times[int(len(times) * 0.99) - 1], 3), "max_s": round(times[-1], 3)}


def cold(base_url: str, played) -> dict:
    """Phase 4 (right after a restart): 50 reads of 50 different past days at once, per kind
    of read; the slowest of each."""
    ops, day = played.ops, played.accepted
    client = httpx.Client(base_url=base_url, timeout=5, limits=httpx.Limits(max_connections=100))
    kinds = {
        "pages": lambda d: client.get("/exposures", params={"limit": 500, "as_of": d},
                                      headers={"Authorization": f"Bearer {ops}"}),
        "summaries": lambda d: client.get("/summary", params={"as_of": d},
                                          headers={"Authorization": f"Bearer {ops}"}),
        "known summaries": lambda d: client.get(
            "/summary", params={"as_of": d, "known": min(day, d + 3)},
            headers={"Authorization": f"Bearer {ops}"}),
        "known pages": lambda d: client.get(
            "/exposures", params={"limit": 500, "as_of": d, "known": min(day, d + 5)},
            headers={"Authorization": f"Bearer {ops}"}),
    }
    found = {}
    with ThreadPoolExecutor(50) as pool:
        for offset, (name, read) in enumerate(kinds.items()):
            barrier = threading.Barrier(50)

            def timed(index: int, read=read, barrier=barrier) -> float:
                barrier.wait()
                started = time.monotonic()
                resp = read(max(0, day - 1 - offset * 50 - index) % (day + 1))
                assert resp.status_code == 200, (resp.status_code, resp.text[:200])
                return time.monotonic() - started

            found[name] = round(max(pool.map(timed, range(50))), 3)
    client.close()
    return found


def kill_and_start(base_url: str, container: str) -> dict:
    """Phase 3: SIGKILL, start, time to healthy, export unchanged."""
    before = httpx.get(f"{base_url}/_test/export", timeout=30).json()
    subprocess.run(["docker", "kill", "-s", "KILL", container], check=True,
                   capture_output=True)
    started = time.monotonic()
    subprocess.run(["docker", "start", container], check=True, capture_output=True)
    while True:
        try:
            if httpx.get(f"{base_url}/health", timeout=2).status_code == 200:
                break
        except httpx.HTTPError:
            pass
        time.sleep(0.1)
    healthy = time.monotonic() - started
    after = httpx.get(f"{base_url}/_test/export", timeout=30).json()
    return {"healthy_after_s": round(healthy, 2), "export_unchanged": before == after,
            "journal_lines": len(before["retries"])}


def main() -> None:
    """Run the phases and print what they measured."""
    base_url, folder, stage = sys.argv[1], sys.argv[2], sys.argv[3]
    sys.path.insert(0, folder)
    world = importlib.import_module(f"world_{stage}")
    sizes = (world if hasattr(world, "largest") else importlib.import_module("world_1")).largest()
    quarter = play_quarter(base_url, world, sizes)
    print("quarter:", quarter["result"], flush=True)
    print("burst:", burst(base_url, quarter["world"], past_reads=int(stage) >= 3,
                          known_reads=int(stage) >= 4), flush=True)
    if len(sys.argv) > 4:
        print("restart:", kill_and_start(base_url, sys.argv[4]), flush=True)
        if int(stage) >= 4:
            print("cold after restart (max s):", cold(base_url, quarter["world"]), flush=True)


if __name__ == "__main__":
    main()
