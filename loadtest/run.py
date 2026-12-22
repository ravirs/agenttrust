"""Measure the time a guard adds, and how fast the kill switch takes effect under that load.

Calls start on a fixed schedule and are timed from their scheduled start, so a slow answer cannot
hide the delay it causes for the calls behind it.
"""

import argparse
import json
import os
import secrets
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from statistics import quantiles

import httpx

from agenttrust.config import Settings
from agenttrust_sdk import ActionDenied, AgentTrust


def main() -> None:
    parser = argparse.ArgumentParser()
    parser.add_argument("--url", default=os.environ.get("AGENTTRUST_URL", "http://localhost:8700"))
    parser.add_argument("--rate", type=int, default=50)
    parser.add_argument("--seconds", type=int, default=40)
    parser.add_argument("--json", type=Path)
    args = parser.parse_args()
    tokens = json.loads((Settings.from_env().data_dir / "demo-credentials.json").read_text())
    admin = httpx.Client(base_url=args.url, headers={"Authorization": f"Bearer {tokens['ada']}"})

    def new_agent():
        agent_id = f"load-{secrets.token_hex(5)}"
        r = admin.post("/v1/agents", json={
            "id": agent_id, "name": "Load test agent", "owner": "Load test", "purpose": "Load test",
            "environment": "test", "tier": "trusted",
            "allowed_tools": ["order.lookup", "refund.create"]})
        r.raise_for_status()
        return agent_id, AgentTrust(args.url, r.json()["key"])

    agent_id, trust = new_agent()
    started = threading.local()
    waits: list[float] = []

    @trust.guard("order.lookup", resource="order_id")
    def lookup(order_id):
        waits.append(time.perf_counter() - started.at)

    @trust.guard("refund.create", resource="order_id")
    def refund(order_id, amount_cents):
        waits.append(time.perf_counter() - started.at)

    failures = []

    def one(i, due):
        time.sleep(max(0, due - time.perf_counter()))
        started.at = due
        try:
            lookup(f"A-{i}") if i % 4 else refund(f"A-{i}", 1)
        except Exception as exc:  # noqa: BLE001 - counted and reported
            failures.append(repr(exc))

    total = args.rate * args.seconds
    switch_times = []

    def kill_switch_trials():
        """The time from asking for a suspension to a call being denied, in the busy service."""
        for _ in range(20):
            other_id, other = new_agent()
            probe = other.guard("order.lookup")(lambda: None)
            probe()
            begin = time.perf_counter()
            admin.post(f"/v1/agents/{other_id}/suspend", json={"reason": "load test"}).raise_for_status()
            try:
                probe()
                failures.append("a suspended agent ran a tool")
            except ActionDenied:
                switch_times.append(time.perf_counter() - begin)
            time.sleep(args.seconds / 25)

    start = time.perf_counter() + 0.5
    trials = threading.Thread(target=kill_switch_trials)
    trials.start()
    with ThreadPoolExecutor(64) as pool:
        for i in range(total):
            pool.submit(one, i, start + i / args.rate)
    trials.join()

    r = admin.get("/v1/audit", params={"subject": f"agent:{agent_id}", "limit": 1})
    r.raise_for_status()
    from agenttrust.db import connect

    with connect(Settings.from_env().database_url) as conn:
        recorded = conn.execute(
            "SELECT count(*) AS n FROM decisions WHERE agent_id = %s", (agent_id,)).fetchone()["n"]
    cuts = quantiles(waits, n=100)
    report = {
        "rate_per_second": args.rate, "calls": total, "ran": len(waits), "failures": len(failures),
        "decisions_recorded": recorded,
        "added_ms": {"p50": round(cuts[49] * 1e3, 1), "p95": round(cuts[94] * 1e3, 1),
                     "p99": round(cuts[98] * 1e3, 1), "max": round(max(waits) * 1e3, 1)},
        "kill_switch_ms": {"trials": len(switch_times), "max": round(max(switch_times) * 1e3, 1)},
    }
    print(json.dumps(report, indent=2))
    if failures:
        print(failures[:3])
    if args.json:
        args.json.write_text(json.dumps(report, indent=2))


if __name__ == "__main__":
    main()
