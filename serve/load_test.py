"""Load test /predict. Usage: python serve/load_test.py <label>  (e.g. 1-replica)

Appends one row per concurrency level to results/load_test.csv.
"""
import csv
import http.client
import json
import statistics
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

HOST, PORT = "127.0.0.1", 8080
CONCURRENCY = [1, 10, 50]
REQUESTS = 2000
BODY = json.dumps({"techniques": ["T1566.001", "T1059.001", "T1486", "T1078", "T1027"]})
local = threading.local()


def one_request(_):
    start = time.perf_counter()
    try:
        if not hasattr(local, "conn"):
            local.conn = http.client.HTTPConnection(HOST, PORT, timeout=30)
        local.conn.request("POST", "/predict", BODY, {"Content-Type": "application/json"})
        reply = local.conn.getresponse()
        reply.read()
        ok, server = reply.status == 200, reply.getheader("X-Served-By")
    except (OSError, http.client.HTTPException):
        local.__dict__.pop("conn", None)
        ok, server = False, None
    return ok, (time.perf_counter() - start) * 1000, server


def main():
    label = sys.argv[1] if len(sys.argv) > 1 else "unlabelled"
    out = Path("results/load_test.csv")
    new_file = not out.exists()
    with out.open("a", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        if new_file:
            writer.writerow(["label", "concurrency", "requests", "errors", "requests_per_s",
                             "p50_ms", "p95_ms", "replicas_seen"])
        for level in CONCURRENCY:
            start = time.perf_counter()
            with ThreadPoolExecutor(level) as pool:
                results = list(pool.map(one_request, range(REQUESTS)))
            seconds = time.perf_counter() - start
            times = [ms for ok, ms, _ in results if ok]
            if len(times) < 2:
                raise SystemExit("ERROR: requests are failing. Is the service running?")
            cuts = statistics.quantiles(times, n=100)
            row = [label, level, REQUESTS, REQUESTS - len(times), round(len(times) / seconds, 1),
                   round(cuts[49], 1), round(cuts[94], 1), len({s for ok, _, s in results if ok})]
            writer.writerow(row)
            print(f"concurrency {level}: {row[4]} req/s, p50 {row[5]} ms, p95 {row[6]} ms, "
                  f"errors {row[3]}, replicas {row[7]}")


if __name__ == "__main__":
    main()
