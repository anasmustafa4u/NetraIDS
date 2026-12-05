"""Measure concurrent evidence and replay reads on a local synthetic deployment."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import closing
from hashlib import sha256
import json
from pathlib import Path
import platform
import sqlite3
import subprocess
from threading import Barrier, Event
from time import perf_counter
from urllib.parse import urlencode

from scripts.deployment_smoke import check, write_browser_capture, write_fixture
from scripts.phase36_review import deployment
from scripts.phase37_baseline import ROOT, build_profile, source_inventory, time_job, timings


FLOW_COUNT = 100_000
REVIEWERS = 4
WARMUPS = 4
ROUNDS = 20
POLL_SECONDS = 0.15
FILTERS = {
    "start": "2025-01-01T12:00:00Z",
    "end": "2025-01-01T12:40:00Z",
    "source_ip": "198.51.100.10",
    "sort": "event_time",
    "paging": "cursor",
    "limit": 100,
}


def read_scope(client, base, token):
    page_path = base + "/flows?" + urlencode(FILTERS)
    first = client.request(page_path, token=token)
    check(first["total"] == 1000 and len(first["rows"]) == 100, "Unexpected endpoint and time scope.")
    check(first["next_cursor"], "The first evidence page has no continuation.")
    page_path += "&" + urlencode({"cursor": first["next_cursor"]})
    second = client.request(page_path, token=token)
    check(len(second["rows"]) == 100 and second["offset"] == 100, "The cursor did not reach page two.")
    replay_path = base + "/replay/windows/15"
    first_window = client.request(replay_path, token=token)
    check(first_window["window"]["flow_count"] == 100, "Unexpected replay window scope.")
    return token, {"evidence_page": (page_path, second), "replay_window": (replay_path, first_window)}


def read_and_measure(client, token, path, expected):
    start = perf_counter()
    actual = client.request(path, token=token)
    elapsed = (perf_counter() - start) * 1000
    check(actual == expected, "A concurrent request changed the expected evidence.")
    return elapsed


def measure_api(client, reviewers):
    gate = Barrier(len(reviewers), timeout=15)

    def exercise(reviewer):
        token, paths = reviewer
        samples = {name: [] for name in paths}
        for index in range(WARMUPS + ROUNDS):
            for name, (path, payload) in paths.items():
                gate.wait()
                elapsed = read_and_measure(client, token, path, payload)
                if index >= WARMUPS:
                    samples[name].append(elapsed)
        return samples

    with ThreadPoolExecutor(len(reviewers)) as pool:
        results = list(pool.map(exercise, reviewers))
    return {
        name: timings([value for reviewer in results for value in reviewer[name]])
        for name in results[0]
    }


def measure_browser(client, reviewers, capture, output):
    stopped = Event()

    def exercise(reviewer):
        token, paths = reviewer
        requests = 0
        while not stopped.is_set():
            for path, payload in paths.values():
                read_and_measure(client, token, path, payload)
                requests += 1
            stopped.wait(POLL_SECONDS)
        return requests

    log = output / "browser.log"
    with ThreadPoolExecutor(len(reviewers)) as pool:
        load = [pool.submit(exercise, reviewer) for reviewer in reviewers]
        try:
            with log.open("x") as stream:
                subprocess.run([
                    "node", "scripts/browser_smoke.mjs", "--url", client.url, "--capture", str(capture),
                    "--measure", "--phase38",
                ], cwd=ROOT, stdout=stream, stderr=subprocess.STDOUT, check=True, timeout=120)
        finally:
            stopped.set()
        request_counts = [work.result() for work in load]
    lines = log.read_text().splitlines()
    measurement = next(json.loads(line) for line in lines
                       if line.startswith('{"kind":"netra_browser_motion_measurement"'))
    check(measurement["capture"]["timed_flows"] == FLOW_COUNT, "Browser reported a different workload.")
    check(any("resets its cursor" in line for line in lines), "The browser did not verify cursor navigation.")
    return {
        "environment": measurement["environment"],
        "replay_seek": measurement["replay_seek"],
        "background_requests_by_reviewer": request_counts,
        "verified_cursor_navigation": True,
    }


def run(output):
    output.mkdir(mode=0o700)
    demo = output / "demo"
    write_fixture(demo)
    capture = demo / "capture-reviewer.csv"
    write_browser_capture(demo, flow_count=FLOW_COUNT, filename=capture.name)
    capture_bytes = capture.read_bytes()
    models = demo / "models"
    build = build_profile(ROOT / "frontend", output)
    with deployment(ROOT, output / "frontend-dist", models, output / "state", output / "api.log") as client:
        jobs = [time_job(client, capture_bytes, {"flows": FLOW_COUNT, "job_poll_interval_ms": 100})
                for _ in range(REVIEWERS)]
        reviewers = [read_scope(client, base, token) for base, token, _ in jobs]
        pages = [paths["evidence_page"][1] for _, paths in reviewers]
        check(len({page["snapshot_ref"] for page in pages}) == REVIEWERS, "Private snapshot scopes were reused.")
        check(all(page["rows"] == pages[0]["rows"] for page in pages), "Reviewer copies disagree on evidence.")
        api = measure_api(client, reviewers)
        browser = measure_browser(client, reviewers[:REVIEWERS - 1], capture, output)
    job_id = jobs[0][0].rsplit("/", 1)[1]
    stored = output / "state/jobs/durable-v1" / job_id
    evidence = stored / f"{job_id}.sqlite3"
    with closing(sqlite3.connect(f"{evidence.as_uri()}?mode=ro", uri=True)) as db:
        page_size = db.execute("PRAGMA page_size").fetchone()[0]
    receipt = {
        "schema": "netraids-phase38-reviewers-v1",
        "environment": {"python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
                        "system": platform.platform(), "server": "One Uvicorn worker on loopback"},
        "script_sha256": sha256(Path(__file__).read_bytes()).hexdigest(),
        "browser_script_sha256": sha256((ROOT / "scripts/browser_smoke.mjs").read_bytes()).hexdigest(),
        "source_inventory": source_inventory(ROOT),
        "frontend_build": build,
        "flows_per_reviewer": FLOW_COUNT,
        "capture_sha256": sha256(capture_bytes).hexdigest(),
        "model_sha256": {path.name: sha256(path.read_bytes()).hexdigest()
                         for path in sorted(models.glob("*.joblib"))},
        "private_reviewer_sessions": REVIEWERS,
        "query_cache": "Warm counts and repeated page and replay window after priming each reviewer scope",
        "queue": "Four initial uploads completed before API timings. Browser uploaded its own copy before timed seeks.",
        "filters": FILTERS,
        "replay_window_index": 15,
        "warmup_rounds": WARMUPS,
        "measured_rounds": ROUNDS,
        "matched_rows": pages[0]["total"],
        "page_sha256": sha256(json.dumps(pages[0]["rows"], sort_keys=True).encode()).hexdigest(),
        "stored_result": {"sqlite_page_bytes": page_size, "sqlite_bytes": evidence.stat().st_size,
                          "csv_bytes": (stored / f"{job_id}.csv").stat().st_size},
        "api": api,
        "browser": {**browser, "reviewer_pause_seconds": POLL_SECONDS},
        "budgets": {"evidence_page_p95_ms": 50, "keyboard_seek_p95_ms": 125},
    }
    receipt["met_budgets"] = {
        "evidence_page": api["evidence_page"]["p95_ms"] <= receipt["budgets"]["evidence_page_p95_ms"],
        "keyboard_seek": browser["replay_seek"]["p95_ms"] <= receipt["budgets"]["keyboard_seek_p95_ms"],
    }
    (output / "reviewers.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    print(f"Measured {REVIEWERS} reviewer sessions. See {output / 'reviewers.json'}.")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=lambda value: Path(value).resolve(), help="Fresh output directory")
    run(parser.parse_args().output)
