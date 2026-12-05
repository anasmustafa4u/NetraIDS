"""Generate synthetic flows and verify a running NetraIDS deployment."""

import argparse
from concurrent.futures import ThreadPoolExecutor
import csv
from datetime import datetime, timedelta, timezone
import json
import os
from pathlib import Path
from time import monotonic, sleep
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import Request, urlopen


FLOW_COUNT = 8
BROWSER_FLOW_COUNT = 10_000
REPLAY_WINDOWS = 3
TIMEOUT = 60


class SmokeFailure(RuntimeError):
    pass


def check(condition, message):
    if not condition:
        raise SmokeFailure(message)


def write_fixture(directory):
    import joblib
    import pandas as pd
    from sklearn.ensemble import IsolationForest, RandomForestClassifier
    from sklearn.preprocessing import StandardScaler

    models = directory / "models"
    capture = directory / "capture.csv"
    check(not capture.exists() and not models.exists(), "Fixture paths already exist. Use a fresh directory.")
    models.mkdir(parents=True)

    features = ["Flow Duration", "Total Fwd Packets"]
    training = pd.DataFrame(
        [(100 + 10 * i, 2 + i % 3) for i in range(20)]
        + [(5000 + 150 * i, 50 + i) for i in range(20)],
        columns=features,
        dtype="float32",
    )
    baseline = {"feature_columns": features, "medians": training.median().to_dict()}
    forest = RandomForestClassifier(n_estimators=12, max_depth=4, random_state=42, n_jobs=1)
    forest.fit(training, ["BENIGN"] * 20 + ["DDoS"] * 20)
    joblib.dump({**baseline, "model": forest}, models / "random_forest.joblib")

    benign = training.iloc[:20]
    scaler = StandardScaler().fit(benign)
    isolation = IsolationForest(n_estimators=12, random_state=42, n_jobs=1).fit(scaler.transform(benign))
    joblib.dump({**baseline, "model": isolation, "scaler": scaler}, models / "isolation_forest.joblib")

    with capture.open("x", newline="", encoding="utf-8") as stream:
        writer = csv.writer(stream)
        writer.writerow([
            "Flow ID", "Source IP", "Destination IP", "Source Port", "Destination Port", "Protocol",
            "Timestamp", *features, "Total Backward Packets", "Label",
        ])
        for index, minute in enumerate([0, 0, 1, 1, 1, 4, 4, 4]):
            flagged = index < 4
            source_host = 10 + index // 2 if flagged else 10 + index
            writer.writerow([
                f"synthetic-{index + 1}", f"198.51.100.{source_host}", "192.0.2.25",
                50100 + index, 443, 6, f"2025-01-01T12:{minute:02}:0{index}Z",
                5000 + 150 * index if flagged else 100 + 10 * index,
                50 + index if flagged else 2 + index % 3,
                1 if flagged else 2, "DDoS" if flagged else "BENIGN",
            ])
    print(f"Wrote synthetic models and an {FLOW_COUNT}-flow capture under {directory}", flush=True)


def write_browser_capture(directory, *, flow_count=BROWSER_FLOW_COUNT, filename="capture-performance.csv"):
    """Expand the eight sample flows into occupied UTC minutes with distinct flow IDs."""
    with (directory / "capture.csv").open(newline="", encoding="utf-8") as source:
        reader = csv.DictReader(source)
        fields = reader.fieldnames
        sample = list(reader)
    start = datetime(2025, 1, 1, 12, tzinfo=timezone.utc)
    with (directory / filename).open("x", newline="", encoding="utf-8") as destination:
        writer = csv.DictWriter(destination, fields)
        writer.writeheader()
        for index in range(flow_count):
            row = sample[index % len(sample)].copy()
            row["Flow ID"] = f"synthetic-performance-{index + 1}"
            row["Source Port"] = 40_000 + index % 20_000
            observed = start + timedelta(minutes=index // 100, seconds=index % 60)
            row["Timestamp"] = observed.isoformat().replace("+00:00", "Z")
            writer.writerow(row)
    print(f"Wrote a {flow_count:,}-flow browser benchmark capture under {directory}", flush=True)


def request(url, path, *, method="GET", token=None, data=None):
    headers = {}
    if token is not None:
        headers["Authorization"] = f"Bearer {token}"
    if data is not None:
        headers["Content-Type"] = "application/octet-stream"
    message = Request(f"{url.rstrip('/')}{path}", data=data, headers=headers, method=method)
    try:
        response = urlopen(message, timeout=5)
    except HTTPError as exc:
        response = exc
    with response:
        check(bool(response.headers.get("X-Request-ID")), "A response is missing its request ID.")
        content = response.read()
        payload = json.loads(content) if response.headers.get_content_type() == "application/json" else content.decode()
        return response.code, payload


def wait_ready(url):
    deadline = monotonic() + TIMEOUT
    while monotonic() < deadline:
        try:
            live, _ = request(url, "/livez")
            ready, detail = request(url, "/readyz")
            if live == 200 and ready == 200 and detail["status"] == "ready":
                return
        except (URLError, TimeoutError, ConnectionError):
            pass
        sleep(0.25)
    raise SmokeFailure("Deployment did not become ready before the timeout.")


def new_session(url):
    code, data = request(url, "/jobs/session", method="POST")
    check(code == 200, f"Session creation returned HTTP {code}.")
    return data["token"]


def wait_for_result(url, token, job_id, *, expected_flows=FLOW_COUNT):
    deadline = monotonic() + TIMEOUT
    while monotonic() < deadline:
        code, job = request(url, f"/jobs/{job_id}", token=token)
        check(code == 200, f"Job polling returned HTTP {code}.")
        if job["state"] == "completed":
            result = job["result"]
            check(result["total_flows"] == expected_flows, "Completed job returned an unexpected flow count.")
            return result
        check(job["state"] not in {"failed", "canceled"}, f"Analysis ended in state {job['state']}.")
        sleep(0.2)
    raise SmokeFailure("An accepted analysis did not complete before the timeout.")


def verify_replay(url, token, job_id):
    path = f"/jobs/{job_id}/replay"
    code, replay = request(url, path, token=token)
    check(
        code == 200 and replay["total_windows"] == REPLAY_WINDOWS and replay["timed_flows"] == FLOW_COUNT,
        "Replay did not contain three indexed windows covering all fixture flows.",
    )
    code, first = request(url, f"{path}/windows/0", token=token)
    last_code, last = request(url, f"{path}/windows/2", token=token)
    repeat_code, repeated = request(url, f"{path}/windows/0", token=token)
    check(
        code == last_code == repeat_code == 200 and first != last and first == repeated,
        "Seeking away and back did not reproduce the same replay evidence.",
    )


def load(url, capture, requests, session_file=None):
    wait_ready(url)
    content = capture.read_bytes()
    filename = urlencode({"filename": capture.name})
    tokens = [new_session(url) for _ in range(requests)]
    started = monotonic()

    def submit(token):
        code, job = request(url, f"/jobs?{filename}", method="POST", token=token, data=content)
        if code == 429:
            return None
        check(code == 202, f"Capture submission returned unexpected HTTP {code}.")
        wait_for_result(url, token, job["id"])
        return token, job["id"]

    with ThreadPoolExecutor(max_workers=requests) as pool:
        completed = [session for session in pool.map(submit, tokens) if session is not None]
    check(bool(completed), "No job was accepted during the load check.")
    token, job_id = completed[0]
    verify_replay(url, token, job_id)
    code, metrics = request(url, "/metrics")
    check(code == 200 and isinstance(metrics, str), f"Metrics returned HTTP {code} or an invalid body.")
    prefix = 'netra_analysis_outcomes_total{state="completed"} '
    published = next((line.removeprefix(prefix) for line in metrics.splitlines() if line.startswith(prefix)), "0")
    check(int(published) >= len(completed), "Metrics did not track completed jobs.")
    wait_ready(url)

    if session_file is not None:
        descriptor = os.open(session_file, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(descriptor, "w", encoding="utf-8") as stream:
            json.dump({"token": token, "job_id": job_id}, stream)

    print(json.dumps({
        "submitted": requests,
        "completed": len(completed),
        "backpressured": requests - len(completed),
        "elapsed_seconds": round(monotonic() - started, 3),
    }), flush=True)


def recover(url, capture, session_file):
    wait_ready(url)
    previous = json.loads(session_file.read_text(encoding="utf-8"))
    code, _ = request(url, f"/jobs/{previous['job_id']}", token=previous["token"])
    check(code == 401, "The process still recognizes a session issued before restart.")
    load(url, capture, 1)
    print("Restart recovery passed. The old session was rejected and fresh replay evidence was available.", flush=True)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    fixture = commands.add_parser("fixture", help="write test-only model artifacts and capture")
    fixture.add_argument("directory", type=Path)
    fixture.add_argument("--browser-benchmark", action="store_true", help="also write capture-performance.csv")
    exercise = commands.add_parser("load", help="submit and verify a bounded concurrent batch")
    exercise.add_argument("--requests", type=int, choices=range(1, 13), default=8)
    recovery = commands.add_parser("recover", help="verify session isolation and fresh analysis after a restart")
    for command in (exercise, recovery):
        command.add_argument("--url", required=True)
        command.add_argument("--capture", type=Path, required=True)
        command.add_argument("--session-file", type=Path, required=command is recovery)
    options = parser.parse_args()

    try:
        if options.command == "fixture":
            write_fixture(options.directory)
            if options.browser_benchmark:
                write_browser_capture(options.directory)
        elif options.command == "load":
            load(options.url, options.capture, options.requests, options.session_file)
        else:
            recover(options.url, options.capture, options.session_file)
    except (SmokeFailure, OSError) as exc:
        parser.exit(1, f"Deployment smoke failed: {exc}\n")


if __name__ == "__main__":
    main()
