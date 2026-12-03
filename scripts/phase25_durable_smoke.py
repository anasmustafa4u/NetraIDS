"""Verify durable capture recovery and load with isolated localhost servers.

Run from the repository root using its Python environment:
  python -m scripts.phase25_durable_smoke recovery /path/to/new-output
  python -m scripts.phase25_durable_smoke load /path/to/new-output
"""

import argparse
from contextlib import ExitStack, asynccontextmanager
import csv
from datetime import datetime, timedelta, timezone
from hashlib import sha256
from http.client import HTTPConnection
import json
import os
from pathlib import Path
import platform
import resource
import signal
import socket
import subprocess
import sys
from threading import Event
from time import monotonic, sleep, time
from urllib.parse import urlencode
from uuid import uuid4

from scripts.deployment_smoke import FLOW_COUNT, SmokeFailure, check, write_fixture


REPOSITORY = Path(__file__).resolve().parents[1]
LOAD_FLOWS = 100_000
READY_SECONDS = 30
JOB_SECONDS = 120
RETENTION_SECONDS = 60


def serve(directory, fd, name, pause):
    """Process entrypoint. Fault injection and the clock are confined to this app instance."""
    import api
    from src import analysis_job_store
    import uvicorn

    def barrier():
        (directory / f"{name}.paused").touch()
        Event().wait()

    def clock():
        return time() + int((directory / "clock-offset").read_text())

    api.job_manager._clock = clock
    if pause == "analysis":
        def suspend_pipeline(*_args, **_kwargs):
            barrier()
        api._run_detection_pipeline = suspend_pipeline
    elif pause == "publication":
        def suspend_publication(_store, paths):
            # Only synchronize the first staged artifact before interruption.
            analysis_job_store._sync_file(next(path for path in paths if path.suffix == ".csv"))
            barrier()
        analysis_job_store.DurableAnalysisStore.sync_results = suspend_publication

    original_lifespan = api.app.router.lifespan_context

    @asynccontextmanager
    async def measured_lifespan(app):
        async with original_lifespan(app):
            yield
        peak_rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        if sys.platform != "darwin":
            peak_rss *= 1024
        (directory / f"{name}.resources.json").write_text(json.dumps({"peak_rss_bytes": peak_rss}))

    api.app.router.lifespan_context = measured_lifespan
    uvicorn.run(api.app, fd=fd, workers=1, access_log=False)


def until(read, description, *, seconds=JOB_SECONDS):
    deadline = monotonic() + seconds
    while monotonic() < deadline:
        result = read()
        if result:
            return result
        sleep(0.05)
    raise SmokeFailure(f"Timed out waiting for {description}.")


class Server:
    def __init__(self, directory):
        self.directory = directory
        self.process = None
        self.listener = socket.socket()
        self.listener.bind(("127.0.0.1", 0))
        self.listener.listen()
        self.port = self.listener.getsockname()[1]
        (directory / "clock-offset").write_text("0")

    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.stop()
        self.listener.close()

    def start(self, name, *, pause="none"):
        check(self.process is None, "Stop the prior smoke process before restarting.")
        self.name = name
        env = {key: value for key, value in os.environ.items() if not key.startswith("NETRA_")}
        env.update(
            NETRA_DURABLE_JOBS="1",
            NETRA_RESULTS_DIR=str(self.directory / "results"),
            NETRA_MODEL_DIR=str(self.directory / "fixture" / "models"),
            NETRA_MODEL_LIFECYCLE_STATE=str(self.directory / "lifecycle.json"),
            NETRA_RESEARCH_CANDIDATES_DIR=str(self.directory / "no-research-candidates"),
        )
        with (self.directory / f"{name}.log").open("x") as log:
            fd = self.listener.fileno()
            self.process = subprocess.Popen(
                [sys.executable, "-m", "scripts.phase25_durable_smoke",
                 "_serve", str(self.directory), str(fd), name, pause],
                cwd=REPOSITORY, env=env, stdout=log, stderr=subprocess.STDOUT, pass_fds=(fd,),
            )

        def ready():
            check(self.process.poll() is None, f"Startup failed. See {self.directory / (name + '.log')}.")
            try:
                with self.connection(timeout=0.5) as conn:
                    conn.request("GET", "/readyz")
                    return conn.getresponse().status == 200
            except (OSError, TimeoutError):
                return False

        until(ready, "Uvicorn readiness", seconds=READY_SECONDS)

    def stop(self, *, crash=False):
        if self.process is None:
            return
        if crash:
            self.process.kill()
            check(self.process.wait(timeout=10) == -signal.SIGKILL, "The smoke server did not exit via SIGKILL.")
        else:
            self.process.terminate()
            try:
                self.process.wait(timeout=10)
            except subprocess.TimeoutExpired:
                self.process.kill()
                self.process.wait(timeout=10)
        self.process = None

    def pause_reached(self):
        until((self.directory / f"{self.name}.paused").is_file, "the injected crash point")

    def connection(self, *, timeout=5):
        return ClosingConnection("127.0.0.1", self.port, timeout=timeout)

    def expect(self, method, path, status=200, *, token=None, body=None, capture=None):
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        if body is not None:
            headers["Content-Type"] = "application/json"
            data = json.dumps(body).encode()
        else:
            if capture is not None:
                headers["Content-Type"] = "application/octet-stream"
            data = capture
        with self.connection() as conn:
            conn.request(method, path, body=data, headers=headers)
            response = conn.getresponse()
            content = response.read()
            accepted = {status} if isinstance(status, int) else status
            check(response.status in accepted, f"{method} {path} returned HTTP {response.status}, expected {status}.")
            if response.headers.get_content_type() == "application/json":
                return json.loads(content)
            return content

    def session(self):
        return self.expect("POST", "/jobs/session")["token"]

    def submit(self, token, submission, capture, *, filename="capture.csv", status=202):
        path = "/jobs?" + urlencode({"filename": filename, "submission_id": submission})
        return self.expect("POST", path, status, token=token, capture=capture)

    def partial_upload(self, token, submission, capture):
        conn = self.connection()
        try:
            conn.putrequest("POST", "/jobs?" + urlencode({"filename": "capture.csv", "submission_id": submission}))
            conn.putheader("Authorization", f"Bearer {token}")
            conn.putheader("Content-Type", "application/octet-stream")
            conn.putheader("Content-Length", str(len(capture)))
            conn.endheaders()
            conn.send(capture[:len(capture) // 2])
            until(lambda: self.upload_seen(token, submission, len(capture)), "a partially stored upload")
            return conn
        except BaseException:
            conn.close()
            raise

    def upload_seen(self, token, submission, size):
        status = self.expect("GET", f"/jobs/submissions/{submission}", {200, 404}, token=token)
        if status.get("state") == "uploading" and 0 < status.get("upload_bytes_received", 0) < size:
            return status

    def jobs(self, token):
        response = self.expect("GET", "/jobs", token=token)
        check(response["durable"], "The server did not enable durable storage.")
        return response["jobs"]

    def completed(self, token, job_id, flow_count):
        def read():
            status = self.expect("GET", f"/jobs/{job_id}", token=token)
            if status["state"] == "completed":
                return status["result"]
            check(status["state"] in {"queued", "running"},
                  f"Analysis reached {status['state']} before completing: {status.get('error')}")
        result = until(read, "capture completion")
        check(result["total_flows"] == flow_count, "The result flow count does not match the fixture.")
        return result

    def evidence(self, token, job_id):
        base = f"/jobs/{job_id}"
        summary = self.expect("GET", base + "/replay", token=token)
        first = self.expect("GET", base + "/replay/windows/0", token=token)
        final = self.expect("GET", base + f"/replay/windows/{summary['total_windows'] - 1}", token=token)
        repeated = self.expect("GET", base + "/replay/windows/0", token=token)
        check(first == repeated and first != final, "Replay failed to return the expected evidence.")
        download = self.expect("GET", base + "/download", token=token)
        replay = json.dumps(first, sort_keys=True, separators=(",", ":")).encode()
        return {"replay_sha256": sha256(replay).hexdigest(), "csv_sha256": sha256(download).hexdigest()}

    def directory_for(self, job_id):
        return self.directory / "results" / "jobs" / "durable-v1" / job_id


class ClosingConnection(HTTPConnection):
    def __enter__(self):
        return self

    def __exit__(self, *_exc):
        self.close()


def recover(server, capture):
    server.start("partial-upload")
    owner, other = server.session(), server.session()
    submission = str(uuid4())
    with server.partial_upload(owner, submission, capture):
        job_id = server.expect("GET", f"/jobs/submissions/{submission}", token=owner)["id"]
        server.stop(crash=True)
    server.start("upload-retry")
    recovered = server.expect("GET", f"/jobs/submissions/{submission}", token=owner)
    check(recovered["id"] == job_id and recovered["state"] == "interrupted" and not recovered["upload_committed"],
          "The interrupted upload did not remain recoverable under its original identifier.")
    check(server.submit(owner, submission, capture)["id"] == job_id, "Retry reserved a second job.")
    server.completed(owner, job_id, FLOW_COUNT)
    reference = server.evidence(owner, job_id)
    check(server.submit(owner, submission, capture)["id"] == job_id, "Completed submission was duplicated.")
    check([job["id"] for job in server.jobs(owner)] == [job_id], "A submission produced duplicate job records.")
    server.stop()

    committed_ids = []
    for pause in ("analysis", "publication"):
        server.start(pause, pause=pause)
        submission = str(uuid4())
        interrupted_id = server.submit(owner, submission, capture)["id"]
        committed_ids.append(interrupted_id)
        server.pause_reached()
        status = server.expect("GET", f"/jobs/submissions/{submission}", token=owner)
        check(status["state"] == "running" and status["upload_committed"], "The upload did not commit.")
        if pause == "publication":
            directory = server.directory_for(interrupted_id)
            check(status["stage"] == "publishing" and (directory / f"{interrupted_id}.csv").is_file(),
                  "The crash point did not reach partially synchronized publication.")
            for suffix in ("download", "replay"):
                server.expect("GET", f"/jobs/{interrupted_id}/{suffix}", {404, 409}, token=owner)
        server.stop(crash=True)
        server.start(f"{pause}-recovery")
        server.completed(owner, interrupted_id, FLOW_COUNT)
        check(server.submit(owner, submission, capture)["id"] == interrupted_id, "Recovery duplicated the job.")
        check(server.evidence(owner, interrupted_id) == reference, "Recovery changed the published evidence.")
        server.stop()

    server.start("ownership-and-retention")
    base = f"/jobs/{job_id}"
    check(len(server.jobs(owner)) == 3 and server.jobs(other) == [], "The capture list crossed owner boundaries.")
    for suffix in ("", "/replay", "/replay/windows/0", "/download"):
        server.expect("GET", base + suffix, 404, token=other)
    server.expect("PATCH", base + "/retention", 404, token=other, body={"seconds": RETENTION_SECONDS})
    server.expect("DELETE", base + "/result", 404, token=other)
    retention = server.expect("PATCH", base + "/retention", token=owner, body={"seconds": RETENTION_SECONDS})
    check(retention["retention_seconds"] == RETENTION_SECONDS and retention.get("expires_at"),
          "The result retention change was not returned.")
    server.stop()

    server.start("retention-restart")
    restored = server.expect("GET", base, token=owner)
    check(restored["expires_at"] == retention["expires_at"] and restored["retention_seconds"] == RETENTION_SECONDS,
          "The retention deadline changed on restart.")
    marked = server.directory / "clock-offset.next"
    marked.write_text(str(RETENTION_SECONDS + 1))
    marked.replace(server.directory / "clock-offset")
    check(job_id not in {job["id"] for job in server.jobs(owner)}, "Expired analysis remained in the job list.")
    check(not (server.directory_for(job_id) / f"{job_id}.csv").is_file()
          and not (server.directory_for(job_id) / f"{job_id}.sqlite3").is_file(), "Expiry left stored result artifacts.")
    for suffix in ("download", "replay"):
        server.expect("GET", base + "/" + suffix, {404, 410}, token=owner)

    removed = committed_ids[-1]
    server.expect("DELETE", f"/jobs/{removed}/result", 204, token=owner)
    check(not (server.directory_for(removed) / f"{removed}.csv").is_file()
          and not (server.directory_for(removed) / f"{removed}.sqlite3").is_file(),
          "Deletion left stored result artifacts.")
    server.stop()
    server.start("cleanup-restart")
    check([job["id"] for job in server.jobs(owner)] == committed_ids[:1], "Cleanup was not durable.")
    check(server.evidence(owner, committed_ids[0]) == reference, "Cleanup changed an unrelated retained result.")
    return {"crash_points": ["upload", "analysis", "publication"], "complete_outcomes": 3,
            "owner_isolation": True, "retention_and_deletion": True, "reference_evidence": reference}


def make_load_capture(source, target):
    with source.open(newline="", encoding="utf-8") as stream:
        reader = csv.DictReader(stream)
        fields = reader.fieldnames
        rows = list(reader)
    start = datetime(2025, 1, 1, 12, tzinfo=timezone.utc)
    with target.open("x", newline="", encoding="utf-8") as stream:
        writer = csv.DictWriter(stream, fields)
        writer.writeheader()
        for index in range(LOAD_FLOWS):
            row = rows[index % len(rows)].copy()
            row["Flow ID"] = f"synthetic-capacity-{index + 1}"
            row["Source Port"] = 1024 + index % (65_536 - 1024)
            row["Timestamp"] = (start + timedelta(minutes=index // 100, seconds=index % 60)).isoformat()
            writer.writerow(row)


def load(server, small_path):
    file = server.directory / "capture-100000.csv"
    make_load_capture(small_path, file)
    capture = file.read_bytes()
    server.start("load")
    token = server.session()
    started = monotonic()
    accepted = server.submit(token, str(uuid4()), capture, filename=file.name)
    submitted = monotonic()
    server.completed(token, accepted["id"], LOAD_FLOWS)
    finished = monotonic()
    server.evidence(token, accepted["id"])
    server.stop()
    resources = json.loads((server.directory / "load.resources.json").read_text())

    server.start("backpressure")
    small = small_path.read_bytes()
    started_pressure = monotonic()
    with ExitStack() as uploads:
        for _ in range(2):
            uploads.enter_context(server.partial_upload(token, str(uuid4()), small))
        server.submit(token, str(uuid4()), small, status=429)
        for _ in range(3):
            another_owner = server.session()
            uploads.enter_context(server.partial_upload(another_owner, str(uuid4()), small))
        server.submit(server.session(), str(uuid4()), small, status=429)
    return {
        "flows": LOAD_FLOWS,
        "sha256": sha256(capture).hexdigest(),
        "upload_and_admission_ms": round((submitted - started) * 1000, 1),
        "submission_to_completed_ms": round((finished - started) * 1000, 1),
        "worker_peak_rss_bytes": resources["peak_rss_bytes"],
        "backpressure": {"per_owner": 429, "global": 429, "reserved_uploads": 5,
                         "elapsed_ms": round((monotonic() - started_pressure) * 1000, 1)},
    }


def main():
    if sys.argv[1:2] == ["_serve"]:
        directory, fd, name, pause = sys.argv[2:]
        serve(Path(directory), int(fd), name, pause)
        return
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("mode", choices=("recovery", "load"))
    parser.add_argument("directory", type=Path, help="fresh directory for logs and the measurement receipt")
    args = parser.parse_args()
    if os.name != "posix":
        parser.error("The durable smoke harness requires POSIX file locking and SIGKILL.")
    directory = args.directory.resolve()
    try:
        directory.mkdir(mode=0o700)
        fixture = directory / "fixture"
        write_fixture(fixture)
        with Server(directory) as server:
            if args.mode == "recovery":
                result = recover(server, (fixture / "capture.csv").read_bytes())
            else:
                result = load(server, fixture / "capture.csv")
    except (SmokeFailure, OSError, KeyError) as exc:
        parser.exit(1, f"Durable smoke failed: {exc}\nSee logs in {directory}.\n")
    result["environment"] = {
        "platform": platform.system(), "architecture": platform.machine(),
        "kernel": platform.release(), "python": platform.python_version(),
        "uvicorn_workers": 1,
    }
    formatted = json.dumps(result, indent=2)
    (directory / "receipt.json").write_text(formatted + "\n")
    print(formatted)


if __name__ == "__main__":
    main()
