"""Rehearse a durable upgrade, backup restore, and OCSF delivery on localhost."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import contextmanager
from hashlib import sha256
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import math
import os
from pathlib import Path
import platform
import re
import socket
import subprocess
import sys
from threading import Thread
from time import perf_counter
from urllib.parse import urlencode
from uuid import uuid4

from jsonschema.validators import validator_for

from scripts.deployment_smoke import BROWSER_FLOW_COUNT, check, write_browser_capture, write_fixture
from scripts.phase25_durable_smoke import ClosingConnection, until
from src.durable_backup import create_backup, restore_backup
from src.siem_export import OCSF_PROFILE


ROOT = Path(__file__).resolve().parents[1]
PROFILE_SCHEMA = ROOT / "benchmarks/ocsf-1.4.0-netraids-v1.schema.json"
UPSTREAM_SHA256 = "b1fde68699d2b0413843a4dd0c918983f74274410a2ffc08ceea316246e3053c"
OPERATOR_TOKEN = "isolated-phase35-operator"
COLLECTOR_TOKEN = "isolated-phase35-collector"
PRIVATE_NOTE = "Phase 35 private review fixture"
QUEUE_SAMPLE_JOBS = 6
EVIDENCE_SAMPLES = 20
SERVE = """
from contextlib import asynccontextmanager
import json, resource, sys, uvicorn
from pathlib import Path
import api

original_lifespan = api.app.router.lifespan_context

@asynccontextmanager
async def measured_lifespan(app):
    async with original_lifespan(app):
        yield
    rss = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
    Path(sys.argv[2]).write_text(json.dumps(rss if sys.platform == "darwin" else rss * 1024))

api.app.router.lifespan_context = measured_lifespan
uvicorn.run(api.app, fd=int(sys.argv[1]), workers=1, access_log=False)
"""


def digest(data):
    return sha256(data).hexdigest()


def percentile(samples, quantile):
    return sorted(samples)[math.ceil(len(samples) * quantile) - 1]


class Collector(ThreadingHTTPServer):
    def __init__(self, validators):
        super().__init__(("127.0.0.1", 0), CollectorRequest)
        self.validators = validators
        self.attempts = []
        self.findings = {}
        self.errors = []


class CollectorRequest(BaseHTTPRequestHandler):
    def log_message(self, *_args):
        pass

    def do_POST(self):
        try:
            check(self.path == "/findings", "The collector received an unexpected path.")
            check(self.headers["Authorization"] == f"Bearer {COLLECTOR_TOKEN}", "The collector token differs.")
            check(self.headers["Content-Type"] == "application/x-ndjson", "The collector received an invalid content type.")
            check(self.headers["X-Netra-Export-Profile"] == OCSF_PROFILE, "The collector received an unexpected profile.")
            data = self.rfile.read(int(self.headers["Content-Length"]))
            check(self.headers["Idempotency-Key"] == digest(data), "The delivery key differs from the payload fingerprint.")
            rows = [json.loads(line) for line in data.splitlines()]
            for record in rows:
                for validator in self.server.validators:
                    for error in validator.iter_errors(record):
                        raise ValueError(error.message)
            for private in (PRIVATE_NOTE, "synthetic-performance-", "198.51.100.", "192.0.2.", "capture-performance.csv"):
                check(private.encode() not in data, "The collector received private data.")
            self.server.attempts.append(digest(data))
            attempt = len(self.server.attempts)
            if attempt == 1:
                self.send_response(503)
                self.end_headers()
                return
            for row in rows:
                uid = row["finding_info"]["uid"]
                prior = self.server.findings.setdefault(uid, row)
                check(prior == row, "A repeated finding ID has different evidence.")
            if attempt == 2:
                # Accept and deduplicate the batch, then lose the acknowledgement.
                self.close_connection = True
                return
            self.send_response(204)
            self.end_headers()
        except Exception as exc:
            self.server.errors.append(str(exc))
            self.send_response(422)
            self.end_headers()


@contextmanager
def collector_server(validators):
    with Collector(validators) as collector:
        thread = Thread(target=collector.serve_forever)
        thread.start()
        try:
            yield collector
        finally:
            collector.shutdown()
            thread.join()


class PilotClient:
    def __init__(self, port):
        self.port = port
        self.url = f"http://127.0.0.1:{port}"

    def request(self, path, *, token=None, operator=False, method="GET", body=None, expected=200):
        headers = {}
        if token:
            headers["Authorization"] = f"Bearer {token}"
        if operator:
            headers["X-Netra-Integration-Token"] = OPERATOR_TOKEN
        if isinstance(body, dict):
            headers["Content-Type"] = "application/json"
            body = json.dumps(body).encode()
        elif body is not None:
            headers["Content-Type"] = "application/octet-stream"
        with ClosingConnection("127.0.0.1", self.port, timeout=15) as conn:
            conn.request(method, path, body=body, headers=headers)
            response = conn.getresponse()
            data = response.read()
            check(response.status == expected, f"{method} {path} returned {response.status}, expected {expected}.")
            return json.loads(data) if response.headers.get_content_type() == "application/json" else data

    def session(self):
        return self.request("/jobs/session", method="POST")["token"]

    def import_feed(self, snapshot, token):
        return self.request(f"/jobs/feeds/{snapshot}", token=token, operator=True, method="POST", expected=202)

    def completed(self, job, token):
        def read():
            result = self.request(f"/jobs/{job}", token=token)
            check(result["state"] not in {"canceled", "failed"}, "A pilot analysis could not complete.")
            return result["result"] if result["state"] == "completed" else None

        return until(read, "pilot analysis completion")


@contextmanager
def deployment(source, state, scratch, name, fixture, feed, collector, frontend=None):
    state.mkdir(mode=0o700, exist_ok=True)
    outbox = state / "outbox"
    outbox.mkdir(mode=0o700, exist_ok=True)
    env = {key: value for key, value in os.environ.items() if not key.startswith("NETRA_")}
    env.update(
        NETRA_DURABLE_JOBS="1",
        NETRA_MODEL_DIR=str(fixture / "models"),
        NETRA_MODEL_LIFECYCLE_STATE=str(state / "lifecycle.json"),
        NETRA_RESULTS_DIR=str(state / "results"),
        NETRA_FLOW_FEED_DIR=str(feed),
        NETRA_SIEM_OUTBOX_DIR=str(outbox),
        NETRA_INTEGRATION_TOKEN=OPERATOR_TOKEN,
        NETRA_SIEM_COLLECTOR_URL=f"http://127.0.0.1:{collector.server_port}/findings",
        NETRA_SIEM_COLLECTOR_TOKEN=COLLECTOR_TOKEN,
    )
    if frontend is not None:
        env["NETRA_FRONTEND_DIR"] = str(frontend)
    with socket.socket() as listener, (scratch / f"{name}.log").open("x") as log:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        fd = listener.fileno()
        client = PilotClient(listener.getsockname()[1])
        process = subprocess.Popen(
            [sys.executable, "-c", SERVE, str(fd), str(scratch / f"{name}-rss.json")],
            cwd=source, env=env, stdout=log, stderr=subprocess.STDOUT, pass_fds=(fd,),
        )
        try:
            def ready():
                check(process.poll() is None, f"{name} API startup failed. See its pilot log.")
                try:
                    with ClosingConnection("127.0.0.1", client.port, timeout=0.3) as conn:
                        conn.request("GET", "/readyz")
                        return conn.getresponse().status == 200
                except OSError:
                    return False

            until(ready, f"{name} API readiness", seconds=30)
            yield client
        finally:
            process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=10)
                raise


def evidence(client, job, token):
    base = f"/jobs/{job}"
    return {
        "analysis": digest(json.dumps(client.completed(job, token), sort_keys=True).encode()),
        "flows": digest(json.dumps(client.request(f"{base}/flows?limit=25", token=token), sort_keys=True).encode()),
        "incidents": digest(json.dumps(client.request(f"{base}/incidents?limit=25", token=token), sort_keys=True).encode()),
        "replay": digest(json.dumps(client.request(f"{base}/replay", token=token), sort_keys=True).encode()),
        "csv": digest(client.request(f"{base}/download", token=token)),
    }


def exercise_queue(client, snapshot, owner, workload):
    def import_once(token):
        return client.import_feed(snapshot, token)["id"]

    with ThreadPoolExecutor(max_workers=3) as workers:
        for start in range(0, QUEUE_SAMPLE_JOBS, 3):
            tokens = [owner if start == index == 0 else client.session() for index in range(3)]
            jobs = list(workers.map(import_once, tokens))
            for token, job in zip(tokens, jobs, strict=True):
                check(client.completed(job, token)["total_flows"] == BROWSER_FLOW_COUNT, "Pilot flow count differs.")
            if start == 0:
                sample_job = jobs[0]

    delay = client.request("/metrics").decode()
    buckets = re.findall(r'netra_analysis_queue_delay_seconds_bucket\{le="([^"]+)"\} (\d+)', delay)
    check(int(buckets[-1][1]) == QUEUE_SAMPLE_JOBS, "The queue histogram did not count every worker start.")
    rank = math.ceil(QUEUE_SAMPLE_JOBS * 0.95)
    bound = next(float(bound) for bound, count in buckets if int(count) >= rank)
    check(math.isfinite(bound), "The queue delay exceeded the finite histogram bounds.")

    samples = []
    base = f"/jobs/{sample_job}"
    for repeat in range(EVIDENCE_SAMPLES + 4):
        started = perf_counter()
        view = client.request(f"{base}/replay/windows/{repeat}?flow_limit=25&event_limit=5&incident_limit=5", token=owner)
        check(bool(view["flows"]["rows"]), "The pilot read an empty evidence window.")
        if repeat >= 4:
            samples.append((perf_counter() - started) * 1000)
    return sample_job, {"capture_sha256": digest(workload), "queue_samples": QUEUE_SAMPLE_JOBS,
                        "queue_p95_bucket_upper_ms": bound * 1000, "evidence_samples": len(samples),
                        "evidence_p95_ms": round(percentile(samples, 0.95), 3)}


def verify_state(client, owner, baseline_job, baseline_evidence, package_path, package):
    check(evidence(client, baseline_job, owner) == baseline_evidence, "Baseline evidence changed.")
    check(client.request(package_path, token=owner) == package, "The saved case evidence package changed.")


def run(args):
    scratch = args.output.resolve()
    scratch.mkdir(mode=0o700)
    fixture = scratch / "fixture"
    write_fixture(fixture)
    write_browser_capture(fixture)
    feed = scratch / "read-only-feed"
    feed.mkdir()
    workload_path = feed / "capture-performance.csv"
    workload = (fixture / "capture-performance.csv").read_bytes()
    workload_path.write_bytes(workload)
    workload_path.chmod(0o444)
    feed.chmod(0o555)
    before_stat = workload_path.stat()
    upstream = args.upstream_schema.read_bytes()
    check(digest(upstream) == UPSTREAM_SHA256, "The upstream OCSF schema differs from its pinned fingerprint.")
    schemas = [json.loads(upstream), json.loads(PROFILE_SCHEMA.read_bytes())]
    validators = [validator_for(schema)(schema) for schema in schemas]
    state = scratch / "state"
    restored = scratch / "restored-state"
    backup = scratch / "verified-backup"
    with collector_server(validators) as collector:
        with deployment(args.previous_source, state, scratch, "before-upgrade", fixture, feed, collector) as previous:
            owner = previous.session()
            raw = (fixture / "capture.csv").read_bytes()
            path = "/jobs?" + urlencode({"filename": "prior.csv", "submission_id": str(uuid4())})
            baseline_job = previous.request(path, token=owner, method="POST", body=raw, expected=202)["id"]
            baseline_evidence = evidence(previous, baseline_job, owner)
            case = previous.request("/cases", token=owner, method="POST", expected=201, body={
                "job_id": baseline_job, "title": "Pre-upgrade investigation", "explanation": PRIVATE_NOTE,
                "decision": "confirmed", "pins": {"flows": [1]}, "reason": "Capture a versioned evidence package.",
            })
            package_path = f"/cases/{case['id']}/revisions/1/evidence-package"
            package = previous.request(package_path, token=owner)

        with deployment(ROOT, state, scratch, "upgraded", fixture, feed, collector, args.frontend) as current:
            verify_state(current, owner, baseline_job, baseline_evidence, package_path, package)
            snapshots = current.request("/integrations/feeds", operator=True)["snapshots"]
            check(len(snapshots) == 1, "The pilot feed should expose one authorized snapshot.")
            snapshot = snapshots[0]["id"]
            job, measurements = exercise_queue(current, snapshot, owner, workload)
            imported = current.import_feed(snapshot, owner)
            check(imported["id"] == job and imported["deduplicated"], "Reimport did not preserve the original job.")
            imported_evidence = evidence(current, job, owner)
            base = f"/jobs/{job}"
            export_path = f"{base}/siem-export?profile={OCSF_PROFILE}"
            published = current.request(export_path, token=owner, operator=True, method="POST")
            check(published["delivery"]["state"] == "unavailable", "Collector outage was not recorded.")
            check(len(collector.attempts) == 1 and not collector.findings, "Collector outage produced a delivery.")
            check(current.request(f"{base}/siem-delivery", token=owner, operator=True)["delivery"] ==
                  published["delivery"], "The outage state could not be read back.")
            failed = current.request("/jobs?filename=empty.csv", token=owner, method="POST", body=b"header\n", expected=202)
            until(lambda: current.request(f"/jobs/{failed['id']}", token=owner)["state"] == "failed", "job failure")
            check('netra_analysis_outcomes_total{state="failed"} 1' in current.request("/metrics").decode(),
                  "The job failure metric did not increment.")
            expected_jobs = current.request("/jobs", token=owner)["jobs"]
            if args.frontend:
                with (scratch / "browser.log").open("x") as output:
                    subprocess.run(
                        ["node", "scripts/browser_smoke.mjs", "--url", current.url, "--capture", str(workload_path), "--measure"],
                        cwd=ROOT, check=True, timeout=120, stdout=output, stderr=subprocess.STDOUT,
                    )
                browser = next(json.loads(line) for line in (scratch / "browser.log").read_text().splitlines()
                               if line.startswith('{"kind":"netra_browser_motion_measurement"'))
                check(browser["capture"]["sha256"] == measurements["capture_sha256"],
                      "The browser timing used a different capture.")
                measurements["browser"] = {
                    "product": browser["environment"]["product"],
                    "viewport": browser["environment"]["viewport"],
                    "replay_seek": browser["replay_seek"],
                    "assets_sha256": {asset: digest((args.frontend / asset.lstrip("/")).read_bytes())
                                      for asset in browser["dashboard_assets"]},
                }

        manifest = create_backup(state, backup)
        check(restore_backup(backup, restored) == manifest, "The backup restore manifest changed.")
        with deployment(ROOT, restored, scratch, "restored", fixture, feed, collector) as fresh:
            verify_state(fresh, owner, baseline_job, baseline_evidence, package_path, package)
            check(fresh.request("/jobs", token=owner)["jobs"] == expected_jobs, "The restored job inventory differs.")
            check(evidence(fresh, job, owner) == imported_evidence, "The imported analysis changed after restore.")
            check(fresh.request(f"{base}/siem-delivery", token=owner, operator=True)["delivery"] ==
                  published["delivery"], "The collector retry journal was not restored.")
            check(fresh.import_feed(snapshot, owner)["id"] == job, "The restored feed import lost its identity.")
            no_ack = fresh.request(export_path, token=owner, operator=True, method="POST")
            check(no_ack["delivery"]["state"] == "unavailable" and no_ack["delivery"]["attempts"] == 2,
                  "The lost acknowledgement should leave a retryable delivery.")
            receipt = fresh.request(export_path, token=owner, operator=True, method="POST")
            check(receipt["delivery"]["state"] == "delivered" and receipt["delivery"]["attempts"] == 3,
                  "The recovered collector did not acknowledge the export.")
            duplicate = fresh.request(export_path, token=owner, operator=True, method="POST")
            check(duplicate == receipt, "A delivered batch was sent again.")
            check(not collector.errors and collector.attempts == [receipt["export_id"]] * 3,
                  "Collector validation or batch identity failed.")
            check(len(collector.findings) == receipt["record_count"] > 0, "Collector finding IDs did not deduplicate.")
            check(fresh.request(export_path, token=owner) == (restored / "outbox" / receipt["filename"]).read_bytes(),
                  "The restored outbox bytes differ from the export.")

    after_stat = workload_path.stat()
    check(workload_path.read_bytes() == workload and before_stat.st_mtime_ns == after_stat.st_mtime_ns
          and before_stat.st_mode == after_stat.st_mode, "The read-only input changed.")
    measurements.update(
        version=1, system=platform.system(), machine=platform.machine(), python=platform.python_version(),
        previous_api_sha256=digest((args.previous_source / "api.py").read_bytes()),
        api_sha256=digest((ROOT / "api.py").read_bytes()), models_sha256={
            path.name: digest(path.read_bytes()) for path in sorted((fixture / "models").iterdir())
        }, upstream_schema_sha256=UPSTREAM_SHA256, profile_schema_sha256=digest(PROFILE_SCHEMA.read_bytes()),
        source_flows=BROWSER_FLOW_COUNT, delivery_attempts=3, unique_findings=len(collector.findings),
        export_sha256=receipt["export_id"], restored_files=len(manifest["files"]), restored_jobs=len(expected_jobs),
        restored_completed_jobs=sum(job["state"] == "completed" for job in expected_jobs),
        restored_case_packages=1, upgrade_preserved_evidence=True, read_only_input_verified=True,
        collector_redaction_verified=True, failure_metric_verified=True,
        peak_api_rss_bytes=json.loads((scratch / "upgraded-rss.json").read_bytes()),
    )
    (scratch / "pilot.json").write_text(json.dumps(measurements, indent=2, sort_keys=True) + "\n")
    print(json.dumps(measurements, sort_keys=True))


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path, help="Fresh directory for the synthetic pilot and receipt.")
    parser.add_argument("--previous-source", type=lambda value: Path(value).resolve(), required=True)
    parser.add_argument("--upstream-schema", type=Path, required=True)
    parser.add_argument("--frontend", type=lambda value: Path(value).resolve())
    run(parser.parse_args())


if __name__ == "__main__":
    main()
