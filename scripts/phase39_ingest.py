"""Measure durable segmented ingestion and restart recovery over a local API."""

import argparse
from concurrent.futures import ThreadPoolExecutor
from contextlib import asynccontextmanager
import csv
from datetime import datetime, timedelta, timezone
from hashlib import file_digest, sha256
import json
import os
from pathlib import Path
import platform
import resource
import sqlite3
import subprocess
import sys
from threading import Event
from time import perf_counter
from uuid import uuid4

from scripts.deployment_smoke import check, write_fixture
from scripts.phase25_durable_smoke import Server, until
from scripts.phase36_review import DemoClient
from scripts.phase37_baseline import ROOT, source_inventory, timings
from src.evidence_revision_schema import MAX_FLOWS
from src.evidence_revisions import BATCH_ROWS, FIELDS, verify_revision


RUNS = 20
SEGMENT_ROWS = 50_000
CUTOFF = "2025-01-02T00:00:00Z"
START = datetime(2025, 1, 1, tzinfo=timezone.utc)
TIME_BUDGET_SECONDS = 90
RSS_BUDGET_BYTES = int(2.5 * 1024**3)


class LabServer(Server):
    def start(self, name, *, pause="none"):
        check(self.process is None, "Stop the prior server before opening the durable store again.")
        environment = {key: value for key, value in os.environ.items() if not key.startswith("NETRA_")}
        environment.update(
            NETRA_DURABLE_JOBS="1",
            NETRA_RESULTS_DIR=str(self.directory / "results"),
            NETRA_MODEL_DIR=str(self.directory / "fixture/models"),
            NETRA_RESEARCH_CANDIDATES_DIR=str(self.directory / "unconfigured-candidates"),
        )
        descriptor = self.listener.fileno()
        log_path = self.directory / f"{name}.log"
        with log_path.open("x") as log:
            self.process = subprocess.Popen([
                sys.executable, "-m", "scripts.phase39_ingest", "_serve", str(self.directory), str(descriptor), name, pause,
            ], cwd=ROOT, env=environment, stdout=log, stderr=subprocess.STDOUT, pass_fds=(descriptor,))

        def ready():
            check(self.process.poll() is None, f"The lab API stopped. See {log_path}.")
            try:
                with self.connection(timeout=0.5) as conn:
                    conn.request("GET", "/readyz")
                    return conn.getresponse().status == 200
            except (OSError, TimeoutError):
                return False

        until(ready, "lab API readiness", seconds=30)
        return DemoClient(self.port)


def serve(directory, descriptor, name, pause):
    import api
    from src import analysis_job_store, evidence_revisions
    import uvicorn

    def barrier():
        (directory / f"{name}.paused").touch()
        Event().wait()

    if pause == "ingest":
        original = evidence_revisions._read_segment

        def pause_during_second_segment(path, *args):
            for index, row in enumerate(original(path, *args)):
                if path.name == "segment-001.csv" and index == BATCH_ROWS:
                    barrier()
                yield row

        evidence_revisions._read_segment = pause_during_second_segment
    elif pause == "publication":
        def pause_during_publication(_store, paths):
            analysis_job_store._sync_file(next(path for path in paths if path.suffix == ".csv"))
            barrier()

        analysis_job_store.DurableAnalysisStore.sync_results = pause_during_publication

    original_lifespan = api.app.router.lifespan_context

    @asynccontextmanager
    async def measured_lifespan(app):
        async with original_lifespan(app):
            yield
        peak = resource.getrusage(resource.RUSAGE_SELF).ru_maxrss
        peak_bytes = peak if sys.platform == "darwin" else peak * 1024
        (directory / f"{name}.rss").write_text(str(peak_bytes))

    api.app.router.lifespan_context = measured_lifespan
    uvicorn.run(api.app, fd=descriptor, workers=1, access_log=False)


def workload(directory, count, rows_per_segment):
    directory.mkdir(mode=0o700)
    segments = []
    for offset in range(0, count, rows_per_segment):
        source = f"sensor-{len(segments) % 4 + 1}"
        target = directory / f"segment-{len(segments):03}.csv"
        with target.open("x", newline="", encoding="utf-8") as file:
            writer = csv.writer(file)
            writer.writerow(FIELDS)
            for number in range(offset, min(offset + rows_per_segment, count)):
                minute = START + timedelta(minutes=number // 1000)
                event = minute.isoformat().replace("+00:00", "Z")
                available = (minute + timedelta(seconds=1)).isoformat().replace("+00:00", "Z")
                writer.writerow([
                    f"synthetic-{number + 1}", f"198.51.100.{number % 32 + 1}", f"192.0.2.{number % 11 + 1}",
                    40_000 + number % 20_000, 443, 6, event, 90_000 + number % 100, 44, 6, 5_632, 768,
                    available, source,
                ])
        with target.open("rb") as stream:
            digest = file_digest(stream, "sha256").hexdigest()
        segments.append((target, {"source_id": source, "size": target.stat().st_size, "sha256": digest}))
    return segments


def prepare(client, token, segments):
    specs = [spec for _, spec in segments]
    body = {
        "submission_id": str(uuid4()), "filename": "synthetic-revision.csv", "as_of": CUTOFF,
        "segments": specs,
        "coverage": [
            {"source_id": source, "start": "2025-01-01T00:00:00Z", "end": CUTOFF,
             "availability_time": CUTOFF, "state": "observed"}
            for source in sorted({row["source_id"] for row in specs})
        ],
    }
    job = client.request("/jobs/revisions", method="POST", token=token, body=body, status=202)
    base = f"/jobs/{job['id']}"
    for index, (path, _) in enumerate(segments):
        client.request(f"{base}/segments/{index}", method="PUT", token=token, body=path.read_bytes())
    return base, body


def wait_result(client, base, token):
    def read():
        status = client.request(base, token=token)
        check(status["state"] not in ("failed", "canceled"), str(status.get("error", "Revision failed.")))
        return status["result"] if status["state"] == "completed" else None

    return until(read, "published revision", seconds=180)


def inspect_result(client, token, base, result, count):
    tail = client.request(f"{base}/flows?flow_number={count}&paging=cursor", token=token)
    check(result["total_flows"] == count and tail["total"] == 1 and tail["rows"][0]["flow_number"] == count,
          "The published result is missing its final flow.")
    check(tail["snapshot_ref"] == result["revision"]["snapshot_ref"], "The flow reader opened a different revision.")
    return result["analysis_manifest"]["evidence_revision"]


def stored_paths(server, base):
    job_id = base.rsplit("/", 1)[1]
    directory = server.directory / "results/jobs/durable-v1" / job_id
    return directory / f"{job_id}.sqlite3", directory / f"{job_id}.csv"


def content_identity(manifest):
    data = {"segments": manifest["segments"], "coverage": manifest["coverage"]}
    return sha256(json.dumps(data, sort_keys=True, separators=(",", ":")).encode()).hexdigest()


def single_jobs(server, segments, count, runs):
    client = server.start("single")
    samples = []
    identity = None
    token = client.request("/jobs/session", method="POST")["token"]
    for index in range(runs):
        start = perf_counter()
        base, _ = prepare(client, token, segments)
        client.request(base + "/commit", method="POST", token=token, status=202)
        accepted = perf_counter()
        result = wait_result(client, base, token)
        manifest = inspect_result(client, token, base, result, count)
        end = perf_counter()
        paths = stored_paths(server, base)
        sizes = dict(zip(("sqlite_bytes", "csv_bytes"), (path.stat().st_size for path in paths), strict=True))
        observed = content_identity(manifest)
        check(identity in (None, observed), "Single-job repetitions produced different segment evidence.")
        identity = observed
        if index == 0 or index == runs - 1:
            check(verify_revision(paths[0], manifest["snapshot_ref"]) == count, "Stored revision did not verify.")
        samples.append({"upload_to_queryable_seconds": end - start, "commit_to_queryable_seconds": end - accepted, **sizes})
        client.request(base + "/result", method="DELETE", token=token, status=204)
        print(f"Single run {index + 1}/{runs}: {end - start:.2f} s through first evidence query", flush=True)
    server.stop()
    return {
        "samples": samples,
        "upload_to_queryable_ms": timings([sample["upload_to_queryable_seconds"] * 1000 for sample in samples]),
        "commit_to_queryable_ms": timings([sample["commit_to_queryable_seconds"] * 1000 for sample in samples]),
        "peak_worker_rss_bytes": int((server.directory / "single.rss").read_text()),
        "content_sha256": identity,
    }


def stress_jobs(server, segments, count, identity):
    client = server.start("stress")
    token = client.request("/jobs/session", method="POST")["token"]
    jobs = [prepare(client, token, segments)[0] for _ in range(2)]
    started = perf_counter()
    for base in jobs:
        client.request(base + "/commit", method="POST", token=token, status=202)

    def simultaneous():
        return all(client.request(base, token=token)["state"] == "running" for base in jobs)

    until(simultaneous, "two simultaneously leased jobs", seconds=15)
    with ThreadPoolExecutor(2) as pool:
        results = list(pool.map(lambda base: wait_result(client, base, token), jobs))
    elapsed = perf_counter() - started
    references = []
    for base, result in zip(jobs, results, strict=True):
        manifest = inspect_result(client, token, base, result, count)
        check(content_identity(manifest) == identity, "Concurrent ingestion changed the segment evidence.")
        paths = stored_paths(server, base)
        check(verify_revision(paths[0], manifest["snapshot_ref"]) == count, "Concurrent result did not verify.")
        references.append(manifest["snapshot_ref"])
        client.request(base + "/result", method="DELETE", token=token, status=204)
    server.stop()
    return {
        "both_queryable_seconds_from_commit": elapsed,
        "independent_snapshots": len(set(references)) == len(jobs),
        "simultaneous_leases_observed": True,
        "peak_aggregate_worker_rss_bytes": int((server.directory / "stress.rss").read_text()),
        "content_sha256": identity,
    }


def recovery(server, segments, count, pause):
    client = server.start(pause + "-before-crash", pause=pause)
    token = client.request("/jobs/session", method="POST")["token"]
    base, request = prepare(client, token, segments)
    client.request(base + "/commit", method="POST", token=token, status=202)
    marker = server.directory / f"{pause}-before-crash.paused"
    until(marker.is_file, f"the {pause} checkpoint", seconds=45)
    before = client.request(base, token=token)
    client.request(base + "/flows", token=token, status=404)
    server.stop(crash=True)
    client = server.start(pause + "-recovered")
    retry = client.request("/jobs/revisions", method="POST", token=token, body=request, status=202)
    check(before["id"] == retry["id"], "Retry allocated another job after restart.")
    result = wait_result(client, base, token)
    manifest = inspect_result(client, token, base, result, count)
    jobs = client.request("/jobs", token=token)["jobs"]
    check(len(jobs) == 1 and jobs[0]["id"] == before["id"], "Recovery published more than one logical job.")
    paths = stored_paths(server, base)
    check(verify_revision(paths[0], manifest["snapshot_ref"]) == count, "Recovered revision did not verify.")
    with paths[1].open("rb") as export:
        csv_sha256 = file_digest(export, "sha256").hexdigest()
    client.request(base + "/result", method="DELETE", token=token, status=204)
    server.stop()
    return {
        "state_at_stop": before["state"], "stage_at_stop": before["stage"],
        "completed_segments_at_stop": before["ingest"]["segments_indexed"],
        "rows_at_stop": before["ingest"]["rows_indexed"], "one_logical_job": True,
        "rows_verified_after_restart": count, "content_sha256": content_identity(manifest), "csv_sha256": csv_sha256,
    }


def environment():
    memory_bytes = None
    if sys.platform == "darwin":
        memory_bytes = int(subprocess.check_output(["sysctl", "-n", "hw.memsize"], text=True).strip())
    elif sys.platform == "linux":
        total = next(line for line in Path("/proc/meminfo").read_text().splitlines() if line.startswith("MemTotal:"))
        memory_bytes = int(total.split()[1]) * 1024
    return {"runtime": platform.platform(), "python": platform.python_version(), "sqlite": sqlite3.sqlite_version,
            "logical_cpus": os.cpu_count(), "visible_memory_bytes": memory_bytes}


def run(output, count, runs):
    output.mkdir(mode=0o700)
    write_fixture(output / "fixture")
    segments = workload(output / "input", count, min(SEGMENT_ROWS, count))
    fault_segments = workload(output / "recovery-input", 10_000, 5_000)
    with LabServer(output) as server:
        single = single_jobs(server, segments, count, runs)
        stress = stress_jobs(server, segments, count, single["content_sha256"])
        recovered = {stage: recovery(server, fault_segments, 10_000, stage) for stage in ("ingest", "publication")}
    check(recovered["ingest"]["content_sha256"] == recovered["publication"]["content_sha256"]
          and recovered["ingest"]["csv_sha256"] == recovered["publication"]["csv_sha256"],
          "The two recovery boundaries produced different evidence.")
    p95 = single["upload_to_queryable_ms"]["p95_ms"] / 1000
    result = {
        "schema": "netraids-phase39-ingest-v1",
        "environment": environment(),
        "source_inventory": source_inventory(ROOT),
        "script_sha256": sha256(Path(__file__).read_bytes()).hexdigest(),
        "implementation_sha256": {file: sha256((ROOT / file).read_bytes()).hexdigest() for file in (
            "api.py", "src/analysis_jobs.py", "src/evidence_revision_schema.py", "src/evidence_revisions.py",
        )},
        "flows_per_job": count, "segments": [record for _, record in segments],
        "limits": {"p95_seconds": TIME_BUDGET_SECONDS, "worker_rss_bytes": RSS_BUDGET_BYTES, "single_runs": RUNS},
        "single_job": {**single, "p95_flows_per_second": round(count / p95)},
        "two_job": stress,
        "recovery": recovered,
        "met_latency_budget": p95 <= TIME_BUDGET_SECONDS,
        "met_rss_budget": max(single["peak_worker_rss_bytes"], stress["peak_aggregate_worker_rss_bytes"]) <= RSS_BUDGET_BYTES,
    }
    (output / "ingest.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(f"Wrote {output / 'ingest.json'}")


if __name__ == "__main__":
    if len(sys.argv) > 1 and sys.argv[1] == "_serve":
        _, directory, descriptor, name, pause = sys.argv[1:]
        serve(Path(directory), int(descriptor), name, pause)
    else:
        parser = argparse.ArgumentParser(description=__doc__)
        parser.add_argument("output", type=lambda path: Path(path).resolve())
        parser.add_argument("--rows", type=int, choices=[10_000, MAX_FLOWS], default=MAX_FLOWS)
        parser.add_argument("--runs", type=int, choices=range(1, 101), metavar="1..100", default=RUNS)
        args = parser.parse_args()
        run(args.output, args.rows, args.runs)
