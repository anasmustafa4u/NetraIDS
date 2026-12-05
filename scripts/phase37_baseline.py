"""Verify Phase 36 and measure its frozen build on the Phase 35 workload."""

import argparse
import gzip
from hashlib import sha256
from importlib.metadata import version
import json
from math import ceil
import os
from pathlib import Path
import platform
import shutil
import subprocess
import sys
from time import monotonic, perf_counter, sleep

from scripts.deployment_smoke import check, write_browser_capture
from scripts.phase36_release import clean_review
from scripts.phase36_review import deployment


ROOT = Path(__file__).resolve().parents[1]
PROTOCOL = ROOT / "benchmarks/phase37-baseline-v1.json"
FRONTEND_SUFFIXES = {".js", ".jsx", ".mjs", ".ts", ".tsx"}


def source_inventory(root):
    """Use the roadmap's application source counting convention."""
    files = {
        "python": [root / "api.py", *sorted((root / "src").rglob("*.py"))],
        "frontend": [
            path for path in sorted((root / "frontend/src").rglob("*"))
            if path.is_file() and path.suffix in FRONTEND_SUFFIXES
            and ".test." not in path.name and ".spec." not in path.name
        ],
    }
    return {
        group: {
            "files": len(paths),
            "nonblank_lines": sum(
                sum(bool(line.strip()) for line in path.read_text(encoding="utf-8").splitlines())
                for path in paths
            ),
        }
        for group, paths in files.items()
    }


def timings(samples):
    ordered = sorted(samples)
    return {
        "samples_ms": [round(value, 3) for value in samples],
        "p50_ms": round(ordered[ceil(len(ordered) * 0.50) - 1], 3),
        "p95_ms": round(ordered[ceil(len(ordered) * 0.95) - 1], 3),
    }


def time_job(client, capture, protocol):
    token = client.request("/jobs/session", method="POST")["token"]
    start = perf_counter()
    job = client.request("/jobs?filename=phase37-performance.csv", method="POST", token=token,
                         body=capture, status=202)
    deadline = monotonic() + 60
    base = f"/jobs/{job['id']}"
    while monotonic() < deadline:
        status = client.request(base, token=token)
        check(status["state"] not in {"failed", "canceled"}, "Synthetic job failed.")
        if status["state"] == "completed":
            check(status["result"]["total_flows"] == protocol["flows"], "Synthetic flow count differs.")
            return base, token, (perf_counter() - start) * 1000
        sleep(protocol["job_poll_interval_ms"] / 1000)
    raise TimeoutError("Synthetic job did not complete within 60 seconds.")


def time_queries(client, base, token, protocol):
    samples = {"evidence_page": [], "replay_window": []}
    page_rows = protocol["flow_page_rows"]
    warmup = protocol["query_warmup_requests"]
    for index in range(warmup + protocol["query_requests"]):
        paths = {
            "evidence_page": f"/flows?limit={page_rows}&offset={index * page_rows}",
            "replay_window": f"/replay/windows/{index}?{protocol['replay_query']}",
        }
        for name, path in paths.items():
            start = perf_counter()
            page = client.request(base + path, token=token)
            elapsed_ms = (perf_counter() - start) * 1000
            rows = page["flows"]["rows"] if name == "replay_window" else page["rows"]
            check(len(rows) == (25 if name == "replay_window" else page_rows),
                  f"Unexpected row count in {name}.")
            if index >= warmup:
                samples[name].append(elapsed_ms)
    return {name: timings(values) for name, values in samples.items()}


def time_browser(client, capture, protocol, output):
    log = output / "browser.log"
    with log.open("x") as stream:
        subprocess.run(["node", "scripts/browser_smoke.mjs", "--url", client.url, "--capture",
                        str(capture), "--measure"], cwd=ROOT, stdout=stream,
                       stderr=subprocess.STDOUT, check=True, timeout=120)
    measurement = next(json.loads(line) for line in log.read_text().splitlines()
                       if line.startswith('{"kind":"netra_browser_motion_measurement"'))
    seeks = measurement["replay_seek"]
    check(measurement["capture"]["sha256"] == protocol["phase35_workload_sha256"]
          and measurement["capture"]["replay_windows"] == protocol["windows"]
          and measurement["capture"]["timed_flows"] == protocol["flows"]
          and measurement["environment"]["viewport"] == protocol["browser_viewport"]
          and seeks["samples"] == protocol["keyboard_seeks"]
          and seeks["warmup_seeks"] == protocol["keyboard_warmup_seeks"],
          "Browser measurement differs from the baseline protocol.")
    return {"environment": measurement["environment"], "replay_seek": seeks,
            "met_seek_budget": seeks["p95_ms"] <= protocol["keyboard_target_p95_ms"]}


def build_profile(frontend, output):
    # Isolate the build inputs from local dependencies, output, and settings.
    project = output / "frontend-source"
    shutil.copytree(frontend, project, ignore=shutil.ignore_patterns("node_modules", "dist", ".env*"))
    (project / "node_modules").symlink_to(ROOT / "frontend/node_modules", target_is_directory=True)
    dist = output / "frontend-dist"
    environment = {key: value for key, value in os.environ.items() if not key.startswith("VITE_")}
    environment["VITE_API_URL"] = "/"
    with (output / "build.log").open("x") as stream:
        start = perf_counter()
        subprocess.run(["npm", "run", "build", "--", "--outDir", str(dist)], cwd=project,
                       env=environment, stdout=stream, stderr=subprocess.STDOUT, check=True, timeout=120)
        duration_ms = (perf_counter() - start) * 1000
    assets = {}
    for path in sorted((dist / "assets").glob("*")):
        if path.suffix in {".css", ".js"}:
            data = path.read_bytes()
            assets[path.name] = {"bytes": len(data), "gzip_bytes": len(gzip.compress(data, mtime=0)),
                                 "sha256": sha256(data).hexdigest()}
    return {
        "duration_ms": round(duration_ms, 3),
        "lockfile_sha256": sha256((project / "package-lock.json").read_bytes()).hexdigest(),
        "vite": json.loads((project / "node_modules/vite/package.json").read_text())["version"],
        "assets": assets,
    }


def run(output):
    protocol_bytes = PROTOCOL.read_bytes()
    protocol = json.loads(protocol_bytes)
    output.mkdir(mode=0o700)
    review = output / "review"
    clean_review(ROOT / "release/phase36/netraids-phase36-v1.tar.gz",
                 protocol["phase36_archive_sha256"], review, Path(sys.executable))
    frozen = review / "extracted"
    build = build_profile(frozen / "frontend", output)
    demo = frozen / "demo"
    write_browser_capture(demo)
    capture = demo / "capture-performance.csv"
    workload = capture.read_bytes()
    check(sha256(workload).hexdigest() == protocol["phase35_workload_sha256"],
          "The generated input differs from the Phase 35 workload.")
    models = demo / "models"
    with deployment(frozen, frozen / "frontend/dist", models, output / "state", output / "api.log") as client:
        jobs = [time_job(client, workload, protocol)
                for _ in range(protocol["ingest_warmup_jobs"] + protocol["ingest_jobs"])]
        base, token, _ = jobs[-1]
        queries = time_queries(client, base, token, protocol)
        browser = time_browser(client, capture, protocol, output)
    reproduction = json.loads((review / "clean-review.json").read_bytes())
    result = {
        "schema": "netraids-phase37-baseline-receipt-v1",
        "protocol_sha256": sha256(protocol_bytes).hexdigest(),
        "environment": {
            "system": platform.system(), "release": platform.mac_ver()[0] or platform.release(),
            "machine": platform.machine(), "python": platform.python_version(),
            "uvicorn": version("uvicorn"),
        },
        "phase36_reproduction": reproduction,
        "frozen_source_inventory": source_inventory(frozen),
        "workload_sha256": sha256(workload).hexdigest(),
        "model_sha256": {path.name: sha256(path.read_bytes()).hexdigest()
                         for path in sorted(models.glob("*.joblib"))},
        "analysis": timings([elapsed for _, _, elapsed in jobs[protocol["ingest_warmup_jobs"]:]]),
        **queries,
        "browser": browser,
        "frontend_build": build,
    }
    (output / "baseline.json").write_text(json.dumps(result, indent=2, sort_keys=True) + "\n")
    print(f"Wrote {output / 'baseline.json'}")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=lambda value: Path(value).resolve(), help="Fresh output directory")
    run(parser.parse_args().output)


if __name__ == "__main__":
    main()
