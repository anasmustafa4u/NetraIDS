"""Reproduce the demo case and run a matched, automated browser comparison."""

import argparse
from contextlib import ExitStack, contextmanager
from hashlib import sha256
import json
import os
from pathlib import Path
import socket
import subprocess
import sys
import tarfile
from urllib.parse import urlencode
from uuid import uuid4

from scripts.deployment_smoke import check
from scripts.freeze_release import _fingerprint
from scripts.phase25_durable_smoke import ClosingConnection, until
from src.evidence_package import DIGEST_HEADER, verify_evidence_package


ROOT = Path(__file__).resolve().parents[1]
PHASE23_SHA256 = "7bc54511a9f233aa8c71a1559dc8b182fbe009aff0a3592c570aec3e29e7833f"
DEMO_SCHEMA = "netraids-phase36-demo-v1"
WORKFLOW_SCHEMA = "netraids-phase36-workflow-v1"


class DemoClient:
    def __init__(self, port):
        self.port = port
        self.url = f"http://127.0.0.1:{port}"

    def request(self, path, *, method="GET", token=None, body=None, status=200):
        headers = {"Authorization": f"Bearer {token}"} if token else {}
        if isinstance(body, dict):
            headers["Content-Type"] = "application/json"
            body = json.dumps(body).encode()
        elif body is not None:
            headers["Content-Type"] = "application/octet-stream"
        with ClosingConnection("127.0.0.1", self.port, timeout=10) as conn:
            conn.request(method, path, body=body, headers=headers)
            response = conn.getresponse()
            payload = response.read()
            check(response.status == status, f"{method} {path} returned HTTP {response.status}, expected {status}.")
            if response.headers.get_content_type() == "application/json":
                return json.loads(payload)
            return payload, response.headers


@contextmanager
def deployment(source, frontend, models, state, log, *, python=sys.executable):
    environment = {key: value for key, value in os.environ.items()
                   if not key.startswith("NETRA_") and key not in ("PYTHONHOME", "PYTHONPATH")}
    environment.update(
        NETRA_DURABLE_JOBS="1",
        NETRA_MODEL_DIR=str(models),
        NETRA_FRONTEND_DIR=str(frontend),
        NETRA_RESULTS_DIR=str(state),
        NETRA_RESEARCH_CANDIDATES_DIR=str(state / "no-installed-research-bundles"),
    )
    with socket.socket() as listener, log.open("x") as stream:
        listener.bind(("127.0.0.1", 0))
        listener.listen()
        descriptor = listener.fileno()
        client = DemoClient(listener.getsockname()[1])
        process = subprocess.Popen(
            [str(python), "-m", "uvicorn", "api:app", "--fd", str(descriptor), "--workers", "1", "--no-access-log"],
            cwd=source, env=environment, stdout=stream, stderr=subprocess.STDOUT, pass_fds=(descriptor,),
        )
        try:
            def ready():
                check(process.poll() is None, f"API startup failed. See {log}.")
                try:
                    return client.request("/readyz")["status"] == "ready"
                except OSError:
                    return False

            until(ready, "release API readiness", seconds=30)
            yield client
        finally:
            process.terminate()
            try:
                process.wait(timeout=15)
            except subprocess.TimeoutExpired:
                process.kill()
                process.wait(timeout=10)
                raise


def comparable_evidence(evidence):
    """Keep the decision and revision while allowing a new case identity and time."""
    case = evidence["case"]
    return {**evidence, "case": {"decision": case["decision"], "revision": case["revision"]}}


def demo_case(client, capture, output, *, reference=None):
    output.mkdir(mode=0o700)
    token = client.request("/jobs/session", method="POST")["token"]
    raw = capture.read_bytes()
    job_query = urlencode({"filename": capture.name, "submission_id": str(uuid4())})
    job = client.request(f"/jobs?{job_query}", method="POST", token=token, body=raw, status=202)
    base = f"/jobs/{job['id']}"

    def completed():
        record = client.request(base, token=token)
        check(record["state"] not in ("failed", "canceled"), "The demo analysis did not complete.")
        return record["result"] if record["state"] == "completed" else None

    analysis = until(completed, "demo analysis")
    check(analysis["total_flows"] == 8, "The demo capture did not produce eight flows.")
    incidents = client.request(f"{base}/incidents", token=token)["incidents"]
    incident = incidents[0]["incident_id"]
    window = client.request(f"{base}/replay/windows/1", token=token)
    check(window["window"]["start"] == "2025-01-01T12:01:00+00:00", "The demo replay minute differs.")
    check(window["flows"]["rows"][0]["flow_number"] == 3, "The expected replay flow is unavailable.")

    case = client.request("/cases", method="POST", token=token, status=201, body={
        "job_id": job["id"],
        "title": "Synthetic endpoint finding review",
        "explanation": "Private example working note",
        "decision": "confirmed",
        "reason": "Confirm the flow evidence in the synthetic release fixture.",
        "pins": {"flows": [1, 3], "incidents": [incident], "windows": [0, 1]},
    })
    package, headers = client.request(f"/cases/{case['id']}/revisions/1/evidence-package", token=token)
    archive = output / "sample-case.zip"
    archive.write_bytes(package)
    checksum = headers[DIGEST_HEADER]
    verified = verify_evidence_package(archive, checksum)
    expected = comparable_evidence(verified)
    check(expected["capture"]["sha256"] == sha256(raw).hexdigest(), "The evidence refers to different input bytes.")
    check([row["flow_number"] for row in expected["findings"] if row["kind"] == "flow"] == [1, 3],
          "The evidence package pins the wrong flows.")
    for private in ("198.51.100.", "192.0.2.", "Private example working note", job["id"]):
        check(private.encode() not in package, "The evidence package disclosed private metadata.")
    if reference is not None:
        check(expected == reference["expected_evidence"], "The reproduced case differs from the release evidence.")

    receipt = {
        "schema": DEMO_SCHEMA,
        "case_manifest_sha256": checksum,
        "case_archive_sha256": sha256(package).hexdigest(),
        "completed_capture_rows": analysis["total_flows"],
        "incident_count": len(incidents),
        "replay_windows": client.request(f"{base}/replay", token=token)["total_windows"],
        "expected_evidence": expected,
    }
    (output / "expected-case.json").write_text(json.dumps(receipt, indent=2, sort_keys=True) + "\n")
    return receipt


def frontend_fingerprints(directory, client):
    index, _ = client.request("/")
    check(index == (directory / "index.html").read_bytes(), "The served HTML differs from the build.")
    records = {"index.html": sha256(index).hexdigest()}
    for path in sorted((directory / "assets").glob("*")):
        if path.suffix not in (".css", ".js"):
            continue
        served, _ = client.request(f"/assets/{path.name}")
        check(served == path.read_bytes(), "A served asset differs from the build.")
        records[f"assets/{path.name}"] = sha256(served).hexdigest()
    check(len(records) > 1, "No frontend assets were verified.")
    return records


def compare_workflows(args):
    output = args.output
    output.mkdir(mode=0o700)
    check(_fingerprint(args.baseline_archive)["sha256"] == PHASE23_SHA256, "The frozen Phase 23 archive differs.")
    with tarfile.open(args.baseline_archive) as archive:
        stream = archive.extractfile("release/phase23/manifest.json")
        with stream:
            baseline_manifest = json.load(stream)
    for record in baseline_manifest["source"]["files"]:
        actual = _fingerprint(args.baseline / record["path"])
        check(actual == {key: record[key] for key in actual}, f"Phase 23 source differs: {record['path']}.")
    configurations = {
        "phase23": (args.baseline, args.baseline / "frontend/dist"),
        "phase36": (ROOT, args.frontend),
    }
    capture = args.fixture / "capture.csv"
    capture_sha256 = _fingerprint(capture)["sha256"]
    models = args.fixture / "models"
    trials, builds = [], {}
    with ExitStack() as stack:
        clients = {}
        for label, (source, frontend) in configurations.items():
            client = stack.enter_context(deployment(source, frontend, models, output / label, output / f"{label}.log"))
            clients[label] = client
            builds[label] = {
                "api_sha256": _fingerprint(source / "api.py")["sha256"],
                "frontend_sha256": frontend_fingerprints(frontend, client),
            }
        for block, order in enumerate((("phase23", "phase36"), ("phase36", "phase23")), start=1):
            for position, label in enumerate(order, start=1):
                with (output / f"block-{block}-{label}.log").open("x") as log:
                    subprocess.run(
                        ["node", "scripts/browser_smoke.mjs", "--url", clients[label].url,
                         "--capture", str(capture), "--phase36-workflow"],
                        cwd=ROOT, stdout=log, stderr=subprocess.STDOUT, check=True, timeout=120,
                    )
                lines = (output / f"block-{block}-{label}.log").read_text().splitlines()
                trial = next(json.loads(line) for line in lines if line.startswith('{"kind":"netra_phase36_scripted_workflow"'))
                check(trial["capture_sha256"] == capture_sha256, "The workflow trial used different capture bytes.")
                check(all(task["completed"] for task in trial["observations"]), "A workflow did not find its expected flow.")
                trials.append({"block": block, "position": position, "release": label, **trial})
        demo_case(clients["phase36"], capture, output / "example")
    observations = {
        "schema": WORKFLOW_SCHEMA,
        "participants": 0,
        "baseline_archive_sha256": PHASE23_SHA256,
        "capture_sha256": capture_sha256,
        "model_sha256": {path.name: _fingerprint(path)["sha256"] for path in sorted(models.iterdir())},
        "builds": builds,
        "trials": trials,
    }
    (output / "workflow.json").write_text(json.dumps(observations, indent=2, sort_keys=True) + "\n")
    print(f"Recorded {len(trials)} automated workflow trials and a verified sample case.")


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("output", type=Path)
    for name in ("baseline", "baseline-archive", "fixture", "frontend"):
        parser.add_argument(f"--{name}", type=lambda value: Path(value).resolve(), required=True)
    args = parser.parse_args()
    args.output = args.output.resolve()
    compare_workflows(args)


if __name__ == "__main__":
    main()
