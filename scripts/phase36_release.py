"""Freeze and verify the Phase 36 release and its portable synthetic demo."""

import argparse
from importlib.metadata import version
import json
from pathlib import Path, PurePosixPath
import shutil
import subprocess
import sys
import tarfile
from tempfile import TemporaryDirectory

from scripts.freeze_release import (
    RESEARCH_PROFILE, ROOT, _fingerprint, _git_state, _regular_file, _source_files, _tree_hash, write_file_bundle,
)
from scripts.phase36_review import DEMO_SCHEMA, WORKFLOW_SCHEMA, comparable_evidence, demo_case, deployment, frontend_fingerprints
from src.evidence_package import verify_evidence_package


RELEASE = "netraids-phase36-v1"
RELEASE_DIR = "release/phase36"
MANIFEST_PATH = f"{RELEASE_DIR}/manifest.json"
WORKFLOW_RECEIPT = "benchmarks/phase36-workflow-v1.reference.json"
BASELINE_SOURCE = "release/phase23/netraids-phase23-v1-source.tar.gz"
RECEIPTS = (
    "benchmarks/phase30-admission-v1.json", "benchmarks/phase30-admission-v1.reference.json",
    "benchmarks/phase31-selection-v1.json", "benchmarks/phase31-selection-v1.reference.json",
    "benchmarks/phase32-evaluation-v1.json", "benchmarks/phase32-evaluation-v1.reference.json",
    "benchmarks/ocsf-1.4.0-netraids-v1.schema.json", "benchmarks/phase35-pilot-v1.reference.json",
    "benchmarks/phase36-systems-evidence-v1.json", WORKFLOW_RECEIPT,
)
MODEL_NAMES = ("isolation_forest.joblib", "random_forest.joblib")
EXHIBITS = (
    "rc1_results.tex", "phase23_results.tex", "phase23_figure.tex",
    "phase31_results.tex", "phase36_workflow.tex", "systems_evidence.tex",
)
RENDERERS = ("render_rc1_results.py", "render_phase23_results.py", "render_phase36_results.py")


def checked(condition, message):
    if not condition:
        raise ValueError(message)


def write_json(path, payload):
    with path.open("x", encoding="utf-8") as output:
        json.dump(payload, output, indent=2, sort_keys=True)
        output.write("\n")


def file_record(root, name):
    relative = PurePosixPath(name)
    checked(not relative.is_absolute() and ".." not in relative.parts and name == relative.as_posix(),
            "Invalid release file path.")
    path = _regular_file(root, name)
    checked(path is not None, f"Missing release file {name}.")
    return {"path": name, **_fingerprint(path)}


def build_inputs(frontend):
    yield "index.html"
    for directory, suffixes in (("assets", {".js", ".css", ".png", ".svg", ".webp", ".woff2"}),
                                ("benchmarks", {".json"})):
        for path in sorted((frontend / directory).iterdir()):
            if path.suffix in suffixes and not path.is_symlink() and path.is_file():
                yield path.relative_to(frontend).as_posix()
    for name in ("favicon.svg", "icons.svg"):
        if (frontend / name).is_file():
            yield name


def stage_inputs(stage, fixture, frontend, example):
    source_names = {item["path"] for item in _source_files(ROOT, RESEARCH_PROFILE)}
    source_names.discard("docs/project-handoff.md")
    source_names.update((*RECEIPTS, BASELINE_SOURCE, "research/manuscript.pdf",
                         f"{RELEASE_DIR}/README.md", f"{RELEASE_DIR}/study-protocol.md"))
    source_files = [file_record(ROOT, name) for name in sorted(source_names)]
    for item in source_files:
        name = item["path"]
        target = stage / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(ROOT / name, target)
        checked(file_record(stage, name) == item, f"Release source changed during packaging: {name}.")

    additional = {"demo/capture.csv": fixture / "capture.csv"}
    additional.update({f"demo/models/{name}": fixture / "models" / name for name in MODEL_NAMES})
    additional.update({f"frontend/dist/{name}": frontend / name for name in build_inputs(frontend)})
    additional.update({f"{RELEASE_DIR}/{name}": example / name for name in ("sample-case.zip", "expected-case.json")})
    for name, source in additional.items():
        checked(not source.is_symlink() and source.is_file(), f"Invalid release input for {name}.")
        target = stage / name
        target.parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(source, target)
    return source_files, [file_record(stage, name) for name in sorted(additional)]


def validate_demo(root, manifest):
    demo = manifest["demo"]
    case_path = root / RELEASE_DIR / "sample-case.zip"
    sample = json.loads((root / RELEASE_DIR / "expected-case.json").read_bytes())
    workflow = json.loads((root / WORKFLOW_RECEIPT).read_bytes())
    checked(sample["schema"] == DEMO_SCHEMA and workflow["schema"] == WORKFLOW_SCHEMA, "Unexpected demo or workflow schema.")
    checked(file_record(root, BASELINE_SOURCE)["sha256"] == workflow["baseline_archive_sha256"],
            "The packaged Phase 23 baseline differs from the workflow run.")
    checked(sample["case_archive_sha256"] == _fingerprint(case_path)["sha256"], "Sample case archive differs.")
    evidence = verify_evidence_package(case_path, sample["case_manifest_sha256"])
    checked(comparable_evidence(evidence) == sample["expected_evidence"], "Sample case evidence differs.")
    checked(evidence["capture"]["sha256"] == demo["capture"]["sha256"] == workflow["capture_sha256"],
            "The demo fixture, case and workflow use different captures.")
    model_digests = {Path(entry["path"]).name: entry["sha256"] for entry in demo["model_files"]}
    checked(model_digests == workflow["model_sha256"], "The packaged model fingerprints differ from the workflow run.")
    checked(evidence["models"]["random_forest"]["sha256"] == model_digests["random_forest.joblib"]
            and evidence["models"]["isolation_forest"]["sha256"] == model_digests["isolation_forest.joblib"],
            "The sample case uses different model artifacts.")
    checked(workflow["builds"]["phase36"]["api_sha256"] == _fingerprint(root / "api.py")["sha256"],
            "The packaged API differs from the workflow run.")
    for relative, digest in workflow["builds"]["phase36"]["frontend_sha256"].items():
        checked(file_record(root, f"frontend/dist/{relative}")["sha256"] == digest, "A packaged dashboard asset differs.")
    return sample


def freeze(destination, fixture, frontend, example):
    destination.mkdir(mode=0o700)
    with TemporaryDirectory(prefix="netra-release-") as directory:
        stage = Path(directory)
        sources, additional = stage_inputs(stage, fixture, frontend, example)
        manifest = {
            "schema": "netraids-phase36-release-v1",
            "release": RELEASE,
            "git": _git_state(ROOT),
            "source": {"tree_sha256": _tree_hash(sources), "files": sources},
            "demo": {
                "scope": "synthetic_workflow_verification",
                "capture": file_record(stage, "demo/capture.csv"),
                "capture_rows": 8,
                "generator": file_record(stage, "scripts/deployment_smoke.py"),
                "model_files": [file_record(stage, f"demo/models/{name}") for name in MODEL_NAMES],
            },
            "support_files": additional,
        }
        validate_demo(stage, manifest)
        manifest_file = destination / "manifest.json"
        write_json(manifest_file, manifest)
        archive = destination / f"{RELEASE}.tar.gz"
        write_file_bundle(archive, stage, sorted(sources + additional, key=lambda item: item["path"]),
                          extra=(MANIFEST_PATH, manifest_file.read_bytes()))
    return archive


def verify_files(root):
    manifest = json.loads((root / MANIFEST_PATH).read_bytes())
    checked(manifest["schema"] == "netraids-phase36-release-v1" and manifest["release"] == RELEASE,
            "Unexpected Phase 36 release manifest.")
    sources = manifest["source"]["files"]
    checked(_tree_hash(sources) == manifest["source"]["tree_sha256"], "The release source inventory differs.")
    files = sources + manifest["support_files"]
    paths = {entry["path"] for entry in files}
    checked(len(paths) == len(files), "The release includes duplicate file paths.")
    for entry in files:
        checked(file_record(root, entry["path"]) == entry, f"Release file differs: {entry['path']}.")
    for prefix in ("demo/models", "frontend/dist"):
        actual = {path.relative_to(root).as_posix() for path in (root / prefix).rglob("*")
                  if path.is_file() or path.is_symlink()}
        checked(actual == {name for name in paths if name.startswith(prefix + "/")}, f"Unexpected files in {prefix}.")
    return manifest


def verify_runtime(root, python):
    script = """
import json
from importlib.metadata import version
from pathlib import Path
pins = {}
for name in ("requirements-benchmark.txt", "requirements-runtime.txt"):
    for line in Path(name).read_text().splitlines():
        if "==" in line:
            package, expected = line.strip().split("==", 1)
            actual = version(package)
            if actual != expected:
                raise SystemExit(f"{package} expected {expected}, found {actual}")
            pins[package] = actual
print(json.dumps(pins, sort_keys=True))
"""
    return json.loads(subprocess.check_output([str(python), "-c", script], cwd=root))


def regenerate_exhibits(root, python):
    before = {name: _fingerprint(root / "research" / name)["sha256"] for name in EXHIBITS}
    for renderer in RENDERERS:
        subprocess.run([str(python), f"research/{renderer}"], cwd=root, check=True)
    after = {name: _fingerprint(root / "research" / name)["sha256"] for name in EXHIBITS}
    checked(before == after, "Regenerated manuscript exhibits differ from the frozen files.")
    return after


def clean_review(archive, checksum, output, python):
    archive_sha256 = _fingerprint(archive)["sha256"]
    checked(archive_sha256 == checksum, "The bundle differs from its trusted SHA-256.")
    output.mkdir(mode=0o700)
    root = output / "extracted"
    root.mkdir()
    with tarfile.open(archive) as bundle:
        bundle.extractall(root, filter="data")
    manifest = verify_files(root)
    reference = validate_demo(root, manifest)
    runtime = verify_runtime(root, python)
    exhibits = regenerate_exhibits(root, python)
    frontend = root / "frontend/dist"
    with deployment(root, frontend, root / "demo/models", output / "results", output / "api.log", python=python) as client:
        assets = frontend_fingerprints(frontend, client)
        reproduced = demo_case(client, root / "demo/capture.csv", output / "reproduced", reference=reference)
    receipt = {
        "schema": "netraids-phase36-clean-review-v1",
        "archive_sha256": archive_sha256,
        "source_tree_sha256": manifest["source"]["tree_sha256"],
        "runtime_packages": runtime,
        "served_frontend_sha256": assets,
        "reproduced_exhibits_sha256": exhibits,
        "reference_case_manifest_sha256": reference["case_manifest_sha256"],
        "reproduced_case_manifest_sha256": reproduced["case_manifest_sha256"],
        "reproduced_case_archive_sha256": reproduced["case_archive_sha256"],
        "capture_rows": reproduced["completed_capture_rows"],
        "incidents": reproduced["incident_count"],
        "replay_windows": reproduced["replay_windows"],
        "case_evidence_matches": True,
        "case_redaction_verified": True,
    }
    write_json(output / "clean-review.json", receipt)
    print("Verified the extracted release, reproduced the redacted case, and regenerated the manuscript exhibits.")


def absolute_path(value):
    return Path(value).absolute()


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest="command", required=True)
    bundle = commands.add_parser("freeze", help="package the checked build and synthetic demo")
    for name in ("destination", "fixture", "frontend", "example"):
        bundle.add_argument(f"--{name}", type=absolute_path, required=True)
    review = commands.add_parser("review", help="extract and verify the bundle in a fresh directory")
    review.add_argument("--archive", type=absolute_path, required=True)
    review.add_argument("--sha256", required=True)
    review.add_argument("--output", type=absolute_path, required=True)
    review.add_argument("--python", type=absolute_path, default=Path(sys.executable))
    args = parser.parse_args()
    if args.command == "freeze":
        print(freeze(args.destination, args.fixture, args.frontend, args.example))
    else:
        clean_review(args.archive, args.sha256, args.output, args.python)


if __name__ == "__main__":
    main()
