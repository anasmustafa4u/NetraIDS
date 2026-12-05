"""Render the later manuscript tables from frozen experiment and workflow receipts."""

import argparse
import json
from pathlib import Path
from statistics import median


ROOT = Path(__file__).resolve().parents[1]
POLICIES = (
    ("locked_boosted_trees", "Locked boosted trees / cutoff-only"),
    ("missing_rates", "Missing-rate gate"),
    ("outside_training_range", "Outside-training-range gate"),
    ("locked_logistic_regression", "Locked logistic regression"),
    ("always_benign", "Always benign"),
)


def receipt(name):
    return json.loads((ROOT / "benchmarks" / name).read_bytes())


def policy_table():
    reference = receipt("phase31-selection-v1.reference.json")["development_test"]
    rows = [r"\begin{tabular}{@{}lrrr@{}}", r"\toprule",
            r"Policy & Attack alerts & Benign alerts & Insufficient evidence \\", r"\midrule"]
    for key, name in POLICIES:
        policy = reference[key]
        counts = policy["all_in_scope"]
        insufficient = policy["insufficient_evidence"]
        omitted = f"{insufficient['benign']:,} / {insufficient['attack']:,}"
        rows.append(
            f"{name} & {counts['true_positives']:,} & {counts['false_alerts']:,} & " + "$" + omitted + r"$ \\"
        )
    return "\n".join([*rows, r"\bottomrule", r"\end{tabular}", ""])


def workflow_table():
    reference = receipt("phase36-workflow-v1.reference.json")
    rows = [r"\begin{tabular}{@{}llrrr@{}}", r"\toprule",
            r"Interface & Task & Completed & Median (ms) & Incorrect \\", r"\midrule"]
    for release in (23, 36):
        observations = [item for trial in reference["trials"] if trial["release"] == f"phase{release}"
                        for item in trial["observations"]]
        for key, title in (("incident_first_flow", "Incident evidence"), ("next_minute_first_flow", "Replay evidence")):
            task = [item for item in observations if item["task"] == key]
            times = [item["time_to_correct_flow_ms"] for item in task if item["completed"]]
            duration = f"{median(times):.1f}" if times else "Unavailable"
            incorrect = sum(item["incorrect_selections"] for item in task)
            rows.append(rf"Phase {release} & {title} & {len(times)}/{len(task)} & {duration} & {incorrect} \\")
    return "\n".join([*rows, r"\bottomrule", r"\end{tabular}", ""])


def systems_table():
    reference = receipt("phase36-systems-evidence-v1.json")
    rows = [r"\begin{tabular}{@{}p{0.19\linewidth}p{0.35\linewidth}p{0.38\linewidth}@{}}", r"\toprule",
            r"Property & Workload and check & Observed outcome \\", r"\midrule"]
    for index, entry in enumerate(reference["rows"]):
        if index:
            rows.append(r"\addlinespace")
        rows.append(" & ".join(r"\raggedright " + entry[key] for key in ("property", "workload", "outcome"))
                    + r" \tabularnewline")
    return "\n".join([*rows, r"\bottomrule", r"\end{tabular}", ""])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--check", action="store_true")
    args = parser.parse_args()
    for name, render in (("phase31_results.tex", policy_table), ("phase36_workflow.tex", workflow_table),
                         ("systems_evidence.tex", systems_table)):
        path = ROOT / "research" / name
        content = render()
        if args.check:
            if path.read_text() != content:
                parser.exit(1, f"{name} differs from its pinned receipt.\n")
        else:
            path.write_text(content)
    print("Phase 31, workflow, and systems tables match their versioned records.")


if __name__ == "__main__":
    main()
