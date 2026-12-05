# Phase 32 locked independent evaluation

**Outcome: inconclusive before scoring.** Phase 30 admitted zero sources, and Phase 31 locked no calibration nominee. The preregistered TRUST Lab testbed remains pending. Its verified eligible group counts are unavailable. The Phase 32 run scored zero independent flows and recorded no confusion counts, rates, or uncertainty intervals. The result supplies no basis for promotion. [Admission review](phase30-admission.md) · [Calibration selection](phase31-selection.md) · [Locked evaluation receipt](../benchmarks/phase32-evaluation-v1.reference.json)

## Reproduce the outcome

Run this from the repository root in the project's Python environment.

```bash
python3 -m src.locked_independent_evaluation
python3 -m src.locked_independent_evaluation --check
```

The command verifies the study's SHA-256 references to admission, selection, protocol, feature contract, and candidate evidence. It reruns the ranking check against the calibration receipt and verifies the nested policy lock. The receipt identifies the scoring code and explicitly marks unavailable fields. This blocked run ends before opening the matrix, score-ready admission receipt, or model artifacts. [Study plan](../benchmarks/phase32-evaluation-v1.json) · [Runner](../src/locked_independent_evaluation.py)

## Run a reviewed eligible study

A future reviewed study needs a registered primary with documented feature and label eligibility, verified source hashes, disjoint recording lineage, and enough class-bearing groups. It also needs a qualifying Phase 31 policy lock with the gate, training ranges, a model fingerprint, and a strict cutoff. Use the trusted SHA-256s obtained from the reviewer for the plan and score-ready admission receipt. The five JSON references named in the plan are stored alongside it. The separate score-ready admission binds the exact normalized matrix to the full selection receipt, protocol, and contract, and reconciles source identities and original recording class counts with the admission review. Each matrix `capture_id` identifies a verified source in that receipt. The required CSV columns follow the earlier confirmation procedure. [Score-ready admission and matrix format](phase19-evaluation.md#confirm-a-qualified-nominee-on-independent-data)

```bash
python3 -m src.locked_independent_evaluation \
  --plan "$netra_reviewed_study" --plan-sha256 "$netra_reviewed_study_sha" \
  --admission "$netra_reviewed_admission" --admission-sha256 "$netra_reviewed_admission_sha" \
  --matrix "$netra_admitted_matrix" --candidates-dir "$netra_trusted_candidates" \
  > "$netra_evaluation_receipt"
```

The runner verifies the cross-file fingerprints, reviewed development overlap checks, and runtime identities. It checks rate parity against the feature contract and uses the validated CSV values for scoring, matching the representation used in calibration. It keeps abstentions in the full-population denominators and reports them separately alongside scored-only results. The receipt records the locked gate and cutoff, matrix and source SHA-256s, ordered decision and score digests, and confusion counts for each original recording. A second reviewer can rerun the command against the same inputs and compare the aggregate receipts byte-for-byte.

The original-recording bootstrap needs at least ten independent groups, at least five with benign flows and five with attack flows. Qualification requires observed recall and its lower 95% interval endpoint to reach 10%. Both the observed benign false-alert rate and its upper 95% endpoint must stay at or below 0.1%. A sparse or degenerate interval yields an inconclusive result. The report retains available counts and intervals for results that miss the thresholds. A future serving release requires its own reviewed evidence and rollout. [Frozen protocol](../benchmarks/evaluation-protocol-v1.json) · [Qualification rule](../src/serving_qualification.py)

Synthetic fixtures exercise the admitted scoring path, abstention, strict threshold, recording counts, and the independent bounds. [Locked evaluation tests](../tests/test_locked_independent_evaluation.py) · [Earlier confirmation compatibility tests](../tests/test_independent_confirmation.py)
