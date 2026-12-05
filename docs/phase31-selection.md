# Phase 31 development policy selection

No policy met the calibration gate. The highest-ranked candidate detected two of 2,216 attacks on July 6. Both evidence gates retained the original cutoff and produced the same attack and benign alert counts as the locked boosted-trees policy on July 7. [Registered plan](../benchmarks/phase31-selection-v1.json) · [Aggregate receipt](../benchmarks/phase31-selection-v1.reference.json)

## Matched experiment

All candidate policies use the same pinned histogram boosted-trees model from the 900,000-flow training split. The original cutoff and a cutoff-only recheck are controls. A locked logistic regression from the same training set and an always-benign rule provide additional baselines.

The first policy abstains if a derived rate is unavailable. In the admitted development matrix, this happens on valid zero-duration flows. The second abstains if an observed feature falls outside the closed minimum and maximum learned for that feature from training. Each gate also has a comparison at the original cutoff. Learning the bounds from the training split and fixing the cutoffs on July 6 precede the runner's first read of the July 7 split.

The registered benign false-alert cap is 0.1% and the minimum calibration attack recall is 10%. The threshold uses a strict greater-than comparison and the full benign population for the alert budget. Abstained attacks count as undetected for population recall. Among candidates meeting the risk criteria, rank by detected attacks, fewer false alerts, higher coverage, then policy ID. The protocol plans recording-group resampling for confirmation. July 6 and July 7 each contain one original recording group, so their counts are descriptive. Both recordings were studied in the earlier phase. [Frozen operating-point protocol](evaluation-protocol.md)

## Results

| Policy | July 6 attack alerts | July 6 benign alerts | July 7 attack alerts | July 7 benign alerts | July 7 insufficient evidence, benign / attack |
| --- | ---: | ---: | ---: | ---: | ---: |
| Locked boosted trees / cutoff-only | 2 | 453 | 81,538 | 358 | 0 / 0 |
| Missing-rate gate | 2 | 453 | 81,538 | 358 | 389 / 138 |
| Outside-training-range gate | 2 | 452 | 81,538 | 358 | 33 / 0 |
| Locked logistic regression | 0 | 456 | 21,451 | 579 | 0 / 0 |
| Always benign | 0 | 0 | 0 | 0 | 0 / 0 |

The cutoff for each candidate was `0.4684037104774665`. The range gate ranked first because it removed one calibration benign alert, followed by cutoff-only and the missing-rate gate. All candidates had 0.0903% calibration recall. The three boosted-tree policies each reached 28.222% recall and 0.0865% benign false alerts across the full July 7 population. The missing-rate policy scored 702,364 of 702,891 flows (99.9250% coverage). Its conditional recall rose to 28.235% after 138 undetected attacks were marked insufficient evidence. Those 138 attacks remain in the full-population miss count. The receipt includes subgroup counts for Bot, DDoS and PortScan, class-bearing coverage, separately labeled fixed-cutoff comparisons, and one decision digest per policy and partition.

## Reproduce

Use the pinned Phase 16 corpus and verified Phase 17 fitted artifacts. The runner reads the two named model artifacts after verifying their SHA-256s and checks the Python, platform, and package identities of the original fit. On that runtime the check requires exact equality of cutoffs, ranking, aggregate counts and decision digests. The receipt also pins the plan, scoring code, and all three populations.

```bash
VECLIB_MAXIMUM_THREADS=1 LOKY_MAX_CPU_COUNT=1 python3.13 -m src.development_policy_selection \
  --corpus-dir data/processed/netraids-corpus-v1 \
  --candidates-dir data/processed/netraids-candidates-v1 --check

python3 -m pytest -q tests/test_development_policy_selection.py
```

Omit `--check` to emit a fresh aggregate receipt to standard output. The run opens development inputs only. [Corpus reconstruction](training-corpus.md) · [Candidate fitting and runtime](model-candidates.md)
