# Phase 20 qualified model serving

NetraIDS can package a research candidate at its Phase 18 cutoff and score compatible upload rows in shadow mode. The running detector remains the primary decision source. Phase 18 nominated zero candidates and Phase 19 scored zero independent rows, so promotion is blocked. The boosted-tree bundle below is a demonstration of serving parity using frozen development evidence. [Candidate catalog](model-candidates.md) · [Selection results](evaluation-protocol.md) · [Independent outcome](phase19-evaluation.md)

## Run a shadow comparison

From the repository root, use the project environment and the locally trained Phase 17 artifacts. The packaging command checks the exact artifact bytes and runtime package versions before deserializing the fitted model. It writes a local bundle directory with the fitted artifact, feature contract, and provenance manifest. Running it again verifies the existing bundle.

```zsh
cd "$HOME/Desktop/hybrid-nids"
"$HOME/.venvs/netraids/bin/python" -m src.serving_bundle --candidate boosted_trees
export NETRA_SERVING_BUNDLE_DIR="$PWD/data/processed/netraids-serving-v1"
"$HOME/.venvs/netraids/bin/python" -m uvicorn api:app --host 127.0.0.1 --port 8001 --workers 1
```

Run this in a second terminal when the frontend needs starting. The backend must have the same `NETRA_INTEGRATION_TOKEN` configured for the existing operator tools. Paste that token into **Model lifecycle** to load serving controls. The serving registry is saved to `serving-v1.json` alongside the legacy lifecycle registry. Set `NETRA_SERVING_STATE` to use a separate writable path. Each registry file belongs to one server process.

```zsh
cd "$HOME/Desktop/hybrid-nids"
VITE_API_URL=http://127.0.0.1:8001 npm --prefix frontend run dev -- --host 127.0.0.1 --port 5173 --strictPort
```

1. Open **Model lifecycle**, then **Qualified model serving**. Look for pending qualification, the installed `boosted_trees` model, and its exact cutoff and SHA-256 fingerprint.
2. Load serving controls and select the bundle for shadow scoring. Enter your operator name and reason. The history records the revision, operator label, reason, time, and model identities. The existing shared token authorizes the action and the operator enters the attribution label.
3. Upload a compatible CSV or a PCAP in **Captures**. Return to **Model lifecycle** to see the recorded revision, eligible rows, excluded rows, and disagreements. Shadow comparison uses the same eligible rows for both models. Download the result CSV for `research_shadow_score` and `is_research_shadow_alert`.
4. Clear the shadow and analyze the capture again. The fresh analysis reflects the new revision. An earlier saved analysis retains its original serving identities.

The shadow contract requires original TCP or UDP protocol metadata, whole-microsecond duration, forward and reverse packets, and transport payload counters. Rates are derived from those measurements. Cases such as missing protocol, explicit IPv6, or invalid counters appear as unscored in the shadow report. A zero-duration row retains missing rates and is passed through the fitted estimator's existing missing-value handling. The legacy upload detector must still accept the input.

## Qualification and audit

Only the installed bundle that matches a reviewed calibration nominee and independent confirmation can enter rollout or become the qualified primary. The candidate's observed recall and false-alert rates and their capture-group interval endpoints must clear the Phase 18 bounds. Serving changes are revisioned atomically. Qualified primary alerts appear in flow evidence, incidents, replay, and the redacted SIEM export alongside behavioral context. [Frozen protocol](../benchmarks/evaluation-protocol-v1.json) · [Frozen phase 19 report](../benchmarks/phase19-evaluation-v1.reference.json)

A reviewed evidence release can provide `external.confirmation` with the scoring artifact, strict cutoff and contract bindings, the admitted source and score fingerprints, and the confusion counts for each original recording. The runtime verifies the total scored population and recomputes the registered recording-group intervals before allowing promotion. [Evidence gate](../src/serving_qualification.py)

The Phase 32 study applies the same registered interval criteria to a locked evidence-aware policy. Its current receipt is inconclusive because admission and nomination are pending. [Locked independent evaluation](phase32-evaluation.md)

## Stage and roll back a qualified release

Enable durable capture history with `NETRA_DURABLE_JOBS=1` and use the operator token in **Model lifecycle**. Keep the baseline model and bundle installed so they remain available for rollback.

1. Select the qualified bundle for shadow scoring. Analyze a capture, then open **Evaluation** to inspect disagreement rows and **Model lifecycle** to review paired impact. The incident comparison uses the same flows and behavioral context for both policies. Compare incident counts and contributing flow counts as review-workload estimates.
2. In **Casebook**, create a case for the capture, record the review, pin relevant evidence, and set the decision to **Confirmed**. The case owner selects the current case revision under **Qualified model serving**, supplies an operator name and reason, and starts **10% rollout**.
3. Analyze and review a capture under each new serving revision before advancing to **50%** and then **full exposure**. At each step the server checks independent qualification and binds the change to the saved case revision, capture and policy fingerprints, candidate identity, and paired impact.
4. Select **Roll back primary model** to stop a staged release or restore the previous verified primary after promotion. The next analysis uses the restored detector. Earlier captures and case revisions retain their original decision records and fingerprints. Legacy primary changes are held during staged and qualified serving so the existing detector stays available for recovery.

The server assigns each capture to a bucket by taking the SHA-256 of its original bytes modulo 100. A bucket below the exposure percentage uses the qualified candidate throughout that analysis. Other captures use the baseline while the candidate scores in shadow. A candidate scoring failure during staging keeps the baseline in charge and records the fallback. Exposure specifies the eligible bucket range. The realized proportion of captures or flows depends on the uploads. The setting is evaluated once at analysis start.

The protected change endpoints are `POST /models/serving/stage`, `/models/serving/advance`, `/models/serving/promote`, and `/models/serving/rollback`. Each takes the operator token, actor, reason, and expected serving revision. The first three also take the private capture session and the case ID and revision. The operator history records independent qualification alongside operational counts. The public status excludes the case references.

The managed-job and package regression checks cover strict cutoff ties, nullable exclusions, failed artifact verification, denial with the current research evidence, synthetic promotion and rollback, and immutable historical results. [Managed-job tests](../tests/test_serving_api.py) · [Package tests](../tests/test_serving_bundle.py)

## Local verification

The packaged boosted trees used score `> 0.4684037104774665` and artifact SHA-256 `d439832cfe2a456042ac518409007ce9cbe6854c1a7056cf222161ffb25ac93e`. A 128-row slice of `Thursday-WorkingHours-Morning-WebAttacks.pcap_ISCX.csv` used the first 96 benign and first 32 web-attack rows in source order. Every one of the 127 eligible scores matched direct offline inference bit for bit in both the API response and downloaded CSV. The one unsupported-protocol row stayed unscored. The bundled benign PCAP yielded 650 eligible flows and zero shadow alerts. Both exercises test serving behavior. The independent evaluation remains pending. [Managed-job tests](../tests/test_serving_api.py) · [Qualification tests](../tests/test_serving_qualification.py)
