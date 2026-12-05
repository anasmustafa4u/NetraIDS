# NetraIDS phase history and roadmap

Use the phase history to trace a regression to the feature, code, and check that introduced it. Phases 1–12 record the implemented work through NetraIDS 2.2.0 RC1. The Phase 23 snapshot freezes the Phase 20 serving workflow, Phase 21 comparison workspace, Phase 22 frontend motion, and the research results. Independent confirmation remains inconclusive and promotion is pending. [Phase 23 snapshot](../release/phase23/README.md) · [Operator guide](operator-guide.md) · [Research record](../research/README.md)

[Next implementation roadmap, Phases 24–36](#phases-24-to-36-roadmap)

[Final-year engineering extension, Phases 37–48](phase37-48-roadmap.md)

## Phases 1–12 implementation history

| Phase | What shipped | Where to check if it breaks |
| --- | --- | --- |
| **1. Animated dashboard** | Built the NetraIDS capture workspace, network radar hero, scroll-driven detection pipeline story, pointer effects, light and dark themes, responsive layout, and reduced-motion support. | Open **Captures**, follow the detection pipeline, and scroll through its chapters. Compare desktop pointer behavior, mobile layout, and system reduced motion. [Radar](../frontend/src/NetworkRadar.jsx) · [Scroll story](../frontend/src/PipelineStory.jsx) · [Cursor](../frontend/src/SignalCursor.jsx) · [Chrome smoke](../scripts/browser_smoke.mjs) |
| **2. Flow evidence** | Added server-paginated flow search and signal filters, coverage and provenance, a behavioral timeline linked to contributing flows, and an inspector for the exact original row. Completed captures use indexed SQLite evidence. | Analyze a capture, open **Flow evidence**, filter the rows, and inspect a flow linked from a behavioral event. Check that the inspector shows the same row and returns focus on Escape. [Evidence workspace](../frontend/src/FlowEvidence.jsx) · [SQLite store](../src/evidence_store.py) · [API tests](../tests/test_evidence_api.py) |
| **3. Background capture analysis** | Moved dashboard captures and samples into bounded private jobs with upload progress, queue stages, cancellation, session-specific status and downloads, and recovery after a refresh once the job ID was known. | Start a capture, browse during processing, refresh, and check progress or cancellation. A backend restart or result expiry requires a new analysis. For a lost initial submission response, see the Phase 13 changes. [Job manager](../src/analysis_jobs.py) · [Browser job hook](../frontend/src/useAnalysisJobs.js) · [Job tests](../tests/test_jobs_api.py) |
| **4. CSV and PCAP feature contract** | Standardized feature aliases and units, normalized timestamps to UTC, separated observed packet counts from median-imputed model inputs, and checked parity between CSV and PCAP-derived features. | Compare the duration, packet counts, and timestamps for the same traffic in CSV and PCAP. Check the source exporter and units if columns match but scores differ. [Flow contract](../src/flow_contract.py) · [Converter](../src/pcap_converter.py) · [Parity tests](../tests/test_extractor_contract.py) |
| **5. Reproducible benchmark** | Versioned the CIC-IDS2017 sample and capture-separated split. The reference model and fitted medians use 93,323 flows from six training captures. The DDoS and PortScan test captures contribute 32,000 held-out flows. The reference publishes confusion counts and 95% Wilson intervals. | Run `python3.13 -m src.benchmark_captures --verify` in the pinned benchmark environment. Check the sample checksum, split manifest, and dependency pins if scores drift. [Dataset manifest](../benchmarks/cicids2017-v1.json) · [Reference report](../benchmarks/cicids2017-v1.reference.json) · [Commands](../README.md#reproduce-the-reference-benchmark) |
| **5.2. Three-model comparison** | Added benchmark graphs and per-upload comparison for Random Forest, thresholded Linear Regression, and a feed-forward neural network. Measured accuracy uses usable ground truth. Unlabeled PCAPs and CSVs show prediction distributions. | In **Evaluation**, check **Model accuracy benchmark** and **Capture model comparison**. Verify the fitted comparison bundle if the per-file charts are unavailable. Run `python3.13 -m src.compare_benchmark_models --verify` for the benchmark. [Comparison code](../src/capture_model_comparison.py) · [Dashboard instructions](../README.md#compare-model-accuracy) |
| **6. Detection policy** | Versioned and fingerprinted deployed thresholds and model artifacts. Showed each signal’s eligible population, recall, benign false-alert rate, uncertainty intervals, and learned-model disagreements. Added downloadable evaluation evidence. | Open **Evaluation → Detection policy** and compare decision rules, flow denominators, and the capture and policy fingerprints in the exported JSON. [Policy](../src/detection_policy.py) · [Metrics](../src/detection_policy_metrics.py) · [Regression tests](../tests/test_detection_policy_metrics.py) |
| **7. Incident correlation** | Grouped related flows and overlapping behavioral events into incidents, exposed grouping reasons and linked evidence, and stored an append-only history of analyst outcomes and notes. | Open **Incidents**, inspect why flows were grouped, follow a link to the original row, and save an outcome. Read Phase 13 if the problem involves a draft while another capture finishes. [Correlation](../src/incident_correlation.py) · [Feedback store](../src/incident_store.py) · [Correlation tests](../tests/test_incident_correlation.py) |
| **8. Capture replay** | Indexed recorded flows into UTC minute windows, added keyboard-accessible scrubbing and playback, and synchronized replay with the flows and findings in each window. | In **Replay**, seek away and return to the same UTC window. Compare counts and flow IDs. Check timestamp coverage when a flow appears in evidence but outside the indexed timeline. [Replay store](../src/replay_store.py) · [Replay API tests](../tests/test_replay_api.py) |
| **9. Telemetry and integrations** | Added operator-authorized read-only CSV snapshot import, session deduplication, downloadable redacted NDJSON, and idempotent publication to a local SIEM outbox with bounded retries. | In **Integrations**, enter the configured operator token, load snapshots, and import a finished CSV. The app opens **Captures** to show the accepted job. Repeat import and publication to check deduplication. [Operator setup](operator-guide.md#enable-operator-controls-feeds-and-an-outbox) · [Integrations tests](../tests/test_integrations_api.py) · [SIEM export tests](../tests/test_siem_export.py) |
| **10. Model lifecycle** | Added capture drift against a versioned reference, an installed Random Forest challenger running in shadow mode, and an operator registry for audited promotion and rollback. Analysis records carry the model revision they ran with. | In **Model lifecycle**, load operator controls and select a shadow model. Run a fresh capture to see comparisons. After promotion or rollback, verify the new revision and artifact fingerprint on another fresh capture. [Lifecycle registry](../src/model_lifecycle.py) · [Drift reference](../benchmarks/capture-drift-v1.json) · [Lifecycle tests](../tests/test_model_lifecycle_api.py) |
| **11. Deployment and reliability** | Added pinned build inputs, a same-origin container and Compose configuration, CI, liveness and readiness probes, structured request logs, metrics, and browser, accessibility, queue load, and restart smoke checks. | Check `/livez`, `/readyz`, and `/metrics`, then run the smoke checks on a clean deployment. The verified native smoke used a small fixture. The frozen RC1 container still needs an exercised Docker build and run. [CI workflow](../.github/workflows/ci.yml) · [Smoke commands](../README.md#verify-a-clean-deployment) · [RC1 deployment evidence](../release/README.md#deployment-exercised) |
| **12. Independent validation and release** | Froze the RC1 source and model fingerprints, ran offline evaluation on 457,044 labeled ASEADOS-SDN-IoT flows, verified a separate managed-upload and replay deployment receipt, and documented the operator demo. | Extract the RC1 source archive before verifying the historical manifest. The external run recorded zero attack recall for both the deployed Random Forest and binary classifier. Isolation Forest achieved 17.450% recall at a 14.346% benign false-alert rate. [Release artifacts and results](../release/README.md) · [Reproduction commands](../README.md#independent-release-validation) |

Use a labeled compatible CSV to investigate measured accuracy and a PCAP to investigate extractor behavior, predictions, and replay. The three-model comparison bundle, the deployed models, and the Phase 5 benchmark each have their own artifacts. Match the capture digest, runtime contract, model fingerprint, and policy version before comparing results across runs. [Accuracy and provenance](../README.md#compare-model-accuracy) · [Flow data contract](../README.md#flow-data-contract)

## Phases 13–23 roadmap

### Phase 13 — Repair the audit blockers

**Complete.** Made the private job queue the capture entry point and retired the old routes with HTTP 410. Added owner-scoped submission IDs so an accepted upload can be recovered if its response is lost. Fixed inflated PCAP payload lengths from Ethernet padding and removed exact placeholder labels from evaluation. Retained unsaved incident review drafts in the current tab when a new job finishes.

**Evidence.** The Python suite passed 183 tests and 90 subtests, and the frontend passed 13 tests. Chrome recovered a dropped acceptance response and restored the incident draft. The bundled benign PCAP produced 650 flows under extractor v2. All six confusion matrices on the pinned external CSV matched RC1 with the same model artifacts. [Managed API](../api.py) · [Job recovery](../frontend/src/useAnalysisJobs.js) · [Extractor parity](../tests/test_extractor_contract.py) · [Research evidence](../research/README.md#evidence-ledger)

### Phase 14 — Multi-dataset inventory

**Complete.** Cataloged 11 dataset variants with publisher sources, acquisition paths, reuse terms, schema and label risks, population estimates, and capture lineage. CSE-CIC-IDS2018 is the first expansion candidate. TRUST Lab is reserved for the primary independent evaluation, pending contract and session-provenance checks. ASEADOS-SDN-IoT remains the pinned regression dataset.

**Evidence.** The deployed RC1 forest fit 163,315 flows, giving a target of 816,575–979,890 eligible training flows after validation, deduplication, and splitting. Verified AWS listing metadata for ten processed CSE-CIC-IDS2018 objects. Phase 15 qualifies the file contents and feature contract. Phase 16 measures the eligible training population. [Dataset inventory](dataset-inventory.md) · [Inventory verifier](../src/dataset_inventory.py) · [Research ledger](../research/README.md#evidence-ledger)

### Phase 15 — Shared feature and label contract

**Complete.** Versioned a shared seven-feature training contract and implemented CIC-IDS2017 and CSE-CIC-IDS2018 adapters. Both emit a uniform feature order, source-specific labels, capture-day grouping, and row-level provenance. Each source report includes its fingerprint, accepted classes, exclusions, and timestamp coverage.

**Evidence.** Verified synthetic parity, audited eight local CIC-IDS2017 CSVs and one official CSE-CIC-IDS2018 file, and recorded 3,152,883 structurally eligible rows before deduplication and splitting. The other source candidates retain their Phase 14 status until their data is qualified. [Shared flow contract](shared-flow-contract.md) · [Source reports](../benchmarks/shared-flow-contract-v1.reference.json) · [Parity fixtures](../tests/test_training_flow_contract.py)

### Phase 16 — Versioned training corpus and splits

**Complete.** Built the pooled corpus from SHA-256-pinned inputs, assigned whole recording days to development partitions, and added training deduplication, deterministic cohort quotas, and cross-partition overlap checks. The independent families in the inventory remain sealed.

**Evidence.** Published 900,000 training flows from the two qualified source collections, 458,527 calibration flows, and 702,891 development-test flows. The training cohort is 5.51× the deployed baseline, with all planned quotas met. The receipt records the exact source and output digests, duplicate counts, feature overlap, and per-source classes. [Training corpus](training-corpus.md) · [Frozen split plan](../benchmarks/training-corpus-v1.json) · [Reference manifest](../benchmarks/training-corpus-v1.reference.json)

### Phase 17 — Train comparable candidates

**Complete.** Fitted Random Forest, benign-only Isolation Forest, thresholded Linear Regression, Logistic Regression, a neural baseline, Histogram Boosted Trees, and an always-benign baseline. Every candidate used a training-only fit and scored the same 458,527 calibration flows at a documented fixed cutoff.

**Evidence.** The receipt records corpus and code digests, seeds, preprocessing, confusion counts, artifact and score hashes, fit and scoring time, and peak process memory. The Phase 16 development test and reserved external families remain sealed. [Candidate results](model-candidates.md) · [Research receipt](../benchmarks/model-candidates-v1.reference.json)

### Phase 18 — Freeze the evaluation and selection protocol

**Complete.** Froze the 0.1% benign false-alert cap, 10% recall nomination floor, deterministic tie-breaks, 5-point minimum recall gain in the matched-size comparison, and paired capture-group uncertainty requirements before scoring any holdout with the new candidates.

**Evidence.** All candidate artifacts and calibration score fingerprints were verified. The highest-ranked candidate detected 10 of 2,216 attacks at 426 false alerts among 456,311 benign flows. Zero candidates met the nomination requirements. The locked cutoffs are available for later evaluation. [Evaluation protocol](evaluation-protocol.md) · [Calibration selection receipt](../benchmarks/calibration-selection-v1.reference.json)

### Phase 19 — Run the independent and scaling experiments

**Development evaluation complete.** Scored seven candidates at the Phase 18 cutoffs on 702,891 flows from July 7. Ran the 900,000-row single-source versus pooled Random Forest comparison and the 450,000 versus 900,000 pooled-size comparison. The matched-size gain was 0.916 percentage points and both full-size arms exceeded the benign false-alert cap.

**Independent outcome.** TRUST Lab admission remains inconclusive before scoring because exact CSV fingerprints, feature parity, and original recording membership could not be verified. The independent scoring runner is implemented and verified on synthetic recording groups. Phase 18 selected zero nominees and promotion remains pending. [Development and scaling results](phase19-evaluation.md) · [Independent scoring runner](phase19-evaluation.md#confirm-a-qualified-nominee-on-independent-data) · [External qualification](../benchmarks/phase19-external-qualification-v1.json)

### Phase 20 — Serve the qualified primary detector

**Serving workflow implemented.** A verified candidate bundle contains the fitted estimator and its preprocessing, the locked comparison and cutoff, the ordered feature contract, and the frozen evidence fingerprints. The lifecycle workspace records an operator name, reason, timestamp, and before-and-after model identities. Managed captures retain the serving revision and fingerprints used at analysis time. Shadow scores include coverage, exclusions, and disagreement counts. [Serving guide](qualified-serving.md)

**Promotion pending.** Phase 18 nominated zero candidates and Phase 19 independent admission remains inconclusive. The existing detector supplies primary findings while installed research candidates can score in shadow mode. [Evaluation protocol](evaluation-protocol.md) · [Independent outcome](phase19-evaluation.md)

### Phase 21 — Expand the model comparison workspace

**Implemented.** Evaluation shows the deployed primary and all seven frozen research models and baseline. The development benchmark uses the saved Phase 19 results. Current Capture evaluates the same eligible rows for each model and shows ground-truth metrics where usable labels exist. Unlabeled captures show prediction counts. The charts and JSON export identify the population, model artifacts, and decision cutoffs. [Comparison workspace](model-comparison.md)

**Verified.** The benchmark view matches the frozen 702,891-flow development evaluation. All eight model rows matched offline prediction counts and labeled confusion counts on the same 127 eligible CSV flows. The benign PCAP comparison matched offline distributions across 650 eligible flows. [Benchmark and upload tests](../tests/test_model_comparison_api.py) · [Verification details](model-comparison.md#verification)

### Phase 22 — Design and test richer frontend motion

**Implemented.** The radar and five-part scroll story show packet grouping, detection, flow evidence, incidents, and replay. Chapter actions move focus to the corresponding workspace, and an example replay scrubber changes the illustrated minute. Analysts can follow the actual replay playhead and see selected incidents and flow rows. Reduced motion keeps the selections and disables scroll-driven animation. [Frontend motion guide](frontend-motion.md)

**Verified.** Chrome passed desktop, touch, keyboard, and live reduced-motion checks. On the 10,000-flow timing fixture, story p95 frame interval was 16.7 ms and replay seek p95 was 50.0 ms. The before-and-after record includes frame coverage and renderer task time. [Timing and reproduction](frontend-motion.md#measured-before-and-after)

### Phase 23 — Reproduce, freeze, and prepare the paper

**Implemented.** The research snapshot freezes the source, corpus identity, fitted artifacts, evaluation and admission receipts, and checksums. The reproduction receipt documents a fresh corpus and model rebuild and the recalculated calibration and development results. The deployment receipt binds the demo to its tested runtime and served assets. [Release guide](../release/phase23/README.md)

**Paper preparation.** The manuscript includes reproducible tables and a scaling figure, the failed nomination and fixed-cost criteria, and the limits of the historical and current evaluations. The venue check records artifact and disclosure requirements for author review. [Manuscript](../research/manuscript.tex) · [Venue requirements](../research/venue-check.md)

## Phases 24 to 36 roadmap

Phases 24–35 cover investigation, evaluation, controlled rollout, and a local operator pilot. Phase 36 packages the reproducible release and verifies the shared analyst workflows against the Phase 23 snapshot. Human analyst sessions remain pending. The research track asks which models transfer to a different recording environment at a fixed cost in false alerts. [Phase 36 release](../release/phase36/README.md) · [Phase 23 baseline](../release/phase23/README.md) · [Research evidence ledger](../research/README.md#evidence-ledger)

Phases 24–28 build the investigation workflow. Phases 29–32 qualify the data and test a locked detection method. Phases 33–36 turn the evidence into analyst controls, a controlled release process, and a reproducible evaluation. Start reviewing dataset access, reuse terms, and recording provenance during Phase 24 because data availability is a dependency for Phase 32. The product and release checks can proceed using authorized fixtures if the independent study remains inconclusive.

### Phase 24 — Evidence-first investigation workspace

**Complete.** The Investigation trail links an incident, the chosen flow's exact recorded minute and evidence page, and the individual flow record. Returning restores the incident and row with keyboard focus. The same links work at 390 px and with reduced motion. A flow with an unavailable timestamp remains inspectable.

**Build.** Start with the visible frontend. Let analysts move from the incident summary to its recorded UTC minute, the matching flow table, and the exact row inspector in one investigation. Use a single selection across the views. Add subtle transitions that follow the selected flow, playhead, and incoming evidence. Preserve keyboard focus and show the same selected evidence with reduced motion. Record the Phase 23 task, performance, and evidence baselines on pinned labeled and PCAP fixtures before changing the workflow.

**Acceptance.** Starting from a completed capture, a keyboard-only user can open an incident, seek to its minute, inspect the correct row, and return to it. The same stable evidence identifiers and counts appear on narrow and desktop layouts and with reduced motion. Record browser and machine details, p95 evidence-arrival time, and the measured performance budget for later phases. [Phase 22 browser checks](frontend-motion.md) · [W3C accessibility guidance](https://www.w3.org/TR/WCAG22/)

**Evidence.** Chrome exercised the linked path with a 4,096-flow labeled CSV and a 650-flow benign PCAP. The replay evidence and incident identifiers matched the frozen Phase 23 comparison. [Phase 24 workflow, fixtures, and timing](frontend-motion.md#phase-24-investigation-trail)

### Phase 25 — Durable capture jobs and results

**Complete.** With durable mode enabled, the private Capture history restores the same session’s results across a backend restart. A committed capture recovers automatically. A partial upload can be retried from the original file under the same job ID. Completed results can be reopened, given a retention period, or deleted.

**Build.** Give jobs and results a storage lifecycle beyond one API process. Persist authorized upload progress, job state, and evidence references. Coordinate retries through stable submission IDs and recover abandoned jobs safely. Add a workspace view for resuming an analysis, managing retention, and deleting a finished analysis. Pick storage against the existing upload and workload limits and test one durable deployment configuration.

**Acceptance.** Restart the service during upload, analysis, and evidence publication. Each submission ends with one complete published result or an explicit recoverable or terminal state. A second workspace is denied access to the job, replay, and downloads, including by direct identifier. Deleting or expiring an analysis removes the artifacts covered by its retention policy. A test at the existing 100,000-flow limit reports latency, peak memory, and queue behavior.

**Evidence.** Three abrupt shutdown tests covered upload, analysis, and result publication. Recovery reproduced replay and CSV digests. A separate session could not read another session’s job, evidence, or downloads. Chrome reopened a saved PCAP after a restart and verified that retention and deletion worked. The 100,000-flow synthetic load test completed in 6.547 seconds with 452.8 MiB peak worker memory. Owner and global queue limits returned HTTP 429. [Configuration, measurements, and reproduction commands](operator-guide.md#durable-capture-history)

### Phase 26 — Casebook and collaborative review

**Complete.** Casebook saves investigations against durable captures. Each revision records the explanation, decision, evidence references, actor, time, and reason. Owners choose which flow records, incident summaries, and replay minutes reviewers can open and manage reviewer access through one-time invitations. A stale save shows the latest revision and preserves the draft for review. [Casebook operator guide](operator-guide.md#review-an-investigation-in-casebook)

**Build.** Turn a set of findings into a saved case with selected flows, timeline windows, a working explanation, and review decisions. Store a revision history that links each material decision to its supporting records. Add reviewer permissions and clear handling of simultaneous edits. Keep time, actor, and reason for changes to a decision.

**Acceptance.** After reopening a case, a reviewer can recover the pinned findings and evidence selection. Two edits against the same revision produce a visible conflict with the current revision available for review. An authorized second reviewer can follow the same evidence links, while a user without access is denied.

**Evidence.** API tests verify that pinned flows, incidents, and replay minutes match the source records after restart. They also cover simultaneous edits, access denial, invitation expiry and revocation, and unavailable evidence after source expiry or deletion. Two isolated Chrome profiles reviewed the local `test_pcaps/benign_only.pcap` fixture, opened the same flow and replay pins, resolved a revision conflict, and reopened the case after a backend restart. Revoking the reviewer removed the case from their workspace. [Casebook API tests](../tests/test_casebook_api.py)

### Phase 27 — Evidence-backed topology and replay comparison

**Complete.** The topology graph and table show the same directed address pairs and flow counts for the selected incident or replay minute. Selecting a connection opens its contributing rows. The current scope shows missing-endpoint and timestamp coverage. Two pinned replay minutes retain independent labels and signal filters, and the comparison shows how each connection's count changed. [Topology and replay comparison guide](operator-guide.md#trace-connections-and-compare-replay-windows)

**Build.** Draw a graph of observed endpoints and their recorded connections using the selected incident or replay window. Make an edge open its exact contributing flows. Let an analyst pin two windows and compare which connections and counts changed. Show measurement gaps and provide an equivalent table for keyboard and screen-reader users. Animate the window change and carry the selection between the graph and table.

**Acceptance.** On a known capture, the graph and table count the same scoped flows. Every displayed edge resolves to recorded flow identifiers. Seeding missing endpoint or time data produces a visible coverage gap. Seeking back restores the same graph and evidence. Both input windows retain their own label and filters.

**Evidence.** Chrome used a 51-flow fixture to check graph and table parity, missing measurements, comparison filters, incident scope, and restoration of the second evidence page for a 21-flow connection after seeking away. Keyboard drill-down passed at 390 px with reduced motion. The local `test_pcaps/benign_only.pcap` fixture produced 650 flows across three minutes. The first minute contained 216 mapped flows across 70 directed pairs. All eight connections on its first page resolved to the original flow records. [Topology API tests](../tests/test_topology_api.py)

### Phase 28 — Portable and verifiable evidence packages

**Complete.** Case owners can export a saved revision as a `shareable-v1` ZIP with a readable report, canonical evidence JSON, and a SHA-256 manifest. Report references resolve to the pinned findings in the evidence JSON. An offline reviewer can verify the archive with the manifest digest received through a separate trusted channel. [Export and verification guide](operator-guide.md#share-and-verify-a-case-evidence-package) · [Verifier](../src/evidence_package.py)

**Build.** Export a case revision as a readable report and a versioned machine-readable evidence package. Include the grouping reason, approved summary fields, capture and model fingerprints, policy version, and the redaction profile. Redact endpoints and analyst notes in the standard shareable profile. Provide an offline verifier that checks the package against an expected digest obtained from a trusted source.

**Acceptance.** Two exports of the same revision and redaction profile produce matching canonical evidence fingerprints. An offline reviewer can verify the package and locate the findings summarized in the report. Tests reject a changed payload or manifest against the trusted digest and check that raw records, credentials, and redacted values stay out of the shareable package.

**Evidence.** The package suite passed three tests and 21 subtests covering repeat exports, redaction, owner authorization, source retention, and rejection of changed evidence, reports, and manifests. Chrome downloaded the current and historical revisions in the production same-origin build and through Vite with a separate API origin. Both deployments produced ZIPs that verified offline against the displayed digests. On the eight-flow synthetic CSV, each reported flow, incident, and replay window resolved to its packaged summary. The capture and production dashboard JavaScript SHA-256 prefixes were `38eb1285c875` and `ef00f1794256`. [Package tests](../tests/test_evidence_package.py) · [Fixture generator](../scripts/deployment_smoke.py)

### Phase 29 — Capture quality and provenance

**Complete.** Completed captures include a quality report with the original file checksum, available recording identities, parser and feature versions, and owner-scoped duplicate matches. The report distinguishes observed zeros from missing and invalid measurements. Shared-feature exclusions reconcile to the uploaded flow count and appear on the corresponding flow records. Replay and model comparison display their operating populations. [Capture quality operator guide](operator-guide.md#inspect-capture-quality-and-provenance)

**Build.** Add a capture quality view that explains input eligibility, label coverage, time and endpoint gaps, and units. Track original recording identifiers, parser and feature versions, checksums, and reasons for excluded rows. Reuse the existing training feature contract in qualification checks where its scope applies. Make the distinction between zero observations and missing data visible.

**Acceptance.** Fixtures with a unit mismatch, incomplete timestamps, duplicate recordings, invalid fields, and usable zero values produce the expected reasons and reconciled row counts. Replay and model comparison show the coverage available for their own operations. An unlabeled file shows prediction counts with accuracy marked unavailable. [Shared feature contract](shared-flow-contract.md)

**Evidence.** The five-row unlabeled API fixture produced five legacy predictions, three replayable rows, and two shared-feature eligible rows. Its individual evidence records accounted for one duration unit mismatch and two invalid or missing measurements. Tests verified measured zero, recording IDs with leading zeros, and byte-identical matches after restart, with separate-session and deletion checks. The benign PCAP with SHA-256 prefix `8683eb7e1b4f` produced 650 timed and shared-feature eligible flows with accuracy unavailable. Run `python3 -m pytest -q tests/test_capture_quality.py tests/test_capture_quality_api.py` to reproduce the fixture checks. [Qualification tests](../tests/test_capture_quality.py) · [Managed job tests](../tests/test_capture_quality_api.py)

Chrome 159 on arm64 macOS exercised the quality view, replay, and both model comparisons by keyboard at 390 × 844 with reduced motion. The CSV and served JavaScript SHA-256 prefixes were `06f3d59cba08` and `23e477df2fba`. An in-process durable API check completed the 100,000-flow synthetic fixture with prefix `243ed49170ff` in 7.309 seconds using the Phase 25 fixture generator and synthetic models. [Load fixture generator](../scripts/phase25_durable_smoke.py)

### Phase 30 — Independent dataset admission

**Complete with no admission.** The reviewed shortlist has two pending candidates and two exclusions. Exact digests verified the HIKARI archive and CSV without establishing feature parity or original class-bearing group support. The audit also detected the previously evaluated ASEADOS-SDN-IoT file and recording family. Zero independent flows were scored. [Admission report and acquisition path](phase30-admission.md)

**Build.** Assemble a reviewed shortlist of authorized independent captures. For each source, record reuse terms, exact file hashes, label definitions, compatible feature measurements, original recording groups, and overlap checks against known development data. Have a reviewer record the admission decision. Keep independent model scores sealed during model and threshold selection.

**Acceptance.** Produce a reproducible admission report with verified identities, disjoint recording groups, feature parity checks, and enough class-bearing groups for the preregistered analysis. Sources with missing provenance remain excluded or pending. If no source qualifies, document the blocker and the next acquisition or collaboration path. [Dataset inventory](dataset-inventory.md) · [Prior external outcome](phase19-evaluation.md#independent-admission-and-rc1)

### Phase 31 — Model selection under changing traffic

**Complete with no nominee.** The cutoff-only, missing-rate, and training-range policies shared one 900,000-flow fit and the same recorded evaluation populations. The best calibration result detected two of 2,216 attacks. On the 702,891-flow development day, both gates retained the locked policy's 81,538 attack alerts and 358 benign alerts while abstaining on 527 and 33 flows, respectively. [Plan, results, and reproduction](phase31-selection.md)

**Build.** On development data, test whether alert quality improves when the detector accounts for missing evidence or unfamiliar feature ranges. Compare a calibrated candidate and an explicit “insufficient evidence” outcome against the current decisions and simple baselines. Hold the training row budget and evaluation population constant when testing the effect of one change. Fit and select with recording-separated data. Publish the risk budget, candidate selection rule, and planned uncertainty analysis before accessing independent scores.

**Acceptance.** A clean rerun reproduces the candidate rankings and decision cutoffs within declared tolerances. Report recall, benign false alerts, coverage, counts for insufficient-evidence decisions, and results by recording and attack family. Report performance across all in-scope labeled flows alongside metrics on scored flows to make the cost of abstention visible. Freeze a nominee if one meets the calibration gate. [Existing selection protocol](evaluation-protocol.md)

### Phase 32 — Locked independent evaluation

**Complete with an inconclusive outcome.** The locked runner verified the admission, selection, protocol, and feature contract receipts. The registered testbed remained pending and calibration supplied no nominee, so the run recorded zero independent flows scored and unavailable confusion counts and group intervals. The synthetic confirmation tests exercise strict thresholds and observed-rate and interval qualification. [Evaluation and reproduction](phase32-evaluation.md)

**Build.** Apply the frozen candidate, feature contract, and cutoff to the admitted independent corpus. Save recording-level confusion counts and uncertainty intervals. Record the identities of the data, model, and scoring code. Use the existing qualification criteria or a versioned protocol registered before independent scoring.

**Acceptance.** A second reviewer can verify the run against the locked inputs and reproduce the aggregate tables. Under the existing protocol, promotion requires observed attack recall of at least 10% and benign false alerts of at most 0.1%, with the relevant 95% recording-group interval bounds also meeting those limits. The current minimum support is ten independent groups, with at least five groups bearing the relevant class for each interval. Record an inconclusive outcome if admission, nomination, or group support is insufficient. [Independent confirmation procedure](phase19-evaluation.md#confirm-a-qualified-nominee-on-independent-data) · [Serving qualification](qualified-serving.md)

### Phase 33 — Model disagreement and alert-budget review

**Complete.** Evaluation compares the detector decisions saved with each capture. Reviewers can open the four decision categories and inspect the original flow rows, with unlabeled and unscored coverage reported separately. An approved development capture can preview a challenger cutoff over the same labeled pairs with finite scores. [Operator guide](operator-guide.md#review-model-disagreements-and-the-alert-budget)

**Build.** Add an Evaluation view that compares two detectors or fixed policies on the same eligible flows. Show the four categories of both alert, active only, challenger only, and neither. Make each category open its supporting rows. On permitted labeled development data, let a reviewer explore how an alert cutoff changes missed attacks and false alerts per 10,000 benign flows. Record the evaluated population and mark unavailable measures.

**Acceptance.** The four counts add up to the scored population on a fixture with known disagreements. Each category returns the expected flow IDs and distinguishes unlabeled and unscored records. Exploring a cutoff leaves the saved production policy, prior decisions, and locked independent evaluation receipts intact.

**Evidence.** An eight-flow fixture produced six paired decisions, with category counts of 1, 1, 2, and 2. The five labeled pairs with finite challenger scores contained two benign and three attack flows. A strict cutoff of 0.8 reduced the saved false-alert count from one to zero and left two attacks missed. At 0.3, the fixture missed zero attacks and produced one false alert. The tests checked the original flow numbers, exact-digest authorization, and stable evidence, decision report, and locked-receipt contents after preview and durable restart. [API fixture](../tests/test_evaluation_review_api.py) · [Decision and cutoff fixtures](../tests/test_evaluation_review.py)

The production dashboard in Chrome 159 at 390 × 844 with reduced motion exercised the four categories, the inspector, and both cutoff previews by keyboard. An upload with the same flow rows and a different file digest had no preview control. The approved CSV and served Evaluation review JavaScript had SHA-256 prefixes `33f2f7a9b7e0` and `b055bfde0adc`.

### Phase 34 — Controlled model rollout and rollback

**Complete.** A qualified candidate can progress from shadow to 10%, 50%, and full exposure after a confirmed comparison case at each serving revision. Serving history retains the case and policy fingerprints, independent qualification, and paired flow and workload counts. Rollback restores the previous detector for new captures. [Operator workflow](qualified-serving.md#stage-and-roll-back-a-qualified-release)

**Build.** Extend the existing shadow and promotion workflow with paired comparison cases, a reviewed change record, staged exposure for qualified releases, and a rollback drill. Keep the current policy available for immediate recovery. Track flow disagreement, incident count changes, and review workload alongside statistical qualification.

**Acceptance.** A synthetic qualified bundle exercises the complete rollout and rollback path. A bundle with missing or insufficient independent evidence is denied. A rollback restores the previous model and policy for new jobs. A case created before the change keeps its original decision record and fingerprints. [Existing deployment and promotion rules](qualified-serving.md)

**Evidence.** The three-flow paired fixture recorded three disagreements. The baseline produced one incident and one incident-linked flow. The candidate produced two incidents and two incident-linked flows. Managed-job tests exercised buckets on both sides of the staged thresholds, registry restart, qualification denial, rollback during an in-flight analysis, and a byte-identical evidence export from the original case revision. [Rollout and rollback tests](../tests/test_serving_api.py)

Chrome 159 at 390 × 844 with reduced motion exercised Casebook confirmation, shadow selection, all three exposure changes, and rollback using the production build and synthetic serving fixture. The initial capture and served dashboard JavaScript had SHA-256 prefixes `95ededfc8df4` and `59f27e18c30d`.

### Phase 35 — Operator integration and deployment reliability

**Complete.** Integrations supports a versioned, redacted OCSF Detection Finding export and one configured collector. The delivery journal preserves acknowledgements and retry state. An offline backup and restore preserves jobs, evidence, private sessions, cases, and outbox state. [Operator procedure and OCSF mapping](phase35-operator-pilot.md)

**Build.** Run a production-like pilot with an authorized read-only input and one configured security monitoring destination. Add a versioned OCSF Detection Finding export profile with documented field mappings. Instrument queue delay, job failures, and export delivery. Rehearse upgrading and restoring the durable deployment against the Phase 24 performance baseline and the Phase 25 recovery policy. [OCSF Detection Finding](https://schema.ocsf.io/1.4.0/classes/detection_finding)

**Acceptance.** A test collector validates exported samples against the pinned schema. Reimporting an input snapshot and retrying through collector outages preserve a stable event identity and provide visible delivery state. Restore a backup into a clean environment and verify expected job and evidence counts. Record p95 queue and evidence latency, memory, and redaction checks on the pinned workload.

**Evidence.** A local single-worker upgrade from `5fe5a00` preserved the earlier analysis and case package. A clean restore verified 29 state files and three jobs in the original private session, including two completed analyses and one intentional failure. The collector validated 500 unique redacted findings against both schemas through a 503, a lost acknowledgement, and a successful retry. Reimport reused the same job, and all three delivery attempts carried the same batch digest. The Phase 25 upload, analysis, and publication interruption checks passed again. [Pilot receipt](../benchmarks/phase35-pilot-v1.reference.json) · [Pilot harness](../scripts/phase35_pilot.py)

The 10,000-flow workload on an Apple M4 gave a queue p95 bucket upper bound of 2.0 s over six jobs, a replay-window API p95 of 1.912 ms over twenty requests, and 278.2 MiB peak API RSS. Chrome measured a 49.2 ms p95 over twenty keyboard seeks after four warmups. The recorded Phase 24 run measured 50.6 ms with the matched capture. These are measurements from one isolated local deployment. [Phase 24 baseline](frontend-motion.md#phase-24-investigation-trail) · [Pilot receipt](../benchmarks/phase35-pilot-v1.reference.json)

### Phase 36 — Reproducible release and analyst study

**Release and scripted comparison complete.** The bundle contains the authorized synthetic demo, fitted fixture models, a prebuilt dashboard, a redacted case, and source and data fingerprints. The reviewer verifies the exported case and regenerates the manuscript exhibits. Human analyst enrollment and data collection remain pending. [Release walkthrough](../release/phase36/README.md) · [Study protocol](../release/phase36/study-protocol.md)

**Build.** Package a versioned release with an authorized demo capture, a redacted sample case, model and data manifests, an operator walkthrough, and checks to regenerate the paper's tables. Compare the Phase 23 and Phase 36 interfaces on the same analyst tasks. Vary which version participants see first. Measure task completion, time to the correct flow, and incorrect evidence selections. Document participant count and test conditions.

**Acceptance.** A second reviewer on a clean installation can analyze the demo capture, reproduce the expected case evidence, verify its exported package, and regenerate the reported experiment tables from versioned receipts. Archive the exact release and usability observations. Update the manuscript with supported findings, study limitations, and any inconclusive independent results.

**Evidence.** The scripted comparison used both version orders and fresh Chrome profiles on an eight-flow capture. All eight observations opened the expected flow and recorded zero incorrect selections. No human participants were enrolled. The archived case pins two flows, one incident and two replay windows. New case IDs and timestamps vary by run. The verifier compares the captured decision, evidence and provenance and checks each export's own manifest digest. [Workflow observations](../benchmarks/phase36-workflow-v1.reference.json) · [Sample case](../release/phase36/sample-case.zip)

## Phases 37 to 48

The twelve-phase final-year extension targets 40,000–45,000 lines of application source. The incident reconstruction workstation will show what the network recorded and what the detector knew at a chosen moment, compare two policies on the same evidence, and let an examiner verify a redacted case offline. The plan includes an original showcase and console, a million-flow lab workload, and measured acceptance criteria through the examiner release. [Phase 37–48 roadmap](phase37-48-roadmap.md)

### Phase 37 — Establish the baseline and evidence contracts

**Complete locally.** Reproduced the frozen Phase 36 sample and redacted case, rebuilt the archived frontend with matching asset digests, and recorded the 10,000-flow pre-migration benchmark. Browser replay p95 was 49.5 ms across 20 measured seeks. Published the source inventory, versioned snapshot and decision contract, read-only legacy pin mapping, and checked-in synthetic fixture. The fixture reproduces the delayed flow, distinct sensor coverage intervals, and one changed decision on a five-flow paired cohort. [Contract and verification commands](phase37-evidence-contract.md) · [Benchmark receipt](../benchmarks/phase37-baseline-v1.reference.json) · [Fixture receipt](../benchmarks/phase37-reconstruction-v1.reference.json)

### Phase 38 — Build the evidence query engine

**Complete locally.** Added exact endpoint and time filters, snapshot-scoped cursor paging, private read caches, and cancellation through SQLite. Measured matching counts and page digests for three storage layouts through one million preloaded synthetic rows. Four scripted reviewers met both 100,000-flow latency budgets. A legacy migration and restart preserved the exact Casebook pins and exported package. [Implementation and verification](phase38-evidence-query.md) · [Next phase](phase37-48-roadmap.md#phase-39--stream-authorized-data-into-durable-revisions--2050-lines)

### Phase 39 — Stream authorized data into durable revisions

**Complete locally.** Added checksummed segment uploads and approved feed imports, resumable SQLite checkpoints, two leased workers, and atomic publication through the durable jobs API. The 4-vCPU, 8-GiB lab reached queryable evidence in 26.893 s p95 across twenty million-flow trials. The two-job stress test stayed within the RSS budget, and both interrupted jobs recovered matching evidence. The six-flow fixture preserved the original revision while recording the late observation and sensor coverage. [Implementation and verification](phase39-durable-revisions.md) · [Next phase](phase37-48-roadmap.md#phase-40--establish-the-design-system-and-showcase--1250-lines)

## Keep the history current

When a phase closes, record the shipped behavior, affected entry points, test commands, and evidence or remaining gaps here. Update the research ledger when a phase changes a scientific claim or the method used to measure it. Keep older frozen evidence with the source and model identities originally tested. [Research ledger](../research/README.md#evidence-ledger) · [RC1 release record](../release/README.md)

For Phases 24–48, record the capture and build identities for user-facing measurements. For model experiments, also preserve the dataset split, model, policy, and scoring code identities. Update the working manuscript with verified methods and results as they are established. [Working manuscript](../research/manuscript.tex)
