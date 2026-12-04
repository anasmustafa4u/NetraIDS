# Hybrid AI Network Intrusion Detection System

A final year project that explores supervised and anomaly based detection on network flow records from the CIC-IDS2017 dataset. The project contains a Random Forest classifier, an Isolation Forest anomaly detector, offline evaluation scripts, a FastAPI service, and a React dashboard.

[Phase history and roadmap](docs/roadmap.md) · [Dataset inventory](docs/dataset-inventory.md) · [Shared training flow contract](docs/shared-flow-contract.md) · [Training corpus](docs/training-corpus.md) · [Model candidates](docs/model-candidates.md) · [Evaluation protocol](docs/evaluation-protocol.md) · [Phase 19 results](docs/phase19-evaluation.md) · [Phase 20 serving](docs/qualified-serving.md) · [Operator guide](docs/operator-guide.md) · [Research record](research/README.md)

## What it does

- Predicts a known traffic class with a trained Random Forest.
- Flags unusual flows with a trained Isolation Forest.
- Accepts CIC-IDS2017 compatible CSV files through the dashboard/API.
- Accepts PCAP, PCAPNG, and `.pcap10` captures after optional CICFlowMeter conversion.
- Shows flow totals, predicted class counts, anomaly counts, and downloadable predictions.
- Audits capture quality, recording provenance, and the rows available to replay and model comparison.
- Searches completed captures and links behavioral events to their contributing flows.
- Runs dashboard captures and samples in a background queue with cancelable jobs and session-scoped results.
- Includes capture-level evaluation scripts to examine performance on held-out attack captures.

The Random Forest class, generalized binary classifier, source-burst heuristic, and Isolation Forest anomaly flag are separate signals. Learned model counts exclude source-burst and port-diversity heuristics; heuristics are shown separately because they can match benign high-volume traffic and do not identify an attack family. The source-rate threshold was calibrated on CIC-IDS2017 and is not validated for every dataset. Counts are flow-level, not deduplicated incidents. Calibration and development-capture results are documented in `reports/port_diversity_rule_evaluation.txt`.

## PCAP feature compatibility and the v2 Random Forest

Python CICFlowMeter (used for PCAP uploads) measures packet length as the whole Ethernet frame and header length from the IP header, while CIC-IDS2017 (Java CICFlowMeter) uses payload bytes and the TCP/UDP header. A bare SYN probe is 58 bytes in one and 0 in the other, which pushed scan traffic out of the training distribution. `src/cic_compat.py` patches CICFlowMeter in-process (called from `convert_pcap_to_csv`) so lengths and header sizes follow CIC-IDS2017. CSV uploads are unaffected.

That alone did not make the original Random Forest detect a scan from another tool, because the model also depends on CIC-specific artifacts (for example its flag-count columns). `src/train_rf_with_pcap.py` retrains the Random Forest on a CIC-IDS2017 sample plus a labelled capture and writes `models/random_forest_v2.joblib`; `hybrid_detector.py` uses it when present (delete or rename it to use `random_forest.joblib`). Results are in `reports/random_forest_v2_report.txt`.

```powershell
python src/train_rf_with_pcap.py --sample cicids2017_sample.csv.gz --flows flows.csv --scanner-ip 192.168.2.5
```

Limits: capture labels are assumed (source = scanner IP is a scan, everything else benign), the capture is one scanner on one network so held-out-host scores are optimistic, and the sample is a subset of CIC-IDS2017. `src/retrain_aux_models.py` is an experiment, not used by the app: a retrained binary classifier caught the scan but lost cross-capture DDoS recall, and the Isolation Forest did not change (`reports/auxiliary_models_v2_report.txt`).

## Check the accuracy of the project

`check_accuracy.py` runs every detector on labelled data and prints one table (attack detection rate, false alarm rate, precision, accuracy) plus a per-attack-type breakdown. It saves `reports/accuracy_summary.md` and `.csv`.

```powershell
.venv\Scripts\python.exe check_accuracy.py --csv path\to\labelled_flows.csv
.venv\Scripts\python.exe check_accuracy.py --pcap scan_A.pcap --attacker-ip 192.168.2.5
```

A CSV needs a `Label` column. A pcap has no labels, so `--attacker-ip` says which source IP is the attacker (assumption). Scores on data the models were trained on are optimistic; use a capture or CSV the models have never seen for an honest number.

## Test captures

`make_test_pcaps.py` generates labelled synthetic captures in `test_pcaps/` (benign only, a connect scan, a SYN flood, a UDP flood, and benign traffic with a hidden scan) plus `ground_truth.csv` with the attacker IP for each. Nothing is sent on a network; the files are written to disk. Upload one in the dashboard or run `check_accuracy.py --pcap test_pcaps/<file> --attacker-ip <ip>` (several IPs may be separated by commas). The traffic is simulated, so it is a sanity test, not a substitute for real captures.

## Flood rule (unanswered flows to one target)

`target_flood_analysis` in `src/traffic_features.py` flags a destination that receives more than 1,000 flows in one minute when at least 90% of them get no reply packet and have at most 2 forward packets, which is the shape of a SYN or UDP flood. The size check means a capture that only recorded one direction of traffic (replies missing) does not trip the rule: on a simulated busy one-way capture of 9,276 normal flows the rule without the size check flagged 6,035 flows and with it flagged none. It is a behavioral rule, shown with the other behavioral signals and never counted as a model prediction. The thresholds are development defaults and are NOT calibrated on benign data (the CIC sample is down-sampled, so per-target counts cannot be calibrated from it). Expect false alarms on, for example, a scan of a firewalled host, and validate on your own network before relying on it. On the synthetic `test_pcaps` it catches the SYN and UDP floods and raises no false alarms on the benign, scan and mixed captures.

## Random Forest v3 (adds UDPLag)

`src/train_rf_v3.py` extends v2 with a sample of CIC-DDoS2019 `UDPLag.csv`. `hybrid_detector.py` loads `models/random_forest_v3.joblib` first, then v2, then the original `random_forest.joblib`; rename a file to fall back.

```powershell
python src/train_rf_v3.py --sample cicids2017_sample_ids2017.csv.gz --flows flows.csv --scanner-ip 192.168.2.5 --udplag udplag_sample.csv.gz
```

UDPLag rows are split by time, so the test uses minutes the model never saw. Results are in `reports/random_forest_v3_report.txt`: on the unseen UDPLag minute v3 detects 99.8% of attack flows with 0.13% benign false alarms (original and v2: 0%). Nothing is lost elsewhere: with v2 and v3 both trained without the test rows, the CIC-IDS2017 holdout scores 99.46% accuracy / 0.20% benign false alarms for v2 and 99.49% / 0.17% for v3, and the scan capture's held-out hosts score 100% for both. Most remaining CIC errors are Web Attack Brute Force vs XSS mix-ups, a near-identical pair in that dataset. The saved `random_forest_v2.joblib` and `random_forest_v3.joblib` are refit on all the data, so do not score them on the same rows to compare them.

Two caveats worth stating in any write-up. First, in `UDPLag.csv` only the first burst (13:04) is real UDP; about 96% of the labelled attack flows (13:29-13:30) are TCP with no payload and no reply, so the label covers two different kinds of traffic. A strict split that trains only on the UDP burst detects almost none of the TCP bursts (`reports/random_forest_v3_report_strict_time_split.txt`). Second, the data is one capture on one network and is down-sampled, so the numbers do not show that other UDP attacks are detected.

## Repository layout

- `src/hybrid_detector.py`: model loading, feature alignment, and inference.
- `src/train_*.py`: training scripts for the saved models.
- `src/evaluate_*.py`: held-out capture evaluation scripts.
- `api.py`: FastAPI upload and analysis service.
- `src/pcap_converter.py`: PCAP-to-flow conversion and feature-column alignment.
- `frontend/`: React + Vite dashboard.
- `data/`: local dataset files (not committed).
- `models/`: locally trained model files (not committed).
- `reports/`: generated evaluation and analysis outputs.

## Setup

Use Python 3.10 or newer and Node.js 20.19+ or 22.12+ for the frontend (Vite 8 requirement).

```powershell
py -m venv .venv
.venv\Scripts\Activate.ps1
python -m pip install --upgrade pip
python -m pip install -r requirements.txt
```

Install frontend dependencies:

```powershell
cd frontend
npm ci
cd ..
```

PCAP, PCAPNG, and `.pcap10` uploads need the optional CICFlowMeter converter. Use Python 3.12 or newer for this add-on:

```powershell
python -m pip install -r requirements-pcap.txt
```

Restart the API after installing it. CSV uploads work without this optional package. The API uses CICFlowMeter to extract flow records. Classic PCAP files using Linux cooked capture v2 are adapted to Ethernet framing before extraction.

Managed analysis jobs accept uploads up to 64 MiB and analyze up to 100,000 flows. PCAP conversion is limited to 128 MiB of converted data and three minutes. Local API clients use the same job queue as the dashboard.

The trained model files and CIC-IDS2017 dataset are intentionally not tracked by Git. Put the expected model artifacts in `models/` and dataset CSVs under `data/raw/` or `data/processed/` as required by each script. See the CIC-IDS2017 source and license/terms before redistribution: https://www.unb.ca/cic/datasets/ids-2017.html

## Run the applications

To enable the cross-capture attack alert, train its optional local artifact first. This takes several minutes and requires the CIC-IDS2017 CSV files under `data/raw/`:

```powershell
python src/train_generalized_attack_model.py
```

The trainer excludes the DDoS calibration capture and the PortScan evaluation capture from fitting. It chooses its alert threshold from benign rows in the DDoS capture, targeting a 0.1% calibration false-positive rate. Evaluate the saved artifact with the frozen threshold using:

```powershell
python src/evaluate_generalized_portscan.py
```

Start the API from the repository root:

```powershell
uvicorn api:app --reload
```

Start the React dashboard in another terminal:

```powershell
cd frontend
npm run dev
```

## Deploy the dashboard and API with Compose

The container serves the production dashboard and API together at `http://127.0.0.1:8000`. Docker builds the frontend from its npm lockfile and installs the pinned Python runtime and PCAP dependencies. Start from the repository root with Docker Compose v2 and trusted model artifacts already in `models/`.

```bash
export NETRA_MODELS_DIR="$PWD/models/deployment"
install -d -m 0755 "$NETRA_MODELS_DIR"
for artifact in models/*.joblib; do
  install -m 0644 "$artifact" "$NETRA_MODELS_DIR/"
done
docker compose up --build --wait
```

Staging gives the non-root container user read access to the model copies. Compose mounts those copies read-only and stores model lifecycle decisions in the `netra-data` volume. The API runs one worker. To keep private capture results on the same volume across a restart, enable durable mode. [Durable capture history](docs/operator-guide.md#durable-capture-history) · [Casebook and reviewer access](docs/operator-guide.md#review-an-investigation-in-casebook)

| Endpoint | Use |
| --- | --- |
| `/livez` | Check whether the API process responds. |
| `/readyz` | Check whether the detector, analysis worker, results directory, and built dashboard are ready. |
| `/metrics` | Scrape process-local request durations, queue capacity, job outcomes, and job durations in Prometheus format. |

Use the response’s `X-Request-ID` to find its structured request record in `docker compose logs app`. Request records contain the route template, method, status, and duration. Metrics reset on restart. Run `docker compose down` to stop the deployment and keep lifecycle history.

## Verify a clean deployment

GitHub Actions runs the backend and frontend checks, starts Compose with synthetic models, drives the dashboard in headless Chrome, submits a bounded batch of concurrent captures, and verifies recovery after a restart. The synthetic fixture contains eight flows over three recorded UTC minutes. It is for deployment testing. Use a dedicated Compose project to reproduce the checks locally with Python 3.13, Node 22, Docker Compose v2, and Chrome.

```bash
netra_smoke_dir="$(mktemp -d)"
python -m pip install -r requirements-runtime.txt
python scripts/deployment_smoke.py fixture "$netra_smoke_dir"
export NETRA_MODELS_DIR="$netra_smoke_dir/models"
export NETRA_PORT=18000
docker compose -p netra-smoke up --build --wait
node scripts/browser_smoke.mjs --url http://127.0.0.1:18000 --capture "$netra_smoke_dir/capture.csv"
python scripts/deployment_smoke.py load --url http://127.0.0.1:18000 --capture "$netra_smoke_dir/capture.csv" --session-file "$netra_smoke_dir/session.json"
docker compose -p netra-smoke restart app
python scripts/deployment_smoke.py recover --url http://127.0.0.1:18000 --capture "$netra_smoke_dir/capture.csv" --session-file "$netra_smoke_dir/session.json"
docker compose -p netra-smoke down --volumes
```

Chrome checks the upload, analyst evidence, keyboard focus and accessible names, replay, reduced motion, and mobile layout. The load check verifies that accepted jobs finish and publishes a count of requests the queue turned away with HTTP 429. Recovery checks that an old capture session is rejected and a fresh upload can reach replay again.

## Flow data contract

- **Feature schema.** Uploads must resolve to all 80 saved model features. Verified headers map to their CIC names. Input can supply a single `Fwd Header Length` column to cover the two identical training fields. Conflicting copies and wholly unusable required features return a validation error. Model preprocessing uses saved training medians for individual missing or invalid values and records the imputation count per flow.
- **Units.** CIC-compatible CSV inputs supply duration, IAT, active, and idle fields in microseconds. PCAP conversion changes those fields from seconds to microseconds. Packet and byte rates are per second. The PCAP adapter counts each captured packet once, excludes Ethernet padding from TCP and UDP payload lengths, and emits UTC timestamps.
- **Capture timestamps.** The parser accepts year-first dates and CIC day/month/year dates with a clock time. Explicit offsets convert to UTC. Timestamps without offsets are interpreted as UTC. Unusable timestamps are excluded from behavioral windows and appear as unavailable in flow evidence.
- **Packet evidence.** Observed counts must be finite, nonnegative integers. The default target-flood rule needs usable forward and backward counts. Missing observations cannot count toward its flow threshold or increase the share of unanswered flows. The evidence workspace shows packet-count coverage for the capture and for flagged target windows.
- **Class labels.** Known CIC class spelling and encoding variants are normalized in training and evaluation. New class names retain their identity. Blank or missing labels and exact placeholders such as `Unknown`, `Unlabeled`, `Unlabelled`, `?`, and `-` are excluded from evaluation. PCAP uploads have no ground-truth labels.

The saved artifacts do not record an extractor version or a complete feature-definition manifest. Another CSV exporter may use different flow timeouts, direction rules, or zero-duration rate policies despite compatible headers. The bundled training CSVs contain zero-duration rows whose invalid `Flow Bytes/s` and `Flow Packets/s` values were median-imputed. Corrected packet counts can change predictions from saved models. The bundled benign PCAP had eight Isolation Forest outliers with the corrected extractor and zero with the previous extractor.

## Explore flow evidence

After analyzing a capture, select **Open flow evidence**. Search for a flow identifier, IP address, port, or classification, and use the signal filter to narrow the results. The behavioral timeline groups rule matches into minute windows. Open an event to see the flows that contributed to it.

The agreement summary compares the Random Forest and binary classifier on flows both could score. Isolation Forest outliers and behavioral rules have their own indicators. Coverage describes the fields available for the capture. A missing timestamp or address can limit the checks that use it. Run a fresh analysis after updating the API to make the full evidence workspace available for that capture.

## Review correlated incidents

After a capture finishes, select **Review incidents**. Each incident explains how its flows were grouped, lists its detector signals and linked behavioral events, and opens the original evidence for any member flow. **Inspect shared flow** opens the exact row that links two overlapping events.

- Behavioral events group the flows in their source or destination minute. Events connected by shared flows in that UTC minute appear in the same incident. Each member flow is linked once.
- Remaining flagged flows group by exact directed source and destination addresses within one UTC minute. A flagged flow missing an address or usable timestamp gets its own incident.
- The owner of a private analysis can record **Confirmed**, **False positive**, or **Needs review** and add a note. The latest review sets the displayed status. Earlier reviews remain in the history. Review records follow the private analysis lifetime described below.
- Unsaved reviews stay available in the current tab while other captures finish. **Open latest findings** switches to the newly completed capture. **Return to review** reopens a draft on an earlier capture.

## Replay recorded captures

For the interactive story and the keyboard, touch, and reduced-motion checks, see [Phase 22 frontend motion](docs/frontend-motion.md).

After a fresh analysis, choose **Replay capture** below the results or open **Replay**. Drag the timeline scrubber or step through the recorded UTC minutes. **Play** advances one recorded minute per second at **1×** and skips empty minutes. The flow, behavioral event, and incident panes use the same selected window. Select **Inspect** to open the original flow evidence.

Replay uses the stored findings from analysis time. Each flow appears in the minute of its recorded timestamp. Flows with the same timestamp follow their original capture row order. Returning to the same minute gives the same findings, even after an incident review is recorded. Flows without a usable timestamp are counted separately and remain available in **Flow evidence**.

Open **Network topology** in a replay minute or incident to follow a connection to its original flow rows. In **Replay**, pin two minutes to compare their connections with independent filters. [Topology and replay comparison](docs/operator-guide.md#trace-connections-and-compare-replay-windows)

## Share a case evidence package

With durable capture history enabled, a **Casebook** owner can export a saved case revision as a ZIP containing a readable report and versioned, redacted evidence. The reviewer can verify the package offline using a SHA-256 digest received through a separate trusted channel, then look up each reported finding by its reference in the evidence file. [Export and offline verification](docs/operator-guide.md#share-and-verify-a-case-evidence-package)

## Flow feeds and SIEM exports

The **Integrations** tab imports finalized CIC-compatible CSV snapshots from an operator-selected directory on macOS or Linux. Use a readable, operator-managed directory and publish finished files by renaming them into the directory. The application reads each file into the private analysis queue and reuses the current session's analysis for byte-identical snapshots. A failed import releases its queue slot for retry.

To enable the local integration on macOS, run this from the repository root in the backend terminal. The generated operator key is copied to the clipboard for the dashboard’s **Operator token** field.

```bash
mkdir -p ~/netra-integrations/feed ~/netra-integrations/outbox
export NETRA_FLOW_FEED_DIR=~/netra-integrations/feed
export NETRA_SIEM_OUTBOX_DIR=~/netra-integrations/outbox
export NETRA_INTEGRATION_TOKEN="$(python3.13 -c 'import secrets; print(secrets.token_urlsafe(32))')"
printf '%s' "$NETRA_INTEGRATION_TOKEN" | pbcopy
python3.13 -m uvicorn api:app --reload --port 8000
```

Put a finished flow CSV in the feed directory. In **Integrations**, enter the operator key, click **Load snapshots**, and choose **Import**. The result opens in **Captures** after the job is accepted. Refreshing the snapshot list discovers newly published files.

An analysis owner can use **Download redacted NDJSON** on a completed job. **Publish to SIEM outbox** uses the operator key and writes a completed `netra-*.ndjson` file for a local SIEM collector. Give the collector read access and keep published files in the outbox so repeat publishes return the same receipt. Publication retries transient filesystem errors up to three attempts.

Each JSON line contains one incident with a schema version, opaque event ID, kind, member-flow and signal counts, and an optional UTC minute. A collector can use `event_id` for deduplication. The operator key authorizes feed browsing, feed imports, and outbox publication. The browser’s private analysis session authorizes access to that analysis’s findings.

## Monitor model drift and review candidates

Open **Model lifecycle** after analyzing a capture. **Capture monitoring** shows the model revision used for that capture and feature drift for flow duration, flow rate, and both packet counts. Each feature compares its valid observations with fixed buckets from the 93,323 Phase 5 training flows. A total variation distance of 0 means the bucket proportions match, and 1 means they have no overlap. Missing observations are counted separately. The reference describes the Phase 5 training split used for monitoring. Verify the reference with `python3.13 -m src.model_monitoring --verify`.

To evaluate a candidate, start the backend with the operator key described above. In **Model lifecycle**, enter it and click **Load operator controls**. Choose one of the installed Random Forest artifacts, enter your reason, and click **Save shadow selection**. Analyze a fresh capture to compare the two forests on the same flows. The report shows class and alert disagreements, and labeled inputs also show recall and false-alert rates for each forest. The active model supplies the live findings.

Use **Promote shadow model** or **Roll back active model** with a reason to change the live model. The registry records each revision with UTC time, reason, and before-and-after artifact fingerprints. The chosen model and history persist in `models/lifecycle-v1.json` by default. Set `NETRA_MODEL_LIFECYCLE_STATE` before starting the backend to use a separate registry. Each capture keeps the model revision selected when its flow analysis starts. To recover a shadow whose saved file becomes unavailable, clear or reselect it in the operator controls.

## Background analysis jobs

The dashboard shows upload progress, queue status, and the current analysis step. You can keep browsing while a job runs. **Cancel analysis** stops queued work immediately and requests cancellation for running work. PCAP conversion can be stopped directly. Model inference finishes its current step before the cancellation is applied and its files are removed.

The API accepts up to five active jobs, including uploads, and runs one analysis at a time. A browser session can have two active jobs. New captures start with a private session token, and the same token is required for status, evidence, and CSV exports. The browser can reconnect to an accepted upload or sample after a refresh or when the server's acceptance response was lost. Results expire after one hour by default. Enable durable mode to reopen them from Capture history after a restart, change their retention, or resume an interrupted submission. Run the job service with a single API worker. [Durable capture history](docs/operator-guide.md#durable-capture-history)

API clients create a private session with `POST /jobs/session` and send the returned token as `Authorization: Bearer <session>`. Upload the raw file body to `POST /jobs?filename=<name>&submission_id=<uuid>`. Save the submission UUID before sending the file and use `GET /jobs/submissions/<uuid>` with the same session to recover the job when the response is interrupted. Reusing the UUID for the same upload returns the existing job after acceptance. Use `/jobs/<job_id>` and its subroutes for progress, evidence, and downloads. The former synchronous `/analyze*` routes and UUID-only `/analyses/*` and `/download/*` routes return HTTP 410.

## Checks

Run the model-agnostic unit tests:

```powershell
python -m unittest discover -s tests -v
```

Check the dashboard:

```powershell
cd frontend
npm run lint
npm run test
npm run build
```

Run evaluation scripts only after placing the required CIC-IDS2017 files in the expected data directory. These scripts may take substantial time and write reports under `reports/`.

## Reproduce the reference benchmark

From the repository root, run the benchmark in a Python 3.13 environment. The benchmark uses the bundled sample and fits its own reference model.

```bash
python3.13 -m venv /tmp/netra-benchmark-venv
source /tmp/netra-benchmark-venv/bin/activate
python -m pip install -r requirements-benchmark.txt
python -m src.benchmark_captures --verify --output /tmp/netra-benchmark.json
```

The dataset and split manifest fixes the dataset checksum, ordered input features, and capture assignments. The seeded Random Forest and its median imputer fit on 93,323 flows from six captures. Every sampled flow from the DDoS and PortScan captures is held out. The CLI exits with an error if the run differs from the reference. [Dataset manifest](benchmarks/cicids2017-v1.json) · [Reference JSON](benchmarks/cicids2017-v1.reference.json)

| Held-out capture | Flows | Attack recall, 95% Wilson interval | Benign false-positive rate, 95% Wilson interval |
| --- | ---: | ---: | ---: |
| DDoS | 16,000 | 51.93% (50.83–53.02%) | 0.54% (0.40–0.72%) |
| PortScan | 16,000 | 0.28% (0.18–0.42%) | 1.04% (0.84–1.28%) |
| Pooled | 32,000 | 26.10% (25.42–26.79%) | 0.79% (0.66–0.94%) |

These intervals describe labeled flows in the bundled development captures. Flows in one capture can be correlated, and estimating performance on another network requires independent capture data. The dashboard’s **Evaluation** tab scores the active upload against its supplied labels. Its evaluation JSON records the capture digest, installed artifact digests, thresholds, and per-detector scores.

## Compare model accuracy

The current **Evaluation → Model comparison** workspace compares the deployed primary, six Phase 17 research candidates, and the always-benign baseline. Choose **Development benchmark** for the frozen Phase 19 metrics or **Current capture** for your latest compatible upload. Each report can be downloaded as JSON. [Phase 21 operator guide](docs/model-comparison.md)

Open **Evaluation → Model accuracy benchmark** to see accuracy, attack recall, and 95% accuracy intervals. Switch between **All held-out flows**, **DDoS capture**, and **PortScan capture**. The dashboard reads the published benchmark results as soon as the page opens.

| Model | All held-out flows | DDoS | PortScan |
| --- | ---: | ---: | ---: |
| Random Forest | 62.66% | 75.69% | 49.62% |
| Linear Regression | 80.02% | 76.80% | 83.23% |
| Deep Learning | 65.01% | 80.64% | 49.38% |

All three models fit on the same six training captures and predict benign or attack for the same 32,000 held-out flows. The Random Forest uses the Phase 5 configuration. Ordinary least squares fits targets of 0 and 1 and flags attack at a score of 0.5 or higher. The neural network has three hidden layers of 64, 32, and 16 units. It reached its fixed 35-epoch limit before convergence. Both added models fit median imputation and standard scaling on the training split.

Use the Python 3.13 environment above to retrain all three models and verify the graph data. Results were reproduced on Apple silicon. A different numerical library or platform can change the exact results. [Comparison JSON](frontend/public/benchmarks/cicids2017-model-comparison-v1.reference.json)

```bash
python -m src.compare_benchmark_models --verify --output /tmp/netra-model-comparison.json
```

### Compare models on an uploaded capture

After **Run analysis** completes, scroll below the capture results to **Capture model comparison**. The three charts use the flows in the file named above them. **Compare three models** also opens them in **Evaluation**. A CSV with a `Label` column shows accuracy on labeled flows and lets you switch to predictions for all flows. PCAPs and CSVs without usable labels show predicted benign and attack counts. Ground-truth labels are required to measure accuracy.

On a fresh setup, build the fitted comparison bundle once with the Python 3.13 benchmark environment, then restart the API. The same three fitted models score each upload.

```bash
python -m src.compare_benchmark_models \
  --save-models models/capture_model_comparison_v1.joblib \
  --output /tmp/netra-model-comparison.json
```

## Inspect the detection policy

After analyzing a capture, open **Evaluation → Detection policy**. The analysis records a policy version and a SHA-256 fingerprint of its active rules, thresholds, and model provenance. The threshold details identify the saved artifacts and any development calibration measurements they contain. **Download evaluation JSON** includes the complete policy, its measurements, and the capture digest.

| Signal | Decision condition |
| --- | --- |
| Random Forest | The predicted class differs from `BENIGN`. |
| Binary classifier | The attack score is strictly greater than the saved threshold. |
| Isolation Forest | The centered anomaly score is below zero. |
| Source burst | Source flows within a UTC minute exceed the saved source threshold. |
| High-rate multiport | The source exceeds the saved source threshold and contacts more than 54 distinct destination ports in that minute. |
| Target flood | More than 1,000 flows to one destination have usable packet counts in a minute. At least 90% of that minute's flows have one or two forward packets and zero backward packets. |

Recall divides flagged attack flows by eligible attack flows. The false-alert rate divides flagged benign flows by eligible benign flows. Behavioral rules require the relevant addresses, timestamps, ports, or packet counts. Their measured rates include only labeled rows with the required evidence. The 95% Wilson intervals describe uncertainty within the supplied sample. A capture without usable labels can still show how often the learned signals disagree on flows they both scored.

The locally installed artifacts produced these measurements on all 225,745 labeled flows in the historical CIC-IDS2017 DDoS capture. This capture informed development and calibration. The JSON includes 95% intervals, denominators, and the artifact digests behind each result.

| Signal | Attack recall | Benign false-alert rate |
| --- | ---: | ---: |
| Random Forest | 99.886% | 0.108% |
| Binary classifier | 20.700% | 0.093% |
| Isolation Forest | 62.923% | 22.435% |
| Source burst | 98.945% | 0.000% |
| High-rate multiport | 0.000% | 0.000% |
| Target flood | 0.000% | 0.000% |

Reproduce this development measurement with the same model artifacts and local capture file, or pass the path to another labeled flow CSV.

```bash
python3.13 -m src.evaluate_detection_policy \
  data/raw/Friday-WorkingHours-Afternoon-DDos.pcap_ISCX.csv \
  --output /tmp/netra-policy-evaluation.json
```

## Independent release validation

The NetraIDS 2.2.0 release candidate freezes the application source, dependency files, container base-image digests, and the trusted model inventory by SHA-256. The manifest identifies the actual working-tree bytes, including pre-existing uncommitted changes at the freeze. The source archive includes this manifest. Obtain the matching model artifacts separately from your trusted model store. [Release evidence](release/README.md) · [Operator guide and reproducible demo](docs/operator-guide.md)

The independent evaluation uses the publisher’s full ASEADOS-SDN-IoT flow CSV. University College Dublin collected it on a separate SDN-IoT testbed. The report measures binary attack-vs-benign decisions at the frozen thresholds and reports held-out flow-level accuracy, recall, false alerts, confusion counts, and 95% Wilson intervals. The CSV merges several original captures without retaining a capture identifier. The measured results cover the learned signals. The deployment check separately uploads a deterministic slice and verifies model and policy fingerprints and replay through the managed API. [Pinned dataset and method](benchmarks/independent-release-v1.json) · [Publisher documentation](https://aseados.ucd-cs.ie/datasets/SDN-IoT/README.txt)

To reproduce the results on the recorded native runtime, extract the frozen source archive into an empty directory and run the commands below from that directory. Copy the accompanying `independent-evaluation.json` into its `release/` directory and provide the matching trusted artifacts in `models/`. If the artifacts live elsewhere, use `--models-dir /absolute/path/to/models` for the verification command and set `NETRA_MODEL_DIR` to that path for the evaluation command. Create a Python 3.13.3 environment with the archive's `requirements-runtime.txt`. Download the CSV from the publisher and keep it outside the source tree. The evaluator checks its exact size and SHA-256 before scoring.

```bash
python3.13 scripts/freeze_release.py verify --manifest release/manifest.json --models-dir models
python3.13 -m src.validate_release evaluate --manifest release/manifest.json \
  --capture /absolute/path/to/ASEADOS_SDN_IoT.csv --verify release/independent-evaluation.json
```

To create a new manifest and evidence after a source change, freeze to a fresh file before running evaluation. Keep future threshold tuning and final validation on separate captures.

## Evaluation and limitations

The repository includes capture-level results, which are more informative about generalization than a random row split because flows from the same capture can be highly similar. The checked-in reports show materially different performance by evaluation design and attack capture:

| Evaluation | Rows | Accuracy | Balanced accuracy | Macro F1 | Attack recall |
| --- | ---: | ---: | ---: | ---: | ---: |
| Random row split, multiclass | 566,108 | 99.94% | 89.14% | 91.22% | varies by class |
| Held-out DDoS capture, binary | 225,745 | 79.28% | 81.73% | 79.17% | 63.48% |
| Held-out PortScan capture, binary baseline | 286,467 | 44.42% | 49.88% | 30.84% | 0.10% |
| Generalized classifier alone, PortScan development evaluation | 286,467 | 44.51% | 49.96% | 31.00% | 0.24% |
| Historical classifier-plus-source-burst union, PortScan development evaluation (retired; not a current alert metric) | 286,467 | 98.72% | 98.82% | 98.71% | 97.96% |

These rows represent different tasks and are not directly comparable. The random row split can place highly similar flows from the same capture in both train and test sets, so its high accuracy does not demonstrate generalization to a new capture. The classifier alone transfers poorly to PortScan. The source-burst rule counts flows by source IP and minute; its threshold is calibrated using benign rows from the separate DDoS capture. The classifier-plus-rule union above is a historical development experiment and is retired from live combined alert counts; current outputs keep model flags and deduplicated behavioral events separate. Its PortScan result is exploratory, not an independent generalization result or evidence of operational readiness, because this capture informed development. The model-only threshold targeted a 0.1% calibration false-positive rate; observed DDoS calibration false-positive rate was 0.093% and DDoS attack recall was 20.70%.

Report the dataset version, capture split, preprocessing, class balance, per-class precision/recall/F1, confusion matrix, and threshold-selection procedure with every final result. Keep the final held-out capture fixed when selecting thresholds. The local CIC-IDS2017 data informed development and calibration. Use the independent release evaluation above for the separately collected SDN-IoT population, and reproduce historical evaluations from their raw inputs.

`python src/diagnose_generalized_model.py` reproduces the saved binary model's probability summaries, a temporary capture-separated CIC train/calibration/validation experiment with a precision-recall curve, and frozen behavioral-rule diagnostics for all local CIC captures. Add `--udplag-csv PATH` to include an optional labeled UDP-lag CSV in score diagnostics; it is never used for tuning. The script writes reports/CSV diagnostics only and never writes model artifacts. The chosen validation capture is not an independent final test, and the historical DDoS/PortScan reports mean no available capture is treated as untouched final evidence.

## Defensive-use note

This project is for academic research and defensive cybersecurity education. Predictions require human review and should not be used alone to block traffic or make security decisions.


### Important: external dataset evaluation

The Random Forest predicts only the attack families present in its saved `classes_`
from CIC-IDS2017. A dataset with a new label (for example, `UDP-lag` or `WebDDoS`)
will not become a supported class merely because its columns have similar names.
Review the API's `unsupported_actual_label_counts` before interpreting multiclass
metrics on another capture. The generalized binary model and Isolation Forest are
separate signals: anomaly flags are not confirmed attacks, and their counts must not
be added together as if they were one classifier's predictions.

The serialized models were created with scikit-learn 1.9.1. Install the pinned
version in `requirements.txt` before loading them; scikit-learn does not guarantee
compatibility when loading joblib/pickle artifacts created by a different version.
