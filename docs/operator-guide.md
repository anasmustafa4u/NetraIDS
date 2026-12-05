# NetraIDS operator guide

The Compose deployment serves the dashboard and analysis API from one address. Use the synthetic demo to check installation and practice the workflow. Use the frozen release with trusted model artifacts when you need results tied to a specific version and evaluation.

## Run the synthetic demo

Run these commands from the repository root with Docker running. The demo check uses Docker Compose v2, Python 3.13, Node.js 22, and Chrome. On macOS, keep the repository in a directory Docker Desktop can share.

```bash
mkdir -p data/processed
netra_demo_dir="$(mktemp -d "$PWD/data/processed/netra-demo-XXXXXX")"
netra_demo_project="$(basename "$netra_demo_dir" | tr '[:upper:]' '[:lower:]')"
python3.13 -m venv "$netra_demo_dir/venv"
netra_demo_python="$netra_demo_dir/venv/bin/python"
"$netra_demo_python" -m pip install --only-binary=:all: -r requirements-benchmark.txt
"$netra_demo_python" scripts/deployment_smoke.py fixture "$netra_demo_dir/fixture"
chmod a+rx "$netra_demo_dir/fixture/models"
chmod a+r "$netra_demo_dir/fixture/models/"*.joblib

export NETRA_MODELS_DIR="$netra_demo_dir/fixture/models"
export NETRA_PORT=18000
netra_demo_url="http://127.0.0.1:$NETRA_PORT"
docker compose -p "$netra_demo_project" up --build --wait --wait-timeout 90
printf 'Dashboard: %s\nCapture: %s\n' "$netra_demo_url" "$netra_demo_dir/fixture/capture.csv"
```

The generated Random Forest and Isolation Forest use a small synthetic training set and two features. The fixture contains eight labeled flows in three UTC minutes. The optional binary classifier and per-capture three-model comparison bundle require their own artifacts. The independent evaluation uses the frozen release artifacts and separately sourced captures. [Independent release validation](../README.md#independent-release-validation), [release evidence](../release/README.md).

Open the dashboard and use the generated CSV to check the workflow.

1. In **Captures**, confirm **Detector ready**, select `capture.csv`, and choose **Run analysis**. The findings show eight analyzed flows and let you export the scored CSV.
2. Choose **Review incidents**. Select a result in the **Review queue** and check **Why these flows were grouped**. Open **Inspect** beside a linked flow to see its original row number, endpoints, observed fields, and detector signals. Press Escape to return to the linked row. On a private analysis, choose a **Review outcome** and save it to check the review history.
3. In **Replay**, use the slider or previous and next controls. The fixture visits 12:00, 12:01, and 12:04 UTC on January 1, 2025. **Play** steps through recorded minutes and skips the gap. Return to an earlier minute and check that flow identifiers and counts match your first visit.
4. In **Evaluation**, open **Detection policy** and compare the displayed thresholds, coverage, and detector measurements. Use **Download evaluation JSON** to retain the capture and policy fingerprints with the results.
5. In **Integrations**, choose **Download redacted NDJSON**. Each line summarizes an incident and its signals. The download uses your private analysis session and works on the default Compose deployment.

Run the automated checks in the same terminal. The browser smoke uses a fresh Chrome profile. Set `CHROME_BIN` if your browser executable is outside the locations the script searches.

```bash
node scripts/browser_smoke.mjs --url "$netra_demo_url" \
  --capture "$netra_demo_dir/fixture/capture.csv"
"$netra_demo_python" scripts/deployment_smoke.py load --url "$netra_demo_url" \
  --capture "$netra_demo_dir/fixture/capture.csv" --session-file "$netra_demo_dir/session.json"
docker compose -p "$netra_demo_project" restart app
"$netra_demo_python" scripts/deployment_smoke.py recover --url "$netra_demo_url" \
  --capture "$netra_demo_dir/fixture/capture.csv" --session-file "$netra_demo_dir/session.json"
```

Chrome checks the real upload, accessible control names, keyboard focus, linked evidence, replay, reduced motion, and the compact layout. The load check reports submitted, completed, and backpressured jobs. HTTP 429 is expected when the queue reaches capacity. Recovery checks that the prior private session is rejected and a fresh upload can reach replay. For another load and recovery check, choose a fresh session-file path. Treat that file as private while the deployment that issued it is running.

Stop the demo with `docker compose -p "$netra_demo_project" down`. The generated fixture remains in its local directory.

## Start a frozen release

Use the source bundle that accompanies the release manifest. Obtain the matching trusted model artifacts through your approved distribution channel. Joblib artifacts are executable when loaded. The project keeps trained models and capture datasets out of Git.

Stage the approved bundle in a fresh directory. Compose mounts it read-only at `/app/models`. Supply the Random Forest and `isolation_forest.joblib` identified by the manifest, along with any optional artifacts it lists. The copy sets read access for the non-root container account.

```bash
netra_trusted_models="/absolute/path/to/approved-models"
netra_release_manifest="/absolute/path/to/release-manifest.json"
mkdir -p "$PWD/models"
export NETRA_MODELS_DIR="$(mktemp -d "$PWD/models/netra-release-XXXXXX")"
chmod a+rx "$NETRA_MODELS_DIR"
for artifact in "$netra_trusted_models/"*.joblib; do
  install -m 0644 "$artifact" "$NETRA_MODELS_DIR/"
done
netra_release_project="$(basename "$NETRA_MODELS_DIR" | tr '[:upper:]' '[:lower:]')"
export NETRA_PORT=8000

python3.13 scripts/freeze_release.py verify --manifest "$netra_release_manifest" \
  --models-dir "$NETRA_MODELS_DIR" &&
  docker compose -p "$netra_release_project" up --build --wait --wait-timeout 90 &&
  curl -fsS "http://127.0.0.1:$NETRA_PORT/readyz"
```

The fresh Compose project starts with an empty lifecycle registry. If you operate an existing deployment, preserve its registry and check the selected artifact in **Model lifecycle** before analyzing the release verification capture. Compare the artifact fingerprints and policy shown in the capture’s evaluation JSON with the release evidence. An artifact change or promotion calls for a new release record when you want the updated deployment to have its own independent validation.

## Analyze an authorized capture

- Use a CIC-compatible CSV that satisfies the mounted model’s feature schema. The historical CIC-trained models expect 80 features. For recorded packets, upload a `.pcap`, `.pcapng`, or `.pcap10` file. The container includes the offline converter. Dashboard uploads allow up to 64 MiB and 100,000 flows. The converter has a three-minute limit and a 128 MiB converted-data limit.
- Include timestamps, endpoints, and packet counts when available. Explicit offsets are converted to UTC, and timestamps without offsets are interpreted as UTC. Flows without a usable timestamp remain visible in **Flow evidence** and are counted separately in **Replay**. Missing inputs reduce the coverage of rules that use them.
- In **Flow evidence**, search by endpoint, port, flow identifier, or classification. The behavioral timeline links events to their contributing rows. An incident’s grouping reasons show the evidence that connected its members. Keep in mind that a detector flag calls for review and a saved review records the analyst’s decision.
- Managed job clients can page through a fixed evidence snapshot and filter by exact endpoints or event time. Existing captures remain readable and can be indexed during a stopped deployment. [Evidence query and migration guide](phase38-evidence-query.md)
- For large normalized flow collections and approved passive feeds, submit checksummed segments to a durable revision, inspect its ingest progress, and reopen the published observation evidence in Replay or Casebook. [Durable revision API and limits](phase39-durable-revisions.md)
- In **Evaluation**, use the labeled eligible-flow counts alongside attack recall, benign false-alert rates, and the 95% Wilson intervals. The intervals describe uncertainty within the supplied sample. Model disagreements can be inspected on their contributing flows. If the fitted comparison bundle is installed, **Compare three models** shows accuracy on labeled flows and prediction distributions on unlabeled flows. PCAP files supply packet observations and need independent labels for measured accuracy.
- Export before the analysis expires. **Export CSV** contains flow-level findings. **Download evaluation JSON** includes capture and policy provenance. **Download redacted NDJSON** omits endpoints, individual flows, and review notes while retaining incident types, counts, stable event IDs, and UTC minute when available. Apply your organization’s sharing rules to each export.

The application runs one analysis at a time, with up to five active jobs across the API and two per browser session. You can browse while a job is queued or running. **Cancel analysis** stops a queued job immediately. A running detector can finish its current step before cancellation takes effect.

## Inspect capture quality and provenance

Open **Capture quality** from the findings after analysis. The report shows label, timestamp, and endpoint coverage and summarizes observed, zero, missing, and invalid measurements. A flow with measured zero duration can qualify. Its rates are unavailable because calculating either rate requires positive elapsed time.

- **Replay** counts flows with usable recorded timestamps. Untimed rows remain available in **Flow evidence**.
- **Shared-feature qualification** checks the seven-feature research and qualified-serving contract. Eligible rows and the mutually exclusive exclusion reasons reconcile to the capture total. Open a row in **Flow evidence** to see its exclusion reason. The legacy prediction path has its own feature schema and uses the original CIC CSV unit convention.
- **Model comparison** reports how many rows the selected comparison could score and how many have labels it can use for evaluation. Unlabeled rows can contribute to prediction counts. Accuracy requires labeled, scored rows.

For PCAP, CICFlowMeter's extracted durations are normalized from seconds to microseconds. For a CIC-compatible CSV, the dashboard assumes microseconds when the uploader supplies no declaration. Use the optional `Flow Duration Unit` column to record the source units. It accepts names such as `microseconds` and abbreviations such as `µs` or `ms`. Declarations that conflict with the shared contract are recorded and excluded from shared-feature scoring. Use the source documentation to establish units for files that omit them. [Shared feature units and qualification](shared-flow-contract.md)

The private report includes the SHA-256 of the original file and the parser and feature contract versions. CSVs can declare per-row identities in `Original Recording ID` and `Original Recording Group`. Matching SHA-256 digests identify byte-identical copies among retained analyses in the same browser session, even if the uploaded names differ. Confirm declared identifiers, the underlying source, and recording boundaries when using them for dataset admission.

New analysis results include the versioned `capture_quality` object on `GET /jobs/{id}`. Reanalyze older results to generate this report.

## Trace connections and compare replay windows

1. Open an incident or seek to a recorded minute in **Replay**. Under **Network topology**, choose a flow signal and select a connection from the graph or table. Both views show the same connection page. The selected connection opens its exact contributing flow rows.
2. In **Replay**, pin the current minute to window A under **Compare replay windows**. Seek to another minute and pin it to window B. Name the slots and set each signal filter independently. Seeking leaves the pinned minutes, labels, and filters in place.
3. Read **Change (B − A)** to see how many matching flows a connection gained or lost between the two filtered windows. Select **Inspect** on a connection to open its recorded flows for each window where it appears.

A connection groups flows with the same recorded source and destination IP addresses, in that direction. The individual flow records show ports and protocols when available. Coverage counts flows with a missing endpoint separately. Flows without a usable timestamp are excluded from replay windows and remain available in **Flow evidence**.

## Durable capture history

Enable durable mode before submitting captures you want to reopen after a restart. In Compose, enable it with `NETRA_DURABLE_JOBS=1 docker compose up --build --wait` and keep the same `netra-data` volume. For a native macOS or Linux setup, run one Uvicorn worker against a dedicated results directory on a persistent local filesystem.

```bash
export NETRA_RESULTS_DIR="$PWD/data/processed/phase25-local"
export NETRA_DURABLE_JOBS=1
"$HOME/.venvs/netraids/bin/python" -m uvicorn api:app --host 127.0.0.1 --port 8000 --workers 1
```

Run that command from the repository root. Point the Vite frontend at the matching backend port, or serve the built dashboard through `NETRA_FRONTEND_DIR`. Start from the same dashboard URL and keep its browser tab open. The private session is stored in that tab, and one API process owns the results directory. Keep the `durable-v1` store and its signing key together when restoring a backup.

1. In **Captures**, submit your PCAP or compatible CSV. Open **Capture history** to see its status. Choose **Open results** to revisit a finished analysis and its evidence, incidents, and replay.
2. If the backend stops during analysis or result publication, it requeues the committed capture at startup. If it stops during transfer, choose **Retry upload**, reselect the original file, and run the analysis. The upload starts from the beginning under the same job ID.
3. Use **Retention (seconds)** and **Save retention** on a completed result. The clock starts at completion. The default is 3,600 seconds. The permitted range is 60 seconds to the configured ceiling, which defaults to 86,400 seconds. Set `NETRA_RESULT_TTL_SECONDS` or `NETRA_MAX_RESULT_TTL_SECONDS` before startup to change the defaults.
4. Choose **Delete analysis**, then **Confirm deletion**. Deletion and expiration retire the analysis from history and remove its stored results. Any download already in progress can finish. Separately saved exports and feed snapshots have their own retention.

The history API uses the existing private analysis session. `GET /jobs` lists job summaries. `PATCH /jobs/{id}/retention` updates a completed result’s retention in seconds. `DELETE /jobs/{id}/result` deletes a finished analysis. The authenticated evidence and download routes enforce the same ownership. The global job record limit still applies, so expiry or deletion releases space when saved records fill it.

### Phase 25 recovery and load checks

Run from the repository root with the runtime dependencies installed. The harness builds its own synthetic models and captures and starts Uvicorn on loopback.

```bash
netra_check_root="$(mktemp -d)"
python -m scripts.phase25_durable_smoke recovery "$netra_check_root/recovery"
python -m scripts.phase25_durable_smoke load "$netra_check_root/load"
```

The recovery receipt records three abrupt shutdowns during transfer, analysis, and result publication. It checks a stable job ID on retry, unchanged replay and CSV digests, cross-session denial, expiry, and deletion across restart. The Chrome check used `test_pcaps/benign_only.pcap` and opened the same analysis after restarting the backend in the same tab. It also verified the saved retention setting and confirmed deletion through the UI. A separate live test stopped the API during conversion of the same PCAP. The converter exited with its parent, and the recovered 650-flow result matched the uninterrupted replay and CSV digests.

| 100,000-flow synthetic test | Observed result |
| --- | ---: |
| Upload and admission | 18.0 ms |
| Submission through completion | 6,546.8 ms |
| Peak API worker resident memory | 452.8 MiB |
| Admission at the owner and global queue limits | HTTP 429 at 2 and 5 active reservations respectively |

These are observations from one run on an Apple M4 with Python 3.13.3 and one Uvicorn worker. Each harness run writes a `receipt.json` with the capture fingerprint and machine and workload details. [Verification harness](../scripts/phase25_durable_smoke.py)

## Review an investigation in Casebook

Start the dashboard with [durable capture history](#durable-capture-history) enabled. Cases use the same private browser sessions and volume as the source captures.

1. Analyze an authorized capture, then open **Casebook**. Start a case from the completed result. Save a title, your working explanation, a decision, the evidence references you want to share, and a reason for creating the case. Flow numbers start at one and replay window indices start at zero.
2. Reopen the case to inspect its pinned flows, incident summaries, and replay minutes. **Revision history** keeps each saved explanation and decision with the actor, time, reason, and pins used for that revision.
3. Create a reviewer invitation and send the one-time code to the intended reviewer. The reviewer opens **Casebook** on the same NetraIDS deployment in their own browser session and redeems the code there. Invitations expire after one hour. The owner can remove a reviewer from the case.
4. If another reviewer saves first, review the newer revision in the conflict message before applying your edits. Each save records a new revision only when it is based on the current version.

Owners choose pins and manage invitations. Reviewers can edit the case and inspect its pinned records from **Casebook**. Access to a case leaves the source capture, its full replay and CSV download, other cases, and private incident notes under their original permissions.

Casebook keeps references to the source evidence. A capture's retention or deletion still governs the records. When the original results are gone, the case and revision history remain and their pins report that the records are unavailable. Store the case database, capture store, and analysis-session signing key together when backing up or moving a durable deployment.

## Share and verify a case evidence package

1. In **Casebook**, open a case you own. Under **Revision history**, choose a **Saved revision** and select **Download evidence package**. Save any edits you want to include before choosing the revision. The source capture must still be available in durable storage.
2. Copy the SHA-256 manifest digest shown after export. An authenticated API download returns the same digest in the `X-Evidence-SHA256` response header. Send the ZIP to the reviewer and communicate the digest through a separate authenticated channel, such as an established internal messaging account. The reviewer uses that independently received digest to verify the archive.
3. From the NetraIDS source directory, run the command below against the ZIP as exported, using the independently received digest. The verifier uses the Python standard library and reads the ZIP directly. It exits with an error if the manifest digest differs or a packaged file fails its integrity check.

```bash
python3 -m src.evidence_package /path/to/case-evidence.zip --expected-sha256 "$trusted_digest"
```

After verification, open `report.txt` and look up its finding IDs in `evidence.json`. The versioned `shareable-v1` profile includes the saved revision and decision, capture and model fingerprints, policy version and fingerprint, and summaries of the pinned records. Flow summaries retain the original flow number and signal names. Incident summaries give the grouping reason, recorded minute when available, and counts. Replay summaries give the UTC bounds and counts for the pinned minute. The archive omits endpoints, raw flow rows, analyst prose, member identities, source file names and paths, and credentials.

`manifest.json` records the SHA-256 and byte count of the report and machine-readable evidence. Both JSON files use UTF-8, sorted object keys, and compact separators. The SHA-256 of `evidence.json` is the canonical evidence fingerprint. Re-exporting the same saved revision with the same profile yields the same fingerprint. A downloaded archive remains verifiable offline after the source capture expires or is deleted.

## Review model disagreements and the alert budget

Open **Evaluation** for a completed capture and choose two different recorded detectors or policies under **Model disagreement and alert-budget review**. The default compares the capture's active model policy with a recorded shadow or detector. The active model policy refers to the model signals used at capture time. The individual policies are also selectable when their decisions were recorded.

**Both alert**, **Active only**, **Challenger only**, and **Neither** partition the flows with both decisions. Open any category to page through the original flow records and inspect one by its flow number. The comparison counts unlabeled flows when both decisions exist, and reports flows missing either decision separately. Results recorded before this view was introduced need a new analysis to index their decisions.

Cutoff exploration requires the SHA-256 of an approved development capture. Set `NETRA_DEVELOPMENT_CAPTURE_SHA256` to one or more comma-separated SHA-256 digests when starting the API. In Compose, set the variable before running `docker compose up -d`. Use `shasum -a 256` on the exact approved input file. Keep locked independent evaluation inputs outside this development allowlist.

For a pair with a score-bearing challenger, enter a trial cutoff on the approved analysis. The panel uses the captured comparison operator and reports missed attacks and false alerts per 10,000 benign flows. Both columns use the same labeled, paired rows with a finite challenger score. A class with zero eligible rows has an unavailable measure. The preview reads the saved evidence and leaves the recorded policy, decision rows, and qualification receipts intact.

## Enable operator controls, feeds, and an outbox

The default Compose deployment supports manual uploads and downloadable findings. For authorized feed import, SIEM outbox publication, or model lifecycle changes, configure an operator token. Keep credential setup and the dashboard on a trusted local deployment.

Create a host directory for finalized flow CSVs and generate a token in the terminal you use to start Compose.

```bash
export NETRA_OPERATOR_FEED="$PWD/data/processed/operator-feed"
install -d -m 0755 "$NETRA_OPERATOR_FEED"
export NETRA_INTEGRATION_TOKEN="$(python3.13 -c 'import secrets; print(secrets.token_urlsafe(32))')"
# On macOS, copy the token for the dashboard’s Operator token field.
printf '%s' "$NETRA_INTEGRATION_TOKEN" | pbcopy
```

Save this override as `data/processed/compose.operator.yaml`. It adds a read-only feed mount and puts the outbox on the existing persistent data volume. [Compose file merge rules](https://docs.docker.com/reference/compose-file/merge/).

```yaml
services:
  app:
    environment:
      NETRA_INTEGRATION_TOKEN: ${NETRA_INTEGRATION_TOKEN:?Set the operator token}
      NETRA_FLOW_FEED_DIR: /app/feed
      NETRA_SIEM_OUTBOX_DIR: /var/lib/netra/siem-outbox
    volumes:
      - type: bind
        source: ${NETRA_OPERATOR_FEED:?Set the operator feed path}
        target: /app/feed
        read_only: true
        bind:
          create_host_path: false
```

Applying the configuration can recreate the API process. Preserve the durable results volume or export required results before restarting a deployment in its default temporary mode. Use the same release project, models directory, and port as the deployment you are updating.

```bash
netra_operator_override="data/processed/compose.operator.yaml"
docker compose -p "$netra_release_project" -f compose.yaml -f "$netra_operator_override" up -d --wait
docker compose -p "$netra_release_project" -f compose.yaml -f "$netra_operator_override" \
  exec app mkdir -p /var/lib/netra/siem-outbox
```

- **Import snapshots.** Write a finished CIC-compatible CSV to the feed by renaming it into the directory and make it readable to the container account. Enter the token in **Integrations**, select **Load snapshots**, then choose **Import**. The current session reuses a completed analysis for a byte-identical snapshot.
- **Publish findings.** On a completed private analysis, select **Publish to SIEM outbox** with the token. A local collector with read access can ingest the finished `netra-*.ndjson` files and deduplicate using `event_id`. Keep files in the outbox according to your retention policy so repeat publishes can return the existing receipt.
- **Deliver OCSF findings.** Configure a collector endpoint and select **OCSF 1.4.0 Detection Finding** to send a redacted batch and track its acknowledgement. [Collector setup, field mapping, and backup procedure](phase35-operator-pilot.md)
- **Review model changes.** In **Model lifecycle**, inspect the active artifact, revision, and capture monitoring. Supply the token to **Load operator controls**, select an installed Random Forest candidate, and enter a reason to **Save shadow selection**. Analyze a fresh capture to compare the models on the same flows. The active model still supplies findings. Promote or roll back with a recorded reason after your review, then confirm the revision and artifact fingerprint. A completed capture retains the model revision it used during analysis.

## Check health and recover

```bash
netra_url="http://127.0.0.1:${NETRA_PORT:-8000}"
curl -sS -i "$netra_url/livez"
curl -sS -i "$netra_url/readyz"
curl -fsS "$netra_url/metrics"
docker compose -p "$netra_release_project" logs --tail 100 app
```

| Symptom | Check |
| --- | --- |
| The dashboard is unreachable | Check Docker status, the bound port, and `/livez`. Use the host address from the Compose port binding. |
| The app responds but `/readyz` returns HTTP 503 | Read the named readiness checks. Verify model files and permissions, the persistent results directory, and the built dashboard. Use `/health` for model load details. |
| Upload is rejected | Check file type, required features, size, row count, and PCAP conversion limits. On HTTP 429, wait for an active job to finish or cancel your queued job before retrying. |
| Model comparison or a policy signal is unavailable | Check optional model artifacts and the capture’s label or feature coverage. A readiness pass covers the required detector and job infrastructure. |
| Feed or publish action is unavailable | Check the token and the configured mounts. Confirm the feed is readable and the outbox exists and is writable by the API account. |
| Capture or review history disappeared | Check the expiry and open **Capture history** in the same tab. After a restart, verify that durable mode is enabled and uses the original data directory. Reanalyze the original capture if the saved result expired. |

Match the response’s `X-Request-ID` to the structured request record in the service logs. Metrics show request durations, queue capacity, and job outcomes. Those metrics reset when the API process restarts. Refreshing a browser tab can reconnect to its private session. In durable mode, the same session remains available across API restarts until its results expire.

`docker compose down` stops the service and retains named volumes. In Compose, the model lifecycle registry, durable capture store, and configured SIEM outbox live on the `netra-data` volume. Preserve that volume for recovery and handle capture and export retention separately. The Compose port is bound to loopback for local use.
