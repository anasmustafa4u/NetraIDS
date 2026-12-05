# Phase 35 operator pilot and durable restore

The pilot uses a private flow feed, a redacted detection export, and one configured HTTP collector. NetraIDS copies finalized CSV snapshots for analysis and reuses a byte-identical completed analysis within the same private session. [Configure the feed and outbox](operator-guide.md#enable-operator-controls-feeds-and-an-outbox)

## Configure collector delivery

Set `NETRA_SIEM_COLLECTOR_URL` to the collector's NDJSON POST endpoint alongside `NETRA_SIEM_OUTBOX_DIR` and `NETRA_INTEGRATION_TOKEN`. For a collector that uses bearer authentication, set `NETRA_SIEM_COLLECTOR_TOKEN` in the backend environment. Use HTTPS for a remote collector. Enable `NETRA_DURABLE_JOBS=1` to preserve private jobs and sessions across restarts.

In **Integrations**, select **OCSF 1.4.0 Detection Finding**, enter the operator token, and choose **Send to collector** on a completed capture. The API writes the batch to the outbox before posting it. A 2xx response records acceptance. If the collector is unavailable or rejects an export, the receipt remains visible and the operator can retry. **Refresh delivery status** reads the persisted receipt after a reload.

The collector receives `Content-Type: application/x-ndjson`, an `Idempotency-Key` equal to the batch SHA-256, and `X-Netra-Export-Profile: ocsf-1.4.0-netraids-v1`. Each attempt sends the same bytes for the same export. If an acknowledgement is lost after acceptance, the collector can deduplicate by batch key or `finding_info.uid`. A saved acknowledgement suppresses repeat submissions to that destination.

Use `GET /jobs/{job_id}/siem-export?profile=ocsf-1.4.0-netraids-v1` to download and `POST` to publish and deliver. `GET /jobs/{job_id}/siem-delivery` reports delivery state. Publishing and status require the operator token and access to the original private analysis. Retry while the analysis is retained. The default `netra-v1` profile continues to support the file-only outbox.

## OCSF 1.4.0 finding mapping

The exporter uses the base Detection Finding class and the versioned NetraIDS profile. [OCSF 1.4.0 Detection Finding](https://schema.ocsf.io/1.4.0/classes/detection_finding) · [Upstream JSON Schema](https://schema.ocsf.io/schema/1.4.0/classes/detection_finding?profiles=) · [NetraIDS profile schema](../benchmarks/ocsf-1.4.0-netraids-v1.schema.json)

| OCSF field | NetraIDS mapping |
| --- | --- |
| `category_uid`, `class_uid`, `activity_id`, `type_uid` | Findings, Detection Finding, Create, and combined event type (`2`, `2004`, `1`, `200401`) |
| `time` | Observed UTC minute in Unix epoch milliseconds. The export receipt counts findings omitted because no capture time is available. |
| `severity_id` | Unknown (`0`). |
| `metadata.version`, `metadata.product` | OCSF `1.4.0` and the NetraIDS product identity |
| `finding_info.uid`, `finding_info.title` | Stable fingerprint and fixed title for the incident kind |
| `unmapped.netraids` | Profile ID, incident kind, member-flow count, and recognized detector signal counts |

The event ID derives from the input and decision-policy fingerprints and the incident sequence. Redaction removes capture names, addresses, ports, exact seconds, individual flow records, session identifiers, and analyst notes. The pilot collector validates each received finding against both schemas.

## Back up and restore stopped state

Stop the API before copying state. The backup command takes the same exclusive lock as the durable store and fails if the writer is active. Run it as the service account with a private destination. The state root includes jobs, the signing key, evidence databases and CSVs, Casebook, serving registries, the outbox, and the collector journal. Preserve deployment settings and matching model artifacts alongside it.

```bash
python3 -m src.durable_backup create "$netra_state_dir" "$netra_backup_dir"
python3 -m src.durable_backup restore "$netra_backup_dir" "$netra_restored_state"
```

Use fresh destination paths. The default store path is `results/jobs/durable-v1` relative to the state root. Supply `--store` to `create` for another layout. The restore verifies file sizes, SHA-256 hashes, and the signing key before installing the copied state. Start the API with the restored results, lifecycle, and outbox paths, and the corresponding models and collector configuration. Reopen saved evidence with the existing private session and check pending delivery. Recorded result expiry still applies.

## Repeat the isolated pilot

Use a source archive of Phase 29 at `5fe5a00`, the Python environment with `jsonschema`, and a fresh output directory. The pilot pins the upstream JSON Schema to SHA-256 `b1fde68699d2b0413843a4dd0c918983f74274410a2ffc08ceea316246e3053c`.

```bash
curl -fsSL 'https://schema.ocsf.io/schema/1.4.0/classes/detection_finding?profiles=' \
  -o "$netra_ocsf_schema"
python3 -m scripts.phase35_pilot "$netra_pilot_output" \
  --previous-source "$netra_phase29_source" --upstream-schema "$netra_ocsf_schema"
```

Add `--frontend "$netra_frontend_dist"` for the Phase 24 Chrome measurement on the 10,000-flow, 100-window synthetic workload. Build the dashboard with `VITE_API_URL=/` for same-origin serving. The pilot writes measurements and fingerprints to `pilot.json` and the optional browser run to `browser.log`.

The queue p95 is the upper bound of its Prometheus histogram bucket. The API evidence p95 measures twenty replay-window requests after four warmups. Chrome measures the end-to-end keyboard seek separately. `/metrics` reports queue delay, terminal job outcomes, and collector attempt counts and durations with aggregate labels. [Phase 24 timing method](frontend-motion.md#phase-24-investigation-trail) · [Phase 25 recovery checks](operator-guide.md#phase-25-recovery-and-load-checks)

The recorded pilot used an isolated Uvicorn deployment on arm64 macOS. It upgraded the Phase 29 durable store, restored a fresh copy, and resumed a recorded collector retry. The collector accepted 500 unique findings after three attempts with the same payload digest. [Pilot results and fingerprints](../benchmarks/phase35-pilot-v1.reference.json)
