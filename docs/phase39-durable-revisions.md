# Phase 39 durable evidence revisions

An evidence revision records the flow observations available through a declared UTC cutoff. It can start a new capture or extend a published revision from the same private analysis session. A child retains its parent’s flow numbers and references. Each new flow references its sensor, the SHA-256 of the exact segment, the normalized CSV extractor, and its one-based row within that segment. A revision imported through this interface contains observations. The existing capture analysis entry point runs detectors.

## Submit or resume a revision

Enable durable jobs with `NETRA_DURABLE_JOBS=1` and use the bearer token issued by `POST /jobs/session`.

| Request | Behavior |
| --- | --- |
| `POST /jobs/revisions` | Reserve a revision with `submission_id` (UUID), `filename` (CSV), `as_of` (UTC), and an ordered `segments` list. Each segment declares `source_id`, `sha256`, and `size` in bytes. Optionally specify `parent_job_id` and `coverage`. |
| `PUT /jobs/{id}/segments/{index}` | Upload the exact raw segment bytes. Indices are zero-based. Each request verifies size and SHA-256 before the segment is committed. An exact retry returns the existing progress. |
| `POST /jobs/{id}/segments/{index}/feed/{snapshot_id}` | Stage a finalized CSV selected from `GET /integrations/feeds`. Supply the configured integration operator key along with the job token. The existing read-only feed validates the file and copies it to the private spool before the manifest check. |
| `POST /jobs/{id}/commit` | Queue the revision once all declared segments are present. A repeated commit returns the existing job. |
| `GET /jobs/{id}` | Read confirmed segment indices, indexed segment and row counts, and job state. After completion, the result exposes the snapshot reference, optional parent, segment evidence digests, and sensor coverage. |
| `GET /jobs/{id}/flows?paging=cursor` | Query published flow evidence using the existing cursor and filters. Replay, topology, Casebook pins, and CSV export use the same private job. |

The normalized UTF-8 CSV uses the columns in the Phase 37 fixture. Each segment names one sensor and every row’s `Sensor` must match its declaration. `Flow ID` and `Available At` are required. `Timestamp` and `Available At` use RFC 3339 UTC with a `Z` suffix. A blank observed timestamp or optional counter remains unavailable. Duration is in microseconds and recorded packet and byte counters are nonnegative integers. [Normalized fixture](../benchmarks/phase37-reconstruction-v1.csv)

Each coverage entry declares `source_id`, half-open `start` and `end`, `availability_time`, and a state of `observed`, `incomplete`, or `unknown`. The revision retains coverage for intervals without flows. Replay also returns the coverage and late counts intersecting an occupied minute. A child can replace the state for the same sensor and exact interval with a coverage report received after its parent cutoff. An uncovered interval has unknown coverage. An observed interval with zero flows is a quiet interval.

The root includes rows available by its cutoff. A child accepts new rows available after its parent cutoff and at or before its new cutoff. A new flow with event time at or before the parent cutoff is marked late. Inherited rows and their event times are preserved in the child, and the parent remains independently queryable for its retention period.

## Checkpoints and limits

Each job receives at most one incoming segment at a time. The manifest allows 64 segments per submission, up to 8 MiB each and 256 MiB combined. A published revision can hold up to one million flows, 512 accumulated segments, 512 coverage intervals, and 1.5 GiB of SQLite and CSV results. The durable service runs two worker slots with up to five active jobs including uploads. The SQLite page cache and in-memory row batches are bounded. The upload reservation renews its deadline when a new segment is committed.

A worker commits the segment’s rows and progress ledger in one SQLite transaction. After a restart, it verifies the saved segment descriptors, skips committed segments, and retries the interrupted transaction. The private store’s exclusive writer lock prevents two service processes from issuing leases against the same job directory. The API exposes evidence only after index construction, output synchronization, and completion of the durable job record.

Use the recorded snapshot reference to verify a copy of the private SQLite database and its exact stored evidence. This check covers the manifest, coverage, and flow payloads. Keep ordinary access controls for the database and its provenance.

```bash
python3.13 -m src.evidence_revisions /path/to/revision.sqlite3 snapshot:v1:<sha256>
```

## Verification

The six-flow reconstruction fixture was split into the two physically submitted segments for the exercise. An early revision indexed two observations and the child indexed six, with one delayed observation from `tap-demo`. The old cursor, Casebook package, and snapshot verified after restart. The child retained the delayed record’s event and availability times and exact segment digest. The frozen Phase 37 fixture and receipt retain their original bytes and source identity. [Revision API tests](../tests/test_evidence_revisions.py)

Run the managed benchmark on a 4-vCPU, 8-GiB lab node with Python and the project runtime dependencies. The benchmark uses an isolated directory and loopback API. It measures from reservation through the first indexed query, checks two simultaneously leased jobs, and interrupts one worker during segment ingest and again during publication in separate trials.

```bash
python3 -m scripts.phase39_ingest /path/to/fresh-benchmark-output
```

The synthetic workload uses 20 sealed segments with 50,000 flows each, four sensors, and 1,000 occupied minutes. The service loads fixture models for startup readiness. The revision workload validates and indexes normalized observations without model inference. Each timed run ends when the indexed query returns the final flow. The script records peak RSS for the API process that owns both worker slots. The two-job stress test verifies independent snapshot references and compares normalized evidence digests. The failure tests use the same two-segment, 10,000-flow input, interrupt one SQL transaction and one publication, and compare the recovered segment and CSV fingerprints.

The acceptance run used an Alpine 3.24.1 ARM64 guest under Lima 2.3.0 on Apple M4 with 4 vCPUs, 8 GiB allocated RAM, a 12 GiB virtual disk, Python 3.14.10, SQLite 3.53.4, and Uvicorn 0.54.0. Across 20 fresh million-flow jobs, p95 was **26.893 s** from reservation to the indexed query and **26.553 s** from commit. At the measured p95, throughput was approximately **37,184 flows/s**. Peak RSS was **218.1 MiB** for the single-job run and **238.8 MiB** in the separate two-job run. Both concurrent jobs completed in **53.862 s** from their first commit. Each indexed result used about **1.30 GiB**. The measured workload met the 90 s p95 and 2.5 GiB RSS limits. [Lab benchmark receipt](../benchmarks/phase39-ingest-v1.reference.json) · [Alpine image release](https://github.com/lima-vm/alpine-lima/releases/tag/v0.2.50)

At the ingest interruption, the first segment and its 5,000 rows were committed. At the publication interruption, both segments and 10,000 rows were staged. Before restart, both jobs denied flow queries. After restart, each produced one logical job with 10,000 verified rows and the same segment and CSV digests. [Recovery results](../benchmarks/phase39-ingest-v1.reference.json)

The native Apple M4 run measured 24.176 s p95 across 20 trials, approximately 41,363 flows/s at p95. It published two simultaneously leased million-flow jobs in 50.398 s from commit. Peak RSS was 370.7 MiB in the single-job run and 288.4 MiB in the two-job process. A result occupied 1,048,608,768 bytes of SQLite and 346,456,534 bytes of CSV. [Native benchmark receipt](../benchmarks/phase39-native-ingest-v1.reference.json)

The five-million-flow stretch input occupied 628,413,036 bytes across 100 segments. Admission returned HTTP 422 at the 64-segment limit and reserved zero jobs. The attempt accepted zero rows and created zero result bytes, so it yielded no ingest throughput measurement.
