# Phase 38 evidence query engine

## Storage decision

The comparison uses synthetic flow rows and runs two read patterns at 100,000 and one million rows. The endpoint and time query returns the first 100 matches and the total. The deep-page query resumes after the 80th percentile of the capture and returns 100 rows and the capture total. Every layout returned the same counts and SHA-256 page digests. Each timing uses four warm-up reads and twenty measured reads on one local Apple silicon host. [Layout receipt](../benchmarks/phase38-layout-comparison-v1.reference.json)

| Rows | Layout | Endpoint and time p95 | Deep page p95 | Disk |
| ---: | --- | ---: | ---: | ---: |
| 100,000 | Legacy SQLite | 111.484 ms | 9.677 ms | 50.2 MB |
| 100,000 | Indexed SQLite | 0.057 ms | 0.027 ms | 62.1 MB |
| 100,000 | Parquet with Arrow | 5.446 ms | 3.848 ms | 2.3 MB |
| 1,000,000 | Legacy SQLite | 1,258.128 ms | 100.576 ms | 503.7 MB |
| 1,000,000 | Indexed SQLite | 0.159 ms | 0.026 ms | 624.3 MB |
| 1,000,000 | Parquet with Arrow | 11.409 ms | 10.520 ms | 23.4 MB |

Indexed SQLite had the lowest p95 for both query patterns and preserves the existing evidence store and reader interfaces. At one million rows, building the base SQLite fixture took 3.953 seconds, adding the index took 1.807 seconds, and projecting from the existing database into Parquet took 1.752 seconds. The compact Parquet projection contains the columns used in the comparison. Its size represents that projection. The SQLite files also retain the original flow signals, search fields, and replay membership. The one-million-row results measure database reads on preloaded evidence. [Comparison implementation](../scripts/phase38_compare.py)

## Query and migration behavior

- Managed flow requests keep the offset interface. To page by cursor, request `/jobs/{job_id}/flows?paging=cursor&limit=100` with the authorized analysis session. Use `next_cursor` or `previous_cursor` with the same filters, sort, and limit. The response includes `snapshot_ref`. A cursor from another snapshot or query scope yields HTTP 422 after job authorization.
- Use `source_ip` and `destination_ip` for exact recorded address matches, with surrounding whitespace ignored and ASCII letters folded. Use `start` and `end` for an inclusive lower and exclusive upper event-time bound. Both accept RFC 3339 timestamps with explicit offsets and up to nine fractional digits. Bounds select timed records. The default order is flow number. With `sort=event_time`, rows are ordered by recorded time and flow number, followed by untimed rows in flow order.
- Replay overviews return up to 120 aggregate buckets. Flow counts and replay overviews use bounded, in-process caches keyed by the authorized snapshot and query. Changing a filter or scrubbing cancels the obsolete browser request. Disconnect handling interrupts the underlying SQLite statement and releases the result lease.
- New databases build their query indexes inside the staged evidence transaction. Existing databases remain readable through the legacy projection. An operator can add the indexes to an existing database during a stopped deployment with `python3.13 -m src.evidence_query_index /path/to/job.sqlite3`. The operation is transactional and idempotent. It preserves Casebook pin keys, recorded evidence, and existing cursors for the same durable job scope.

The API tests verify event-time ties, nanosecond bounds, forward and reverse paging, rejection of changed cursor scope, and stability when a newer capture finishes. The migration test checks page and replay responses, three kinds of Casebook pin, and the exported case package byte for byte across an index build and durable restart. A separate migration from the frozen Phase 36 build matched 13 API responses, including five exact pins, and preserved the exported package bytes and manifest digest. The Phase 37 fixture still verifies both snapshot identities and the delayed observation. [API tests](../tests/test_replay_api.py) · [Casebook migration test](../tests/test_casebook_api.py) · [Frozen fixture receipt](../benchmarks/phase37-reconstruction-v1.reference.json)

## Concurrent reviewer workload

Four authenticated sessions each reviewed their own analyzed copy of the same 100,000-flow synthetic capture. A single local Uvicorn worker served 80 measured requests per API query after four warm-up requests per session. The filtered second evidence page held 100 of 1,000 matching rows. The evidence page measured **17.752 ms p95** against a 50 ms budget, and the replay-window API measured 7.683 ms p95. Each response matched its primed page or window. All four jobs had completed before the timed query rounds.

Headless Chrome then measured the fourth reviewer’s keyboard seeks while three HTTP reviewers continued reading evidence pages and replay windows. The seek measured from keydown until the viewport showed the recorded minute, flow count, and first flow, followed by two animation frames. Over 20 measured seeks after four warm-ups, p95 was **50.3 ms** against a 125 ms budget. Chrome also verified forward and reverse flow paging and cursor reset after a new search.

An initial indexed result with 4 KiB SQLite pages exceeded the existing 256 MiB combined CSV and SQLite limit on this workload. New evidence databases use 8 KiB pages. The verified result occupied 195,444,736 bytes in SQLite and 34,765,964 bytes in CSV, about 219.5 MiB combined. The benchmark covers one Apple M4 on loopback with warm reads and scripted sessions. [Reviewer receipt](../benchmarks/phase38-reviewers-v1.reference.json)

## Reproduce

Use Python 3.13 with the runtime and CI dependencies plus PyArrow 26.0.1 for the storage comparison. The reviewer harness uses the project’s frontend dependencies, Node.js, headless Chrome, loopback networking, and fresh output directories.

```bash
python3.13 -m scripts.phase38_compare /path/to/fresh-layout-output
python3.13 -m scripts.phase38_reviewers /path/to/fresh-reviewer-output
python3.13 -m scripts.phase37_fixture --check
python3.13 -m pytest -q tests/test_replay_api.py tests/test_casebook_api.py tests/test_topology_api.py
```
