# Phase 37 evidence contract and baseline

Phase 37 establishes the pre-migration benchmark and the version 1 evidence identities for incident reconstruction. A clean extraction of Phase 36 reproduced eight flows, five incidents, three replay windows, the redacted case, and six manuscript exhibits. The repository also contains a separate six-flow synthetic reconstruction fixture with two evidence snapshots and a paired policy comparison. [Phase 37 baseline receipt](../benchmarks/phase37-baseline-v1.reference.json) · [Phase 36 release](../release/phase36/README.md)

## Identity from capture to case

| Layer | Identity and interpretation |
| --- | --- |
| Capture and source | Record the SHA-256 of the exact input bytes. Scope a source identifier to its workspace. A segment is an immutable unit from a recorded capture or authorized flow source. |
| Flow | A version 1 flow reference binds the source, segment SHA-256, extractor SHA-256, and one-based ordinal in normalized extraction order. Reordering results for display preserves these references. A changed extractor contract needs its own fingerprint. |
| Snapshot | A version 1 snapshot reference binds the workspace, availability cutoff, visible immutable flow records, and visible coverage declarations. Sort flow records by reference and coverage by source and start before hashing. The query layer may order evidence by event time with a stable reference as tie-breaker. |
| Decision | A decision receipt binds the snapshot, flow, policy SHA-256, decision time, and outcome. Accepted outcomes are `alert`, `clear`, `abstained`, and `unsupported`. For a future replay, use the artifact, feature contract, thresholds, and decision rules in the fingerprinted policy definition. Keep a preview decision addressable alongside the original receipt. |
| Incidents and replay | A stored incident key or window index is local to its analysis or snapshot. Preserve the rule, selected interval, and contributing flow references with the pin. For the existing app, incidents and window membership are resolved by the private job's SQLite reader. |
| Casebook | Casebook revisions already bind a job and their flow numbers, incident keys, and replay indices. A reconstruction pin adds the resolved snapshot to that existing key. Keep the existing case revision and its redacted export intact. Future export writers can include the new reference in a versioned profile. |

New references use `<kind>:v1:<sha256>`. The hash covers compact UTF-8 JSON with sorted keys, ASCII-escaped strings, finite numbers, and the versioned record kind. A policy fingerprint covers its canonical definition and contract version. Treat these references as evidence identities. Resolve workspace access through the authenticated session or case membership before looking up evidence. Phase 37 provides executable contract functions and fixture checks. The application continues to use its existing job, Casebook, and SQLite entry points. [Contract implementation](../src/reconstruction_contract.py) · [Evidence reader](../src/evidence_store.py) · [Casebook](../src/casebook.py)

## Time, coverage, and legacy migration

- **Event time** records when the source observed a flow. Use canonical UTC with seconds and a six-digit fractional part when present and nonzero. An absent event timestamp is `null`. The record stays queryable and has no assigned event-time bucket.
- **Availability time** records when a flow or coverage declaration could inform the analysis. In **As known then**, include records available at or before the cutoff. Event time alone cannot establish availability. **Complete capture** uses a later frozen cutoff. Once referenced, an earlier snapshot and its decisions remain available under their original identity.
- **Coverage** is an explicit source declaration over a half-open interval `[start, end)`. Use `observed` for declared observations, `incomplete` for a declared gap, and `unknown` when coverage was not established. An interval without a declaration has unknown coverage. A quiet interval and a coverage gap can both contain zero recorded flows.
- **Legacy jobs** receive a read-only projection keyed by the authorized scope, original job ID, capture SHA-256, flow count, and recorded policy fingerprint. Resolve existing flow numbers, incident IDs, and window indices in the original analysis before projecting the pin. Preserve observed timestamps and current missing-time flags from those rows. Legacy `as_of`, availability time, and coverage are `null` where historical data is unavailable. Creation time, result publication time, and rounded replay times serve their original purposes. Phase 38 can use the projection for migration parity checks without rewriting legacy evidence.

## Frozen fixture expectations

The fixture opens on the directed HTTPS connection from `198.51.100.10` to `192.0.2.25`. At **12:00:24 UTC**, the original snapshot contains flows 1 and 3. Flow 1 scores 50 packets and alerts at the original cutoff of 40. Flow 2 has event time **12:00:15 UTC** and becomes available at **12:02:17 UTC**, so it appears only in the complete snapshot. That snapshot contains all six flows. The **12:01–12:02 UTC** interval has an explicit coverage gap, while **12:02:30–12:03 UTC** has an observed quiet interval.

The paired comparison selects five flows on the same directed connection and uses the same complete snapshot for both policies. The cutoff of 40 yields three alerts. The cutoff of 60 yields two. Flow 1 is the sole changed decision and the original historical receipt still alerts. These deterministic fixture policies exercise the evidence workflow using packet counts. [Capture](../benchmarks/phase37-reconstruction-v1.csv) · [Fixture specification](../benchmarks/phase37-reconstruction-v1.json) · [Expected references and decisions](../benchmarks/phase37-reconstruction-v1.reference.json)

## Reproduce and measure

Install the frozen Python runtime and benchmark requirements, the frontend's locked dependencies, and Chrome. Run the commands from the repository root. The first writes to a fresh path and serves only loopback. The second checks the fixture against its exact pinned receipt.

```bash
python3.13 -m scripts.phase37_baseline "$netra_phase37_output"
python3.13 -m scripts.phase37_fixture --check
python3.13 -m pytest -q tests/test_reconstruction_contract.py
```

The workload and model hashes match Phase 35. This run uses the verified Phase 36 API and frontend, a single local Uvicorn worker, an Apple M4 running macOS 26.5, and Chrome 159 headless. Rebuilding the archived frontend with the same lockfile reproduced all emitted JavaScript and CSS digests. The Vite build took 668 ms and its entry JavaScript gzip size was 142,200 bytes. The receipt includes every emitted chunk size. Timing uses the nearest rank.

| Measurement | Warmups and samples | Phase 37 p95 |
| --- | --- | --- |
| 10,000-flow upload to completed analysis | One warmup and six sequential jobs in new sessions. Start before the upload request and poll job state at 20 ms intervals. | 827.9 ms |
| Unfiltered indexed flow page | Four warmups and 20 localhost requests for 100 rows at increasing offsets. Include response decoding. | 7.515 ms |
| Indexed replay window | Four warmups and 20 localhost requests for consecutive windows. Fetch up to 25 flows, five events, and five incidents. Include response decoding. | 2.386 ms |
| Keyboard replay seek | Four warmups and 20 alternating seeks between the last two occupied windows. Measure through synchronized timestamp, count, first flow, and two animation frames at 1440 × 900. | 49.5 ms |

The baseline contains 24,361 nonblank application source lines (16,493 Python and 7,868 frontend). With the reconstruction contract, the checkout measures 24,486 lines on the same convention. Test code, benchmark scripts and receipts, and styles are tracked separately. The frozen protocol defines the workload, request and viewport parameters, and the 60 ms keyboard target. Later phases add the separately specified 100,000-flow concurrent reviewer, million-flow lab, and cold mobile workloads. [Baseline protocol](../benchmarks/phase37-baseline-v1.json) · [Performance targets](phase37-48-roadmap.md#application-size-and-speed)
