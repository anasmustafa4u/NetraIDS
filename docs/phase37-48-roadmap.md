# NetraIDS Phase 37 to 48 roadmap

Build NetraIDS into a network incident reconstruction workstation for the final-year engineering project. The twelve phases take the verified Phase 36 release to a versioned examiner release, with a **40,000–45,000 line** application, an original investigation interface, and a tested performance envelope. Phases 37–39 are complete. Phase 40 establishes the design system and showcase. [Phase 36 release](../release/phase36/README.md) · [Phase 39 durable revisions](phase39-durable-revisions.md)

## The flagship investigation

The examiner opens a curated multi-minute synthetic capture. One connection links an early alert to a later burst of activity. A delayed flow arrives after the alert, and one observation interval has incomplete sensor coverage. The examiner can investigate those details from the original decision through to the final review.

1. **Reconstruct the incident.** Select the first alert on a time-aligned view of sensor coverage, incident activity, and decisions. Follow a directed connection through the topology to its exact contributing flows. The inspector shows measured endpoints, counters, timestamps, and the basis for each association.
2. **See what the detector knew.** Switch between **As known then** and **Complete capture**. Keep the selected connection and playhead steady while late evidence appears. Explain which flow arrived after the original decision and which interval has a coverage gap.
3. **Compare two policies.** Replay frozen policies on the same selected snapshot and common flow cohort. Pin a changed result and inspect the measured features, score, cutoff, and resulting alert or abstention. Show how the change affects incident count and review workload.
4. **Hand off the evidence.** Save a case revision with the exact snapshot, decisions, annotations, policy versions, and comparison scope. A separate reviewer opens the signed, redacted case offline, verifies it against a trusted key, and follows the same evidence trail.

The two clocks have distinct meanings. Event time locates the observation on the network timeline. Availability time records when evidence could first inform a decision. Keep the original decision and its input revision addressable after late evidence or corrections. Label the source and rule behind a correlation, distinguish coverage gaps from observed quiet periods, and display the denominator for every comparison rate. The Phase 37 demo spec pins expected flow IDs, two snapshot revisions, and the paired decision outcomes.

## Visual and interaction direction

| Reference | Pattern to study | NetraIDS design decision |
| --- | --- | --- |
| Elastic Security Timeline | Pinning events and inspecting original event details | Give each pinned flow a stable destination across replay, comparison, and case review. [Elastic Timeline](https://www.elastic.co/docs/solutions/security/investigate/timeline) |
| Microsoft Defender incident cases | Keeping affected assets, alerts, and evidence in the incident context | Use one persistent inspector for a selected endpoint, connection, or decision, with a clear path to original evidence. [Defender incident cases](https://learn.microsoft.com/en-us/defender-xdr/investigate-incident-cases) |
| Grafana Explore | Linked time ranges for side-by-side investigation | Give the two policy lanes a common UTC playhead, filter scope, and visible cohort size. [Grafana Explore](https://grafana.com/docs/grafana/latest/visualizations/explore/get-started-with-explore/) |
| Cloudflare Radar | Clear geographic scope, units, and time range for comparisons | Place source, window, and units beside each chart. Use aligned small multiples for coverage and alert density. [Cloudflare Radar Traffic](https://radar.cloudflare.com/traffic) |

- **Make the evidence the visual identity.** The showcase opens on an annotated trace rendered from the demo capture. Its time bands, directed connectors, and timestamp callouts carry through to the console. Prototype a deep ink canvas, warm evidence surfaces, restrained amber selection, Instrument Sans for interface text, and IBM Plex Mono with tabular numbers for timestamps and counts. Give policy states and severity distinct labels and shapes as well as color.
- **Compose the console around three regions.** Put incident and capture navigation at the left, a synchronized timeline with a topology or flow table in the center, and a single inspector at the right. At phone widths, keep time and selection above a stacked reading order. Keep one direct action on the showcase to enter the featured case.
- **Design state and motion together.** Prototype loading, empty, incomplete sensor coverage, redacted evidence, and interrupted analysis with realistic data. Animate the playhead and selection transfer to preserve orientation, and supply reduced-motion equivalents. Match each chart and topology action with a keyboard-operable evidence table. Review the annotated showcase, investigation, comparison, and verified case at 390, 768, 1,440, and 1,920 px against WCAG 2.2 AA and manual focus checks. [WCAG 2.2](https://www.w3.org/TR/WCAG22/)

## Application size and speed

The local Phase 36 baseline is **24,361 nonblank source lines**, with 16,493 in `api.py` and Python modules in `src/`, and 7,868 in frontend JavaScript and TypeScript modules in `frontend/src/`. The count includes comments and the Python tools in `src/`. Track test suites, styles, scripts outside those directories, generated output, dependencies, and documentation separately. The target calls for **15,639–20,639 net additional source lines** on the same measure. The allocations below forecast **18,050 net new lines**, for about **42,400 total**. Update the measured count and forecast at each checkpoint. Use the acceptance checks to establish that each capability works.

| Workload | Planned release target |
| --- | --- |
| Matched 10,000-flow capture | Keyboard replay seek p95 at or below 60 ms on the Phase 35 desktop profile. The observed Phase 35 baseline was 49.2 ms. [Phase 35 receipt](../benchmarks/phase35-pilot-v1.reference.json) |
| 100,000 flows with four active reviewer sessions | p95 at or below 50 ms for a warm indexed 100-row evidence page and 125 ms for a keyboard seek to update the selected flow and panel counts. Record active filters, cache state, and queued work. |
| 1,000,000 synthetic flows on one 4-vCPU, 8-GiB lab node | p95 at or below 90 seconds from input acceptance to queryable evidence, across at least 20 single-job runs. Cap peak aggregate analysis worker RSS at 2.5 GiB and publish throughput, result size, and hardware. Run a separate two-job stress and restart check with stable evidence and bounded memory. |
| Public demo on a throttled mobile profile | Interactive first trace within 2.5 seconds at p95 across 20 cold browser loads. Keep the JavaScript needed by the initial route within 180 KiB gzip. Load the reviewer and policy tools when requested. |

Keep the existing React and FastAPI entry points. Profile before adding storage infrastructure. Use a modular control plane and a bounded worker pool with versioned read and write contracts. Preserve read access for existing captures and Casebook revisions. Record build, data, model, browser, host, warmup and sample count alongside benchmark results. After the required workloads pass, try a five-million-flow stress run and report its throughput, storage footprint, and capacity limits as a stretch result.

## Phases 37 to 39 · Evidence and scale

### Phase 37 — Establish the baseline and evidence contracts · +650 lines

**Build.** Reproduce the frozen release and profile capture analysis, evidence pages, replay, and the frontend build. Map identity from capture digest through flow, decision, incident, and Casebook. Specify versioned flow identity, event and availability times, source coverage, policy fingerprints, and workspace scope. Design the flagship fixture and its expected evidence before changing storage.

**Acceptance.** A clean run reproduces the eight-flow Phase 36 sample and redacted case. Publish a source inventory, pinned benchmark definitions, and fixture expectations for the delayed flow, coverage gap, and policy change. Document how existing captures acquire revision and time metadata, including unavailable historical timestamps.

**Result.** The clean release review and fixture check passed. The frozen application measured 49.5 ms p95 for keyboard replay on the 10,000-flow workload. The measured checkout has 24,486 source lines. Keeping the remaining phase allocations gives a planning estimate of 41,886 lines. [Baseline, legacy mapping, and commands](phase37-evidence-contract.md)

### Phase 38 — Build the evidence query engine · +2,450 lines

**Build.** Benchmark the existing SQLite path, an indexed SQLite variant, and an embedded columnar candidate. Choose a layout from measured query, ingest, and migration costs. Add snapshot-scoped cursor pagination, deterministic sorting, time and endpoint indexes, permission-scoped caches, and bounded timeline summaries. Propagate cancellation when users scrub the timeline or change filters.

**Acceptance.** Old and new readers agree on referenced rows, counts, pins, and digests for frozen fixtures. Benchmark the 100,000-flow reviewer workload and publish one-million-row query receipts. A paged snapshot gives stable results while newer evidence arrives. Legacy Casebook pins resolve after migration.

**Result.** Indexed SQLite returned identical counts and page digests to legacy SQLite and Parquet at both scales. The 100,000-flow benchmark met the evidence-page and keyboard-seek budgets at 17.752 ms and 50.3 ms p95. Cursor pages stayed stable after a new analysis completed. Migration and restart preserved legacy pins and the redacted case package. The checkout measures 24,849 application source lines. Keeping the original allocations for Phases 39–48 gives a planning estimate of 39,799 lines, 201 below the original lower target. [Implementation and benchmark receipts](phase38-evidence-query.md)

### Phase 39 — Stream authorized data into durable revisions · +2,050 lines

**Build.** Extend durable jobs for chunked captures and approved passive flow feeds. Write progress and checkpoints by source and input segment. Bound queue and memory use, support two leased workers, deduplicate retries, and publish queryable revisions atomically. Track late observations and per-sensor coverage in affected windows.

**Acceptance.** Run the million-flow ingest benchmark and the two-job stress check. Restart a worker during ingest and during publication and verify a single logical result per input. In the demo fixture, an earlier revision still verifies while a later revision contains the delayed flow and its source provenance.

**Result.** Twenty million-flow jobs on the 4-vCPU, 8-GiB lab guest reached queryable evidence in 26.893 s p95. Two simultaneously leased jobs peaked at 238.8 MiB RSS. Interruptions during ingest and publication each recovered one logical result with matching digests. The fixture preserved the early revision while the later revision exposed the delayed flow and its sensor and segment provenance. Current measurements total 25,559 application source lines. The original remaining allocations for Phases 40–48 project 38,459 lines. [Implementation and benchmark receipts](phase39-durable-revisions.md)

## Phases 40 to 43 · Workstation and review

### Phase 40 — Establish the design system and showcase · +1,250 lines

**Build.** Implement the selected typography, spacing, chart marks, layout grid, and evidence components in React. Build the original animated trace from fixture data. Give each panel an explicit loading, ready, partial, and error state. Build a reduced-motion walkthrough with equivalent controls and text.

**Acceptance.** Archive responsive screenshots and a walkthrough. On desktop and phone, an examiner can enter the featured case, identify its time range and source, and open the first flow. On keyboard alone, focus progresses from the showcase to the first selected record and returns predictably from the inspector.

### Phase 41 — Ship the incident reconstruction workspace · +2,450 lines

**Build.** Connect the incident queue, coverage timeline, directed topology, flow grid, and inspector through one selection model. Add shareable internal routes that identify the authorized snapshot, time window, and selected row. Bound graph density and render the detail level appropriate to the zoom. Render relationship types with source-backed explanations and expose the same evidence through the table.

**Acceptance.** The fixture produces the expected topology, coverage interval, and selected flow IDs. Switching between the two time views reveals the delayed evidence at the expected revision. Rapid seeks, refresh, keyboard traversal, and returning from an evidence link all resolve to the same permitted selection. Measure the 10,000- and 100,000-flow seek targets.

### Phase 42 — Govern workspace access and data retention · +1,850 lines

**Build.** Introduce workspace membership and distinct ingest, review, and administration permissions across jobs, query cursors, case revisions, downloads, and exports. Add retention and removal controls, audit records, and explicit redaction profiles. Migrate existing installs to a local owner workspace and scope caches and background jobs to server-resolved permissions.

**Acceptance.** Exercise two isolated workspaces with overlapping IDs and verify that each entry point returns only authorized evidence. Revocation takes effect for open routes and future downloads. Retention preserves released case verification under its documented redaction rules. A restored legacy installation retains its authorized captures.

### Phase 43 — Make case review independently verifiable · +1,550 lines

**Build.** Extend Casebook with revisioned annotations, review assignments, verdicts, and exact links to snapshot evidence. Package a redacted offline case with manifest digests and a signature under a configured release or workspace key. Ship a local verifier and reader that accept a separately trusted public key. Include the permitted evidence and comparison inputs needed to review each exported claim.

**Acceptance.** A second reviewer verifies the package without network access and locates the expected flows, provenance, and case revision. An altered file, substituted key, or unsupported schema produces a clear failure. An export audit checks that protected identifiers, raw payloads, and private annotations are absent from all exported files and metadata.

## Phases 44 to 46 · Detector decisions and deployment

### Phase 44 — Explain decisions and quantify coverage · +1,550 lines

**Build.** Add decision receipts and a detector reliability view for eligible, scored, abstained, and unsupported rows. Pull the observed inputs, recorded cutoff, and model identity for each decision. Show coverage by sensor and time window, and publish fixed-operating-point metrics and recording-group intervals where labels and support allow. Continue the independent source admission protocol if documented evidence becomes available.

**Acceptance.** A clean rerun on pinned fixtures reproduces decisions and confusion counts. Missing labels and insufficient support yield explicit unavailable metrics. Independent scoring requires a locked candidate, feature contract, and operating point. The Phase 32 baseline remains zero independent flows scored, and any new qualification claim cites its own receipt. [Phase 32 evaluation](phase32-evaluation.md)

### Phase 45 — Compare policy consequences and rehearse rollout · +1,200 lines

**Build.** Add paired policy replay on a fixed snapshot, with visible common eligibility, per-policy exclusions, added and removed alerts, incident changes, and review-load estimates. Persist the comparison as a case exhibit. Extend the Phase 34 staged serving review with the paired result and an explicit rollback revision.

**Acceptance.** Both passes reference the same flow cohort and use frozen policy identities. An examiner can trace each changed decision to its exact flow and recorded inputs, and reproduce the comparison from the case. Exercise staged rollout and rollback with a qualified synthetic configuration, with historical jobs retaining their original decision identities.

### Phase 46 — Operate the lab deployment and public demo · +1,550 lines

**Build.** Document an authenticated single-node lab profile and serve the curated public walkthrough from an independent read-only profile. Connect queue delay, worker and API memory, saturation, query latency, export retries, and backup health to operator views. Include recovery instructions, versioned backup checks, and a 90-second guided path through the case.

**Acceptance.** Rehearse collector outage, worker interruption, and clean restore with recorded timings. Verify the expected evidence and unique downstream delivery after recovery. The public demo runs its full walkthrough on a phone and desktop with a separate origin and only the curated synthetic data. Measure the first-view budget and archive the results.

## Phases 47 and 48 · Verification and final defense

### Phase 47 — Verify usability, performance, and recovery · +900 lines

**Build.** Complete product work identified by load, accessibility, keyboard, and interrupted-job checks. Run matched, scripted versions of incident triage, exact-flow identification, policy explanation, and evidence handoff where both interfaces support the task. Use both presentation orders for consenting analyst sessions when available and record completion, time to correct evidence, incorrect selections, and failure reasons.

**Acceptance.** Publish actual latency, throughput, peak memory, accessibility findings, sample sizes, and pass or fail for each release target. Resolve regressions in evidence identity, permissions, and the core keyboard path. Identify workflow differences and report scripted results and human participant counts accurately. Preserve outstanding targets and limits as release evidence.

### Phase 48 — Freeze the engineering release and examiner demo · +600 lines

**Build.** Freeze the build, offline reader, synthetic captures, expected case, trust anchor fingerprint, source inventory, model and evidence manifests, and benchmark receipts. Deliver reproducible manuscript tables and figures, the operator guide, an architecture diagram, and the final presentation. Prepare a consistent 90-second demonstration with an offline path using installed dependencies.

**Acceptance.** From a fresh extraction, an examiner can reconstruct the incident, verify a redacted export with the trusted key, reproduce the reported exhibits, and run the documented benchmark. Record the environment, measured application size, and known limits. Link every key claim in the defense to its evidence receipt.

## Checkpoints and account handoff

| Checkpoint | Required outcome |
| --- | --- |
| After Phase 39 | Stable evidence IDs, migration parity, and a measured million-flow ingest and query baseline. |
| After Phase 43 | A designed reconstruction workflow and offline case review work on the pinned incident. |
| After Phase 46 | Paired policy playback joins the featured case. Lab restore and the public walkthrough are reproducible. |
| After Phase 48 | An examiner can reproduce the centerpiece and reported results from the frozen release. |

This roadmap records planned scope. Use the project handoff for the active phase, local changes, and latest verification. At each stopping point, record the baseline, changed files, measured checks, open decisions, and concrete next step. Update the research ledger and manuscript with verified results as phases close. Keep commits and pushes with the designated GitHub-connected Codex account when the user authorizes publishing. [Project handoff](project-handoff.md) · [Research ledger](../research/README.md)
