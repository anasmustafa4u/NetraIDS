import { useEffect, useRef, useState } from "react";
import {
  ArrowDownToLine, ArrowRight, ChevronLeft, ChevronRight, Clock3, Crosshair, GitCompare, Layers, Search,
} from "lucide-react";
import EvidenceArrival from "./EvidenceArrival.jsx";
import { hasPrimaryModel, matchesSignal } from "./detection.mjs";
import { BEHAVIORS, FLOW_SIGNAL_OPTIONS, binaryScore, endpoint, flowLabel, observed } from "./evidence-utils.mjs";
import FlowInspector from "./FlowInspector.jsx";
import useEvidencePage, { analysisPath } from "./useEvidencePage.js";
import "./EvidenceWorkspace.css";

const PAGE_SIZE = 25;
const EVENT_PAGE_SIZE = 5;
const COVERAGE = [
  ["timestamp", "Usable capture timestamps"],
  ["source_ip", "Source addresses"],
  ["destination_ip", "Destination addresses"],
  ["packet_counts", "Both packet counts available"],
  ["behavioral_source", "Source-minute rule evidence"],
  ["behavioral_target", "Target-minute rule evidence"],
];
const MODELS = [
  ["random_forest", "Random Forest"],
  ["isolation_forest", "Isolation Forest"],
  ["binary_classifier", "Binary classifier"],
];

function Metric({ icon: Icon, label, value, detail, onClick, actionLabel = "View these flows" }) {
  return (
    <div className="evidence-metric">
      <span className="evidence-metric-label"><Icon size={16} aria-hidden="true" /> {label}</span>
      <strong>{value}</strong>
      <span className="evidence-metric-detail">{detail}</span>
      {onClick && (
        <button className="inspect-flow-btn" data-cursor="inspect" type="button" onClick={onClick}>
          {actionLabel} <ArrowRight size={14} aria-hidden="true" />
        </button>
      )}
    </div>
  );
}

function AnalysisSummary({ results, summary, fullCapture, onComparison, onExport }) {
  const total = results.total_flows;
  const coverage = summary?.coverage;
  const comparable = summary?.agreement_rows;
  const disagreement = summary?.disagreement_count;
  const agreement = comparable > 0 && disagreement != null ? comparable - disagreement : null;
  const timestamp = coverage?.timestamp;
  const provenance = summary?.provenance;
  const artifactModels = provenance?.models;
  const binaryThreshold = provenance?.thresholds?.binary_classifier;

  return (
    <section className="evidence-brief forensics-card" aria-labelledby="evidence-capture-title">
      <div className="evidence-brief-heading">
        <div>
          <p className="evidence-eyebrow">{fullCapture ? "Full capture evidence" : "Stored flow preview"}</p>
          <h2 id="evidence-capture-title">{results.filename}</h2>
        </div>
        {results.download_url && (
          <button className="export-csv-btn" type="button" onClick={onExport}>
            <ArrowDownToLine size={15} aria-hidden="true" /> Download full CSV
          </button>
        )}
      </div>
      <div className="evidence-metrics">
        <Metric icon={Layers} label="Analyzed flows" value={total.toLocaleString()}
          detail={fullCapture ? "Search across the capture below" : `${(results.results?.length ?? 0).toLocaleString()} available in this preview`} />
        <Metric icon={GitCompare} label="Model disagreement"
          value={agreement != null ? disagreement.toLocaleString() : "Unavailable"}
          detail={agreement != null
            ? `Of ${comparable.toLocaleString()} flows comparable between Random Forest and the binary classifier`
            : "Comparison requires a class prediction and a binary decision"}
          onClick={disagreement > 0 && fullCapture ? () => onComparison("disagreement") : undefined}
          actionLabel="View disagreements" />
        <Metric icon={GitCompare} label="Model agreement"
          value={agreement == null ? "Unavailable" : agreement.toLocaleString()}
          detail={agreement == null
            ? "Comparison requires a class prediction and a binary decision"
            : "Both classifiers reached the same attack or benign decision"}
          onClick={agreement > 0 && fullCapture ? () => onComparison("agreement") : undefined}
          actionLabel="View agreements" />
        <Metric icon={Clock3} label="Timestamp coverage"
          value={timestamp == null ? "Unavailable" : `${timestamp.toLocaleString()} / ${total.toLocaleString()}`}
          detail="Flows with a usable capture timestamp" />
      </div>
      {summary && (
        <details className="evidence-coverage">
          <summary>Data coverage and model provenance</summary>
          <div className="evidence-coverage-body">
            <div>
              <h3>Available flow data</h3>
              <dl className="evidence-coverage-list">
                {COVERAGE.map(([field, label]) => {
                  const count = coverage?.[field];
                  return (
                    <div key={field}>
                      <dt>{label}</dt>
                      <dd>{count == null ? "Unavailable" : `${count.toLocaleString()} of ${total.toLocaleString()}`}</dd>
                      {count != null && (
                        <progress value={count} max={Math.max(1, total)} aria-label={label} />
                      )}
                    </div>
                  );
                })}
              </dl>
              <p>Missing endpoints, timestamps, or packet counts can limit which behavioral rules can be checked.</p>
            </div>
            <div>
              <h3>Models used for this analysis</h3>
              <dl className="evidence-provenance-list">
                {MODELS.map(([field, label]) => (
                  <div key={field}><dt>{label}</dt><dd>{artifactModels?.[field] ?? "Unavailable"}</dd></div>
                ))}
                {Number.isFinite(binaryThreshold) && (
                  <div><dt>Binary alert threshold</dt><dd>{(binaryThreshold * 100).toFixed(1)}%</dd></div>
                )}
                {provenance?.feature_count != null && (
                  <div><dt>Random Forest input features</dt><dd>{provenance.feature_count.toLocaleString()}</dd></div>
                )}
              </dl>
              {coverage?.imputed_rows != null && (
                <p>
                  Random Forest preprocessing filled {(coverage.imputed_feature_cells ?? 0).toLocaleString()} feature values across{" "}
                  {coverage.imputed_rows.toLocaleString()} flows.
                </p>
              )}
            </div>
          </div>
        </details>
      )}
    </section>
  );
}

export function PageControls({ label, noun, page, pageSize, total, onChange, keepControls = false, hideEmpty = false }) {
  const start = page * pageSize;
  const count = Math.ceil(total / pageSize);
  const [hasPages, setHasPages] = useState(count > 1);
  if (keepControls && count > 1 && !hasPages) setHasPages(true);
  const previousDisabled = total == null || page === 0;
  const nextDisabled = total == null || page + 1 >= count;
  const showControls = count > 1 || (keepControls && hasPages);
  const buttonState = (disabled) => keepControls
    ? { "aria-disabled": disabled, tabIndex: disabled ? -1 : undefined }
    : { disabled };
  return (
    <div className="preview-pagination evidence-pagination" hidden={hideEmpty && !total && !showControls}>
      <p role="status">{total == null || (hideEmpty && total === 0) ? "" : total > 0
        ? `${(start + 1).toLocaleString()}–${Math.min(start + pageSize, total).toLocaleString()} of ${total.toLocaleString()} ${noun}`
        : `0 ${noun}`}</p>
      {showControls && (
        <div className="preview-pagination-controls">
          <button className="theme-toggle-btn" type="button" aria-label={`Previous ${label} page`} {...buttonState(previousDisabled)}
            onClick={() => { if (!previousDisabled) onChange(page - 1); }}><ChevronLeft size={16} aria-hidden="true" /></button>
          <button className="theme-toggle-btn" type="button" aria-label={`Next ${label} page`} {...buttonState(nextDisabled)}
            onClick={() => { if (!nextDisabled) onChange(page + 1); }}><ChevronRight size={16} aria-hidden="true" /></button>
        </div>
      )}
    </div>
  );
}

export function RequestState({ request, label }) {
  if (request.loading) return <p className="evidence-message" role="status">Loading {label}…</p>;
  if (!request.error) return null;
  return (
    <div className="evidence-message" role="alert">
      <p>{request.error}</p>
      <button type="button" className="inspect-flow-btn" onClick={request.retry}>Try again</button>
    </div>
  );
}

function eventName(event) {
  if (event.kind === "target") return "Target flood";
  return event.high_rate_multiport_rule ? "Multiport activity" : "Source burst";
}

function eventEvidence(event) {
  if (event.kind === "target" && Number.isFinite(event.unanswered)) {
    const details = [`${event.unanswered.toLocaleString()} flows with no recorded reply met the packet-size rule`];
    if (Number.isFinite(event.known_packet_count_flows)) {
      details.push(`${event.known_packet_count_flows.toLocaleString()} of ${event.flow_count.toLocaleString()} flows had both packet counts`);
    }
    return details.join(" · ");
  }
  return Array.isArray(event.reasons) ? event.reasons.join(" · ") : null;
}

function EventTimeline({ apiBase, getAuthHeaders, results, fullCapture, selectedEvent, onSelect }) {
  const [page, setPage] = useState(0);
  const request = useEvidencePage(fullCapture ? analysisPath(apiBase, results, "events", {
    limit: EVENT_PAGE_SIZE,
    offset: page * EVENT_PAGE_SIZE,
  }) : null, getAuthHeaders);
  const events = request.data?.events ?? [];
  const coverage = results.evidence_summary?.coverage;
  const total = request.data?.total ?? 0;

  return (
    <section className="evidence-timeline forensics-card" aria-labelledby="event-timeline-title">
      <div className="evidence-panel-heading">
        <h2 id="event-timeline-title"><Clock3 size={20} aria-hidden="true" /> Behavioral timeline</h2>
        <p>Events are grouped by minute in UTC. Open an event to see the flows in that window.</p>
      </div>
      {fullCapture && <RequestState request={request} label="behavioral events" />}
      {events.length > 0 && (
        <ol className="evidence-event-list">
          {events.map((event) => {
            const reason = eventEvidence(event);
            return (
              <li key={event.event_id} className="evidence-event">
                <div className="evidence-event-time">
                  <span>{observed(event.window_start)}</span>
                  <span>{eventName(event)}</span>
                </div>
                <div className="evidence-event-subject">
                  <code>{observed(event.kind === "target" ? event.destination_ip : event.source_ip)}</code>
                  <span>{(event.flow_count ?? 0).toLocaleString()} flows in this event</span>
                </div>
                <button className="inspect-flow-btn" type="button" data-cursor="inspect"
                  aria-pressed={selectedEvent?.event_id === event.event_id} onClick={() => onSelect(event)}>
                  Show flows <ArrowRight size={14} aria-hidden="true" />
                </button>
                {reason && <p className="evidence-event-reason">{reason}</p>}
              </li>
            );
          })}
        </ol>
      )}
      {!fullCapture && <p className="evidence-message">Run this capture again to build a behavioral timeline.</p>}
      {fullCapture && request.data && total === 0 && (
        <p className="evidence-message">{coverage?.behavioral_source === 0 && coverage?.behavioral_target === 0
          ? "This capture had no usable data for source or target behavioral checks."
          : "No behavioral events were returned for this capture."}</p>
      )}
      {fullCapture && (
        <PageControls label="timeline" noun="behavioral events" page={page} pageSize={EVENT_PAGE_SIZE}
          total={request.data?.total ?? null} onChange={setPage} keepControls hideEmpty />
      )}
    </section>
  );
}

export function FlowTable({ rows, start, fullCapture, onInspect, inspectedFlow, ready = true,
  trackedFlowNumber, focusTrackedFlow = false,
  showPrimary = rows.some((row) => typeof row.is_primary_model_alert === "boolean"), comparisonPair, observationOnly }) {
  const trackedButton = useRef(null);
  const focusedFlow = useRef(null);
  const linkedRowReady = focusTrackedFlow && ready && rows.some((row) => row.flow_number === trackedFlowNumber);
  useEffect(() => {
    const button = trackedButton.current;
    if (!linkedRowReady || !button || focusedFlow.current === trackedFlowNumber) return;
    focusedFlow.current = trackedFlowNumber;
    button.scrollIntoView({ block: "nearest", inline: "nearest", behavior: "instant" });
    button.focus({ preventScroll: true });
  }, [linkedRowReady, trackedFlowNumber]);
  return (
    <div className="data-table-wrap" role="region"
      aria-label={comparisonPair ? "Flows in the selected decision category" : fullCapture ? "Flow matches" : "Flow preview"} tabIndex={0}>
      <table className="forensics-table evidence-flow-table">
        <thead>
          <tr>
            <th scope="col">Flow</th>
            <th scope="col">Source and destination</th>
            {observationOnly ? <>
              <th scope="col">Sensor</th>
              <th scope="col">Available at (UTC)</th>
            </> : comparisonPair ? <>
              <th scope="col">{comparisonPair.active}</th>
              <th scope="col">{comparisonPair.challenger}</th>
              <th scope="col">Ground truth</th>
            </> : <>
              {showPrimary && <th scope="col">Primary detector</th>}
              <th scope="col">Random Forest</th>
              <th scope="col">Binary score</th>
              <th scope="col">Other signals</th>
            </>}
            <th scope="col">Evidence</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row, index) => {
            const score = binaryScore(row);
            const primary = row.is_primary_model_alert;
            const behaviors = BEHAVIORS.filter(([flag]) => row[flag]).map(([, label]) => label);
            const flowName = flowLabel(row);
            const inspected = inspectedFlow === row || (row.flow_number != null && row.flow_number === inspectedFlow?.flow_number);
            const tracked = trackedFlowNumber != null && row.flow_number === trackedFlowNumber;
            return (
              <tr key={row.flow_number ?? `${row.flow_identifier ?? "flow"}-${start + index}`} data-inspected={inspected || undefined}
                data-flow-number={row.flow_number} data-tracked={tracked || undefined}>
                <td>
                  <strong>{flowName}</strong>
                  <span className="evidence-table-meta">{observed(row.timestamp)}</span>
                </td>
                <td>
                  <code>{endpoint(row.source_ip, row.source_port)}</code>
                  <span className="evidence-table-meta">To {endpoint(row.destination_ip, row.destination_port)}</span>
                </td>
                {observationOnly ? <>
                  <td>{row.source_id}</td>
                  <td><time dateTime={row.availability_time}>{row.availability_time}</time>
                    {row.late && <span className="evidence-table-meta">Late observation</span>}</td>
                </> : comparisonPair ? <>
                  <td><AlertDecision alert={row.active_alert} /></td>
                  <td><AlertDecision alert={row.challenger_alert} /></td>
                  <td>{row.actual_class_for_evaluation ?? "Unlabeled"}</td>
                </> : <>
                  {showPrimary && <td><AlertDecision alert={primary} /></td>}
                  <td>
                    {row.predicted_class || row.predicted_label
                      ? <span className={`status-badge ${matchesSignal(row, "known") ? "danger" : "ok"}`}>{row.predicted_class ?? row.predicted_label}</span>
                      : "Unavailable"}
                    {row.model_disagreement != null && (
                      <span className={row.model_disagreement ? "evidence-disagreement" : "evidence-table-meta"}>
                        {row.model_disagreement ? "Classifiers disagree" : "Classifiers agree"}
                      </span>
                    )}
                  </td>
                  <td>{score == null ? "Unavailable" : `${(score * 100).toFixed(1)}%${matchesSignal(row, "binary") ? " · Flagged" : ""}`}</td>
                  <td>{[...(row.is_anomaly ? ["Anomaly"] : []), ...behaviors].join(", ") || "No flag"}</td>
                </>}
                <td>
                  <button type="button" className="inspect-flow-btn" data-cursor="inspect" ref={tracked ? trackedButton : undefined}
                    aria-label={`Inspect ${flowName}`} aria-haspopup="dialog" onClick={() => onInspect(row)}>Inspect</button>
                </td>
              </tr>
            );
          })}
          {ready && rows.length === 0 && <tr><td colSpan={observationOnly ? 5 : !comparisonPair && showPrimary ? 7 : 6}>No flows match these filters.</td></tr>}
        </tbody>
      </table>
    </div>
  );
}

function AlertDecision({ alert }) {
  return <span className={`status-badge ${alert === true ? "warn" : alert === false ? "ok" : ""}`}>
    {alert === true ? "Alert" : alert === false ? "No alert" : "Unscored"}
  </span>;
}

function CaptureEvidence({ results, initialSignal, apiBase, getAuthHeaders, onExport, trackedFlowNumber, onTraceFlow }) {
  const fullCapture = Boolean(results.evidence_summary && results.analysis_id);
  const showPrimary = hasPrimaryModel(results);
  const signals = FLOW_SIGNAL_OPTIONS.filter(([value]) => value !== "primary" || showPrimary);
  const [signal, setSignal] = useState(() => signals.some(([value]) => value === initialSignal) ? initialSignal : "all");
  const [queryInput, setQueryInput] = useState("");
  const [query, setQuery] = useState("");
  const [{ page, cursor }, setPaging] = useState({ page: 0, cursor: null });
  const [selectedFlow, setSelectedFlow] = useState(null);
  const [selectedEvent, setSelectedEvent] = useState(null);
  const [linkedOnly, setLinkedOnly] = useState(trackedFlowNumber != null && initialSignal === "all");
  const tableTitle = useRef(null);
  const start = page * PAGE_SIZE;

  const flowUrl = fullCapture ? analysisPath(apiBase, results, "flows", linkedOnly ? {
    flow_number: trackedFlowNumber,
    limit: 1,
  } : {
    limit: PAGE_SIZE,
    ...(page === 0 || cursor ? { paging: "cursor", ...(cursor && { cursor }) } : { offset: start }),
    signal,
    ...(query && { q: query }),
    ...(selectedEvent && { event_id: selectedEvent.event_id }),
  }) : null;
  const request = useEvidencePage(flowUrl, getAuthHeaders);
  const previewMatches = fullCapture ? [] : (results.results ?? []).filter((flow) =>
    matchesSignal(flow, signal) &&
    (!query || Object.values(flow).some((value) => String(value ?? "").toLowerCase().includes(query.toLowerCase()))));
  const total = fullCapture ? (request.data?.total ?? null) : previewMatches.length;
  const rows = fullCapture ? (request.data?.rows ?? []) : previewMatches.slice(start, start + PAGE_SIZE);
  const flowReady = !fullCapture || Boolean(request.data);
  const arrival = fullCapture ? (flowReady ? flowUrl : null) : JSON.stringify([signal, query, page]);

  function resetPage() {
    setPaging({ page: 0, cursor: null });
  }

  function changePage(next) {
    const continuation = next > page ? request.data?.next_cursor : request.data?.previous_cursor;
    setPaging({ page: next, cursor: next === 0 ? null : continuation });
  }

  function filterToEvent(event) {
    setLinkedOnly(false);
    setSelectedEvent(event);
    setSignal("all");
    setQuery("");
    setQueryInput("");
    resetPage();
    tableTitle.current.focus();
  }

  function filterToComparison(comparison) {
    setLinkedOnly(false);
    setSelectedEvent(null);
    setSignal(comparison);
    setQuery("");
    setQueryInput("");
    resetPage();
    tableTitle.current.focus();
  }

  return (
    <div className="evidence-workspace panel-enter">
      <AnalysisSummary results={results} summary={results.evidence_summary} fullCapture={fullCapture}
        onComparison={filterToComparison} onExport={onExport} />
      <EventTimeline apiBase={apiBase} getAuthHeaders={getAuthHeaders} results={results} fullCapture={fullCapture}
        selectedEvent={selectedEvent} onSelect={filterToEvent} />
      <section className="forensics-card evidence-flow-section analyst-evidence-surface" aria-labelledby="flow-results-title">
        <EvidenceArrival identity={arrival} />
        <div className="evidence-panel-heading">
          <h2 id="flow-results-title" tabIndex={-1} ref={tableTitle}><Crosshair size={20} aria-hidden="true" /> Investigate flows</h2>
          {!fullCapture && <p>Search is limited to the stored preview. Run the capture again to search all flows.</p>}
        </div>
        <form className="table-filter-bar evidence-search" onSubmit={(event) => {
          event.preventDefault();
          setLinkedOnly(false);
          resetPage();
          setQuery(queryInput.trim());
        }}>
          <label>
            Search {fullCapture ? "all capture flows" : "the flow preview"}
            <input className="forensics-search-input" type="search" maxLength={120} value={queryInput}
              placeholder="IP, port, timestamp, or class" onChange={(event) => setQueryInput(event.target.value)} />
          </label>
          <label>
            Detector signal
            <select className="forensics-filter-select" value={signal} onChange={(event) => {
              setLinkedOnly(false);
              setSignal(event.target.value);
              resetPage();
            }}>
              {signals.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
            </select>
          </label>
          <button className="export-csv-btn" type="submit"><Search size={16} aria-hidden="true" /> Search</button>
          {query && (
            <button className="inspect-flow-btn" type="button" onClick={() => {
              setQueryInput("");
              setQuery("");
              resetPage();
            }}>Clear search</button>
          )}
        </form>
        {selectedEvent && (
          <div className="evidence-active-filter">
            <span>Selected event · {eventName(selectedEvent)} at {observed(selectedEvent.window_start)}</span>
            <button className="inspect-flow-btn" type="button" onClick={() => {
              setSelectedEvent(null);
              resetPage();
            }}>Clear event</button>
          </div>
        )}
        {linkedOnly && (
          <div className="evidence-active-filter">
            <span>Linked flow · {trackedFlowNumber.toLocaleString()}</span>
            <button className="inspect-flow-btn" type="button" onClick={() => {
              setLinkedOnly(false);
              setSignal("all");
              tableTitle.current?.focus();
            }}>Browse all flows</button>
          </div>
        )}
        {fullCapture && <RequestState request={request} label="flow evidence" />}
        <div aria-busy={fullCapture && request.loading} data-evidence-ready={flowReady}>
          <FlowTable rows={rows} start={start} fullCapture={fullCapture} onInspect={setSelectedFlow} showPrimary={showPrimary}
            observationOnly={Boolean(results.revision)}
            inspectedFlow={selectedFlow} ready={flowReady} trackedFlowNumber={trackedFlowNumber} focusTrackedFlow={linkedOnly} />
          <PageControls label={fullCapture ? "flows" : "preview"} noun={fullCapture ? "matching flows" : "matching preview flows"}
            page={page} pageSize={PAGE_SIZE} total={total} onChange={changePage} keepControls />
        </div>
      </section>
      {selectedFlow && <FlowInspector flow={selectedFlow} provenance={results.evidence_summary?.provenance} showPrimary={showPrimary}
        onClose={() => setSelectedFlow(null)}
        onTrace={onTraceFlow && selectedFlow.flow_number != null ? () => onTraceFlow(selectedFlow) : undefined} />}
    </div>
  );
}

export default function FlowEvidence({ results, initialSignal, apiBase = "", getAuthHeaders, onExport, onChooseCapture,
  trackedFlowNumber, onTraceFlow }) {
  if (results) {
    return <CaptureEvidence key={`${results.analysis_id}-${initialSignal}`} results={results}
      initialSignal={initialSignal} apiBase={apiBase} getAuthHeaders={getAuthHeaders} onExport={onExport}
      trackedFlowNumber={trackedFlowNumber} onTraceFlow={onTraceFlow} />;
  }

  return (
    <section className="forensics-card evidence-empty">
      <h2 className="chart-card-title">No capture analyzed yet</h2>
      <p className="chart-card-subtitle">Analyze a capture to browse flow evidence.</p>
      <button className="export-csv-btn" type="button" data-cursor="scan" onClick={onChooseCapture}>Go to captures</button>
    </section>
  );
}
