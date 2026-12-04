import { useEffect, useRef, useState } from "react";
import { ArrowRight, ClipboardList, Clock3, Layers, Network } from "lucide-react";
import EvidenceArrival from "./EvidenceArrival.jsx";
import { FlowTable, PageControls, RequestState } from "./FlowEvidence.jsx";
import FlowInspector from "./FlowInspector.jsx";
import TopologyWorkspace from "./TopologyWorkspace.jsx";
import { hasPrimaryModel } from "./detection.mjs";
import { flowLabel } from "./evidence-utils.mjs";
import useEvidencePage, { analysisPath } from "./useEvidencePage.js";
import "./IncidentWorkspace.css";

const INCIDENT_PAGE_SIZE = 10;
const FLOW_PAGE_SIZE = 20;
const REVIEW_PAGE_SIZE = 5;
const MAX_NOTE_LENGTH = 1000;
const UTC_FORMAT = new Intl.DateTimeFormat(undefined, {
  year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit",
  second: "2-digit", hourCycle: "h23", timeZone: "UTC",
});
const REVIEW_OPTIONS = [
  ["confirmed", "Confirmed"],
  ["false_positive", "False positive"],
  ["needs_review", "Needs review"],
];
const STATUS_LABELS = { unreviewed: "Unreviewed", ...Object.fromEntries(REVIEW_OPTIONS) };
const SIGNAL_LABELS = {
  primary: "Primary detector",
  known: "Known attack class",
  binary: "Binary attack signal",
  anomaly: "Statistical anomaly",
  source: "Source burst",
  multiport: "Multiport activity",
  target: "Target flood",
};

function UtcTime({ value }) {
  if (!value || !Number.isFinite(Date.parse(value))) return <span>Time unavailable</span>;
  return <time dateTime={value}>{UTC_FORMAT.format(new Date(value))} UTC</time>;
}

function ReviewStatus({ status = "unreviewed" }) {
  return <span className="incident-status" data-disposition={status}>{STATUS_LABELS[status] ?? STATUS_LABELS.unreviewed}</span>;
}

function IncidentList({ request, selectedId, onSelect, page, onPageChange }) {
  const incidents = request.data?.incidents ?? [];
  return (
    <section className="forensics-card incident-list" aria-labelledby="incident-list-title">
      <div className="incident-section-heading">
        <h2 id="incident-list-title">Review queue</h2>
        {request.data && <span>{request.data.total.toLocaleString()} incidents</span>}
      </div>
      <RequestState request={request} label="incidents" />
      {request.data && incidents.length === 0 && <p className="evidence-message">No incidents were found in this capture.</p>}
      {incidents.length > 0 && (
        <>
          <ol className="incident-items">
            {incidents.map((incident) => (
              <li key={incident.incident_id}>
                <button type="button" className="incident-item" data-cursor="inspect"
                  aria-pressed={selectedId === incident.incident_id} aria-controls="incident-detail"
                  onClick={() => onSelect(incident.incident_id)}>
                  <span className="incident-item-heading"><strong>{incident.title}</strong><ArrowRight size={15} aria-hidden="true" /></span>
                  <span className="incident-item-time"><UtcTime value={incident.first_seen} /></span>
                  <span className="incident-item-caption">
                    <span>{incident.flow_count.toLocaleString()} {incident.flow_count === 1 ? "flow" : "flows"}</span>
                    <ReviewStatus status={incident.review_status} />
                  </span>
                </button>
              </li>
            ))}
          </ol>
        </>
      )}
      <PageControls label="incident" noun="incidents" page={page} pageSize={INCIDENT_PAGE_SIZE}
        total={request.data?.total ?? null} onChange={onPageChange} keepControls hideEmpty />
    </section>
  );
}

function RelatedEvents({ events, links, proof, proofNumber, trackedFlowNumber, onInspectSharedFlow }) {
  if (!events?.length) return null;
  return (
    <section className="incident-related-events" aria-labelledby="incident-events-title">
      <h3 id="incident-events-title">Behavioral events</h3>
      <ul>
        {events.map((event) => (
          <li key={event.event_id}>
            <details>
              <summary>
                <strong>{event.classification ?? (event.kind === "target" ? "Target window" : "Source window")}</strong>
                <span><code>{event.event_id}</code> · <code>{event.source_ip ?? event.destination_ip}</code> · <UtcTime value={event.window_start} /></span>
              </summary>
              <p>{event.flow_count.toLocaleString()} related {event.flow_count === 1 ? "flow" : "flows"}</p>
              {event.reasons?.length > 0 && <ul>{event.reasons.map((reason, index) => <li key={index}>{reason}</li>)}</ul>}
              {Number.isFinite(event.unanswered_share) && <p>{(event.unanswered_share * 100).toFixed(1)}% unanswered flows</p>}
            </details>
          </li>
        ))}
      </ul>
      {links?.length > 0 && (
        <div className="incident-event-links">
          <h4>Shared flow evidence</h4>
          <ul>
            {links.map((link) => (
              <li key={`${link.source_event_id}-${link.target_event_id}`}>
                <span><code>{link.source_event_id}</code> and <code>{link.target_event_id}</code> share {link.shared_flow_count.toLocaleString()} {link.shared_flow_count === 1 ? "flow" : "flows"}.</span>
                <button type="button" className="inspect-flow-btn" data-cursor="inspect"
                  data-proof-flow-number={link.example_flow_number}
                  data-tracked-proof={trackedFlowNumber === link.example_flow_number || undefined}
                  aria-pressed={proofNumber === link.example_flow_number}
                  onClick={() => onInspectSharedFlow(link.example_flow_number)}>Inspect shared flow {link.example_flow_number.toLocaleString()}</button>
              </li>
            ))}
          </ul>
          {proofNumber != null && <RequestState request={proof} label="shared flow" />}
          {proof.data?.rows.length === 0 && <p className="evidence-message">The shared flow is unavailable.</p>}
        </div>
      )}
    </section>
  );
}

function ReviewForm({ url, getAuthHeaders, draft, onDraftChange, onSaved }) {
  const { disposition, note, submissionId } = draft;
  const [feedback, setFeedback] = useState(null);
  const [activeSave, setActiveSave] = useState(null);
  const inFlight = useRef(null);
  const saving = activeSave?.url === url;
  const currentFeedback = feedback?.url === url ? feedback : null;

  useEffect(() => () => {
    const request = inFlight.current;
    if (request?.url === url) request.controller.abort();
  }, [url]);

  function edit(nextDisposition, nextNote) {
    onDraftChange({
      disposition: nextDisposition,
      note: nextNote,
      submissionId: nextDisposition === disposition && nextNote.trim() === note.trim() ? submissionId : undefined,
    });
  }

  async function submit(event) {
    event.preventDefault();
    if (!disposition || inFlight.current?.url === url) return;
    inFlight.current?.controller.abort();
    const controller = new AbortController();
    const operation = { url, controller };
    inFlight.current = operation;
    setActiveSave(operation);
    setFeedback(null);
    try {
      const id = submissionId ?? crypto.randomUUID();
      if (!submissionId) onDraftChange({ disposition, note, submissionId: id });
      const response = await fetch(url, {
        method: "POST",
        headers: { ...getAuthHeaders(), "Content-Type": "application/json" },
        body: JSON.stringify({ disposition, note: note.trim(), submission_id: id }),
        signal: AbortSignal.any([controller.signal, AbortSignal.timeout(15000)]),
      });
      const data = await response.json().catch(() => null);
      if (!response.ok) {
        if (response.status === 409 && !controller.signal.aborted) onDraftChange({ disposition, note });
        throw new Error(typeof data?.detail === "string" ? data.detail : "The review could not be saved. Try again.");
      }
      if (data?.submission_id !== id) throw new Error("The service returned an unreadable review. Try again.");
      if (controller.signal.aborted) return;
      onDraftChange({ disposition: "", note: "" });
      setFeedback({ url, message: "Review saved." });
      onSaved();
    } catch (error) {
      if (!controller.signal.aborted) {
        setFeedback({
          url,
          error: true,
          message: error.name === "TimeoutError" || error instanceof TypeError
            ? "The review service did not respond. Try again." : error.message,
        });
      }
    } finally {
      if (inFlight.current === operation) inFlight.current = null;
      setActiveSave((current) => current === operation ? null : current);
    }
  }

  return (
    <form className="incident-review-form" onSubmit={submit}>
      <label>Review outcome
        <select className="forensics-filter-select" required disabled={saving} value={disposition} onChange={(event) => edit(event.target.value, note)}>
          <option value="" disabled>Choose an outcome</option>
          {REVIEW_OPTIONS.map(([value, label]) => <option key={value} value={value}>{label}</option>)}
        </select>
      </label>
      <label>Review note <span className="incident-muted">(optional)</span>
        <textarea maxLength={MAX_NOTE_LENGTH} rows={3} disabled={saving} value={note} onChange={(event) => edit(disposition, event.target.value)} />
      </label>
      <div className="incident-review-actions">
        <button type="submit" className="export-csv-btn" disabled={!disposition || saving}>{saving ? "Saving review…" : "Save review"}</button>
        <span className="incident-muted">{note.length.toLocaleString()} / {MAX_NOTE_LENGTH.toLocaleString()}</span>
      </div>
      {currentFeedback && <p className="evidence-message" role={currentFeedback.error ? "alert" : "status"}>{currentFeedback.message}</p>}
    </form>
  );
}

function ReviewHistory({ incident, page, onPageChange }) {
  const reviews = incident?.reviews;
  const total = incident?.review_total ?? null;
  return (
    <div className="incident-history">
      {reviews && <h4>Review history</h4>}
      {reviews?.length === 0 && <p className="incident-muted">No reviews recorded yet.</p>}
      {reviews?.length > 0 && (
        <ol>
          {reviews.map((review) => (
            <li key={review.sequence ?? review.submission_id}>
              <div><ReviewStatus status={review.disposition} /><UtcTime value={review.created_at} /></div>
              {review.note && <p>{review.note}</p>}
            </li>
          ))}
        </ol>
      )}
      <PageControls label="review" noun="reviews" page={page} pageSize={REVIEW_PAGE_SIZE}
        total={total != null && total <= REVIEW_PAGE_SIZE ? 0 : total} onChange={onPageChange} keepControls hideEmpty />
    </div>
  );
}

function incidentView(incidentId, investigation) {
  const restored = investigation?.incidentId === incidentId ? investigation : null;
  return {
    incidentId, flowPage: restored?.flowPage ?? 0, reviewPage: 0,
    selectedFlow: null, proofNumber: null,
    focusTrackedFlow: restored?.flowNumber != null,
  };
}

function IncidentDetail({ summary, results, apiBase, getAuthHeaders, draft, onDraftChange, onReviewSaved,
  detailPanel, investigation, incidentPage, onTraceFlow }) {
  const incidentId = summary.incident_id;
  const [savedView, setView] = useState(() => incidentView(incidentId, investigation));
  const [previousDetail, setPreviousDetail] = useState(null);
  const [topologySignal, setTopologySignal] = useState("all");
  const focusedFallback = useRef(null);
  const view = savedView.incidentId === incidentId ? savedView : incidentView(incidentId);
  if (view !== savedView) {
    setView(view);
    setPreviousDetail(null);
  }
  const { flowPage, reviewPage, selectedFlow, proofNumber } = view;
  const resource = `incidents/${encodeURIComponent(incidentId)}`;
  const detail = useEvidencePage(analysisPath(apiBase, results, resource, {
    review_limit: REVIEW_PAGE_SIZE,
    review_offset: reviewPage * REVIEW_PAGE_SIZE,
  }), getAuthHeaders, true);
  const flows = useEvidencePage(analysisPath(apiBase, results, `${resource}/flows`, {
    limit: FLOW_PAGE_SIZE,
    offset: flowPage * FLOW_PAGE_SIZE,
  }), getAuthHeaders);
  const proof = useEvidencePage(proofNumber == null ? null : analysisPath(apiBase, results, `${resource}/flows`, {
    flow_number: proofNumber, limit: 1,
  }), getAuthHeaders);
  const currentDetail = detail.data?.incident_id === incidentId ? detail.data : null;
  if (currentDetail && currentDetail !== previousDetail) setPreviousDetail(currentDetail);
  const loadedDetail = currentDetail ?? (previousDetail?.incident_id === incidentId ? previousDetail : null);
  const incident = loadedDetail ?? summary;
  const inspectedFlow = selectedFlow ?? proof.data?.rows[0];
  const trackedFlowNumber = investigation?.incidentId === incidentId ? investigation.flowNumber : null;
  const focusTrackedFlow = view.focusTrackedFlow && trackedFlowNumber != null;
  const firstFlow = flows.data?.rows[0];
  const canReview = Boolean(results.job_id && getAuthHeaders?.().Authorization);
  const signalCounts = Object.entries(incident.signals ?? {}).filter(([, value]) => value > 0);
  const showPrimary = hasPrimaryModel(results);

  useEffect(() => {
    if (!focusTrackedFlow || focusedFallback.current === trackedFlowNumber || flows.loading || detail.loading ||
      flows.data?.rows.some((row) => row.flow_number === trackedFlowNumber)) return;
    const panel = detailPanel.current;
    if (!panel) return;
    const proofButton = panel.querySelector('[data-proof-flow-number="' + trackedFlowNumber + '"]');
    (proofButton ?? panel).focus();
    focusedFallback.current = trackedFlowNumber;
  }, [focusTrackedFlow, trackedFlowNumber, flows.data, flows.loading, detail.loading, detailPanel]);

  function updateView(change) {
    setView((current) => current.incidentId === incidentId ? { ...current, ...change } : current);
  }

  function traceFlow(flow) {
    onTraceFlow(flow, { incidentId, incidentPage, flowPage });
  }

  return (
    <section id="incident-detail" ref={detailPanel} tabIndex={-1} className="forensics-card incident-detail analyst-evidence-surface"
      aria-labelledby="incident-detail-title" data-incident-id={incidentId}>
      <EvidenceArrival identity={loadedDetail ? incidentId : null} />
      <header className="incident-section-heading">
        <div><p className="evidence-eyebrow">{incident.incident_id}</p><h2 id="incident-detail-title">{incident.title}</h2></div>
        <ReviewStatus status={incident.review_status} />
      </header>
      <dl className="incident-facts">
        <div><dt>First observed</dt><dd><UtcTime value={incident.first_seen} /></dd></div>
        <div><dt>Last observed</dt><dd><UtcTime value={incident.last_seen} /></dd></div>
        {incident.source_ip && <div><dt>Source</dt><dd><code>{incident.source_ip}</code></dd></div>}
        {incident.destination_ip && <div><dt>Destination</dt><dd><code>{incident.destination_ip}</code></dd></div>}
      </dl>
      <section className="incident-reasons" aria-labelledby="incident-reasons-title">
        <h3 id="incident-reasons-title"><Network size={17} aria-hidden="true" /> Why these flows were grouped</h3>
        <ul>{(incident.reasons ?? []).map((reason, index) => <li key={index}>{reason}</li>)}</ul>
        {signalCounts.length > 0 && (
          <dl className="incident-signals" aria-label="Flagged flows by signal">
            {signalCounts.map(([key, value]) => <div key={key}><dt>{SIGNAL_LABELS[key] ?? key}</dt><dd>{value.toLocaleString()}</dd></div>)}
          </dl>
        )}
      </section>
      <RelatedEvents events={incident.events} links={incident.event_links} proof={proof} proofNumber={proofNumber}
        trackedFlowNumber={trackedFlowNumber}
        onInspectSharedFlow={(number) => updateView({ proofNumber: number, selectedFlow: null, focusTrackedFlow: false })} />
      <section className="incident-flow-evidence analyst-evidence-surface" aria-labelledby="incident-flows-title">
        <EvidenceArrival identity={flows.data ? `${incidentId}:${flowPage}` : null} />
        <div className="incident-evidence-heading">
          <h3 id="incident-flows-title"><Layers size={17} aria-hidden="true" /> Flow evidence</h3>
          {onTraceFlow && firstFlow?.flow_number != null && (
            <button type="button" className="inspect-flow-btn incident-trace-button" data-cursor="inspect"
              aria-label={"Trace in Replay · " + flowLabel(firstFlow)} onClick={() => traceFlow(firstFlow)}>
              <Clock3 size={15} aria-hidden="true" /> Trace in Replay
              <span className="incident-trace-flow" aria-hidden="true">· {flowLabel(firstFlow)}</span>
            </button>
          )}
        </div>
        <RequestState request={flows} label="incident flows" />
        <div aria-busy={flows.loading} data-evidence-ready={Boolean(flows.data)}>
          <FlowTable rows={flows.data?.rows ?? []} start={flowPage * FLOW_PAGE_SIZE} fullCapture ready={Boolean(flows.data)}
            onInspect={(flow) => updateView({ selectedFlow: flow, proofNumber: null, focusTrackedFlow: false })} showPrimary={showPrimary}
            inspectedFlow={inspectedFlow} trackedFlowNumber={trackedFlowNumber} focusTrackedFlow={focusTrackedFlow} />
          <PageControls label="incident evidence" noun="linked flows" page={flowPage} pageSize={FLOW_PAGE_SIZE}
            total={flows.data?.total ?? null} onChange={(page) => updateView({ flowPage: page, focusTrackedFlow: false })} keepControls />
        </div>
      </section>
      <TopologyWorkspace results={results} apiBase={apiBase} getAuthHeaders={getAuthHeaders} resource={resource}
        scopeLabel={incidentId} signal={topologySignal} onSignalChange={setTopologySignal} />
      <section className="incident-feedback" aria-labelledby="incident-feedback-title">
        <h3 id="incident-feedback-title"><ClipboardList size={17} aria-hidden="true" /> Analyst feedback</h3>
        {canReview ? (
          <ReviewForm url={analysisPath(apiBase, results, `${resource}/feedback`)} getAuthHeaders={getAuthHeaders}
            draft={draft} onDraftChange={onDraftChange}
            onSaved={() => {
              updateView({ reviewPage: 0 });
              detail.retry();
              onReviewSaved();
            }} />
        ) : <p className="incident-muted">Run this capture from Captures to record feedback in a private analysis.</p>}
        <RequestState request={detail} label="review history" />
        <ReviewHistory incident={currentDetail} page={reviewPage} onPageChange={(page) => updateView({ reviewPage: page })} />
      </section>
      {inspectedFlow && <FlowInspector flow={inspectedFlow} provenance={results.evidence_summary?.provenance} showPrimary={showPrimary}
        onTrace={onTraceFlow && inspectedFlow.flow_number != null ? () => traceFlow(inspectedFlow) : undefined}
        onClose={() => updateView({ selectedFlow: null, proofNumber: null })} />}
    </section>
  );
}

function CaptureIncidents({ results, apiBase, getAuthHeaders, initialReview, getReviewDraft, onReviewDraftChange,
  investigation, onTraceFlow }) {
  const [page, setPage] = useState(investigation?.incidentPage ?? initialReview?.page ?? 0);
  const [selection, setSelection] = useState(investigation?.incidentId ?? initialReview?.incidentId ?? null);
  const [previousIncident, setPreviousIncident] = useState(null);
  const [restoring, setRestoring] = useState(Boolean(investigation));
  const detailPanel = useRef(null);
  const summary = results.evidence_summary.incidents;
  const list = useEvidencePage(analysisPath(apiBase, results, "incidents", {
    limit: INCIDENT_PAGE_SIZE,
    offset: page * INCIDENT_PAGE_SIZE,
  }), getAuthHeaders, true);
  const incidents = list.data?.incidents ?? [];
  const current = incidents.find(({ incident_id }) => incident_id === selection) ?? incidents[0];
  if (current && current !== previousIncident) setPreviousIncident(current);
  const selected = list.data ? current : previousIncident;

  function selectIncident(incidentId) {
    setSelection(incidentId);
    setRestoring(false);
    requestAnimationFrame(() => detailPanel.current?.focus());
  }

  return (
    <div className="incident-workspace panel-enter">
      <section className="forensics-card incident-brief" aria-labelledby="incident-capture-title">
        <div><h2 id="incident-capture-title">{results.filename}</h2><p>Correlated incidents and analyst reviews</p></div>
        <dl aria-label="Correlation summary">
          <div><dt>Incidents</dt><dd>{summary.total.toLocaleString()}</dd></div>
          <div><dt>Linked flows</dt><dd>{summary.flow_count.toLocaleString()}</dd></div>
        </dl>
      </section>
      <div className="incident-workspace-body">
        <IncidentList request={list} selectedId={selected?.incident_id} onSelect={selectIncident} page={page}
          onPageChange={(next) => { setPage(next); setSelection(null); setRestoring(false); }} />
        {selected && <IncidentDetail summary={selected} results={results} apiBase={apiBase} detailPanel={detailPanel}
          investigation={restoring ? investigation : null} incidentPage={page} onTraceFlow={onTraceFlow}
          getAuthHeaders={getAuthHeaders} draft={getReviewDraft(selected.incident_id)}
          onDraftChange={(draft) => onReviewDraftChange(selected.incident_id, { ...draft, page })} onReviewSaved={list.retry} />}
      </div>
    </div>
  );
}

export default function IncidentWorkspace({ results, apiBase = "", getAuthHeaders, onChooseCapture, initialReview,
  getReviewDraft, onReviewDraftChange, investigation, onTraceFlow }) {
  if (results?.analysis_id && results.evidence_summary?.incidents) {
    return <CaptureIncidents key={results.analysis_id} results={results} apiBase={apiBase} getAuthHeaders={getAuthHeaders}
      initialReview={initialReview} getReviewDraft={getReviewDraft} onReviewDraftChange={onReviewDraftChange}
      investigation={investigation} onTraceFlow={onTraceFlow} />;
  }
  return (
    <section className="forensics-card evidence-empty">
      <h2 className="chart-card-title">{results ? "Incident evidence unavailable" : "No capture analyzed yet"}</h2>
      <p className="chart-card-subtitle">{results ? "Run the capture again to group flows into incidents." : "Analyze a capture to group related flows and record reviews."}</p>
      <button className="export-csv-btn" type="button" data-cursor="scan" onClick={onChooseCapture}>Go to captures</button>
    </section>
  );
}
