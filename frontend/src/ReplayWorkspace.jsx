import { useEffect, useState } from "react";
import { Activity, Clock3, Layers, Pause, Play, SkipBack, SkipForward } from "lucide-react";
import { hasPrimaryModel } from "./detection.mjs";
import EvidenceArrival from "./EvidenceArrival.jsx";
import { FlowTable, PageControls, RequestState } from "./FlowEvidence.jsx";
import FlowInspector from "./FlowInspector.jsx";
import ReplayComparison from "./ReplayComparison.jsx";
import TopologyWorkspace from "./TopologyWorkspace.jsx";
import useEvidencePage, { analysisPath } from "./useEvidencePage.js";
import "./ReplayWorkspace.css";

const FLOW_PAGE_SIZE = 20;
const FINDING_PAGE_SIZE = 6;
const UTC_FORMAT = new Intl.DateTimeFormat(undefined, {
  year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit",
  hourCycle: "h23", timeZone: "UTC",
});

function utc(value) {
  return value && Number.isFinite(Date.parse(value)) ? `${UTC_FORMAT.format(new Date(value))} UTC` : "Time unavailable";
}

function windowPosition(index, previous = index) {
  const direction = index > previous ? "forward" : index < previous ? "backward" : "selection";
  return { index, direction, flowPage: 0, eventPage: 0, incidentPage: 0 };
}

function ReplayOverview({ buckets, index, direction }) {
  const peak = Math.max(1, ...buckets.map(({ flow_count }) => flow_count));
  const bucketIndex = buckets.findIndex(({ first_index, last_index }) => index >= first_index && index <= last_index);
  const bucket = buckets[bucketIndex];
  const offset = bucket ? (index - bucket.first_index + 0.5) / (bucket.last_index - bucket.first_index + 1) : 0;
  return (
    <div className="replay-overview" data-seek-direction={direction} aria-hidden="true">
      {buckets.map((bucket) => (
        <span className="replay-overview-bar" key={bucket.first_index}
          data-current={index >= bucket.first_index && index <= bucket.last_index}
          title={`${utc(bucket.start)} · ${bucket.flow_count.toLocaleString()} flows · ${bucket.flagged_flow_count.toLocaleString()} flagged`}
          style={{
            "--replay-volume": `${100 * bucket.flow_count / peak}%`,
            "--replay-flagged": `${100 * bucket.flagged_flow_count / peak}%`,
          }}><span /></span>
      ))}
      {bucket && <div className="replay-playhead-track">
        <span className="replay-playhead" style={{ "--replay-position": `${100 * (bucketIndex + offset) / buckets.length}%` }} />
      </div>}
    </div>
  );
}

function ReplayControls({ overview, snapshot, index, direction, speed, playing, onSpeed, onPlay, onSeek, failed }) {
  const end = overview.total_windows - 1;
  const position = `${(index + 1).toLocaleString()} of ${overview.total_windows.toLocaleString()} recorded minutes`;
  return (
    <>
      <div className="replay-toolbar">
        <div className="replay-buttons" role="group" aria-label="Playback controls">
          <button type="button" className="theme-toggle-btn" aria-label="Previous recorded minute" disabled={index === 0}
            onClick={() => onSeek(index - 1)}><SkipBack size={16} aria-hidden="true" /></button>
          <button type="button" className="export-csv-btn replay-play" disabled={end === 0 || failed} onClick={onPlay}>
            {playing ? <Pause size={16} aria-hidden="true" /> : <Play size={16} aria-hidden="true" />}
            {playing ? "Pause" : index === end && end > 0 ? "Replay from start" : "Play"}
          </button>
          <button type="button" className="theme-toggle-btn" aria-label="Next recorded minute" disabled={index === end}
            onClick={() => onSeek(index + 1)}><SkipForward size={16} aria-hidden="true" /></button>
        </div>
        <label className="replay-speed">Playback speed
          <select className="forensics-filter-select" value={speed} onChange={(event) => onSpeed(Number(event.target.value))}>
            <option value={0.5}>0.5×</option>
            <option value={1}>1×</option>
            <option value={2}>2×</option>
            <option value={4}>4×</option>
          </select>
        </label>
      </div>
      <ReplayOverview buckets={overview.overview} index={index} direction={direction} />
      <input className="replay-scrubber" type="range" min={0} max={end} step={1} value={index}
        aria-label="Seek to a recorded UTC minute" aria-valuetext={snapshot ? `${position}, ${utc(snapshot.start)}` : position}
        disabled={end === 0} onChange={(event) => onSeek(Number(event.target.value))} />
      <div className="replay-timeline-range">
        <time dateTime={overview.first_window_start}>{utc(overview.first_window_start)}</time>
        {end > 0 && <time dateTime={overview.last_window_start}>{utc(overview.last_window_start)}</time>}
      </div>
      <p className="replay-timeline-note">{position}. At 1×, each loaded minute plays for one second. Empty minutes are skipped.</p>
      <div className="replay-legend" aria-hidden="true"><span>All flows</span><span>Flagged flows</span></div>
    </>
  );
}

function ReplayFindingList({ type, data, page, onPage }) {
  const isEvent = type === "events";
  const title = isEvent ? "Behavioral events" : "Correlated incidents";
  const noun = isEvent ? "events" : "incidents";
  return (
    <section className="forensics-card replay-findings" aria-labelledby={`replay-${type}-title`}>
      <h3 id={`replay-${type}-title`}><Layers size={17} aria-hidden="true" /> {title}</h3>
      {data?.total > 0 && (
        <ol className="replay-finding-list">
          {data[type].map((finding) => {
            const id = isEvent ? finding.event_id : finding.incident_id;
            const subject = finding.source_ip ?? finding.destination_ip;
            return (
              <li key={id}>
                <strong>{isEvent ? finding.classification ?? "Behavioral activity" : finding.title}</strong>
                <p><code>{id}</code>{subject && <> · <code>{subject}</code></>} · {finding.flow_count.toLocaleString()} flows</p>
                {finding.reasons?.length > 0 && <ul>{finding.reasons.map((reason, i) => <li key={i}>{reason}</li>)}</ul>}
              </li>
            );
          })}
        </ol>
      )}
      {data?.total === 0 && <p className="evidence-message">No {noun} in this minute.</p>}
      <PageControls label={`replay ${noun}`} noun={noun} page={page} pageSize={FINDING_PAGE_SIZE}
        total={data?.total ?? null} onChange={onPage} keepControls hideEmpty />
    </section>
  );
}

function ReplayEvidence({ snapshot, position, provenance, onPage, onPause, loading, showPrimary,
  trackedFlowNumber, focusTrackedFlow, children }) {
  const [selection, setSelection] = useState(null);
  if (selection && selection.index !== position.index) setSelection(null);
  const selectedFlow = selection?.index === position.index ? selection.flow : null;
  const { window: minute, flows, events, incidents, revision_context: revisionContext } = snapshot ?? {};
  const arrival = minute ? `${minute.index}:${position.flowPage}:${position.eventPage}:${position.incidentPage}` : null;
  return (
    <>
      <section className="forensics-card replay-evidence analyst-evidence-surface" aria-labelledby="replay-evidence-title"
        aria-busy={loading} data-window-index={minute?.index}>
        <EvidenceArrival identity={arrival} direction={position.direction} />
        <div className="replay-window-heading">
          <div>
            <h3 id="replay-evidence-title"><Activity size={18} aria-hidden="true" /> Flow evidence</h3>
            {minute && <p className="replay-window-time"><time dateTime={minute.start}>{utc(minute.start)}</time> to <time dateTime={minute.end}>{utc(minute.end)}</time></p>}
          </div>
          {minute && <dl aria-label="Window findings">
            <div><dt>Flows</dt><dd>{minute.flow_count.toLocaleString()}</dd></div>
            {revisionContext
              ? <div><dt>Late</dt><dd>{Object.values(revisionContext.late_flows_by_source).reduce((total, count) => total + count, 0)}</dd></div>
              : <>
                <div><dt>Flagged</dt><dd>{minute.flagged_flow_count.toLocaleString()}</dd></div>
                <div><dt>Events</dt><dd>{minute.event_count.toLocaleString()}</dd></div>
                <div><dt>Incidents</dt><dd>{minute.incident_count.toLocaleString()}</dd></div>
              </>}
          </dl>}
        </div>
        {revisionContext && (revisionContext.coverage.length
          ? <ul className="evidence-message" aria-label="Recorded sensor coverage">
            {revisionContext.coverage.map((coverage) => (
              <li key={`${coverage.source_id}:${coverage.start}`}>
                <strong>{coverage.source_id}</strong> · {coverage.state} · {utc(coverage.start)} to {utc(coverage.end)}
              </li>
            ))}
          </ul>
          : <p className="evidence-message">Sensor coverage is unavailable for this minute.</p>)}
        <FlowTable rows={flows?.rows ?? []} start={flows?.offset ?? 0} fullCapture ready={Boolean(flows)}
          showPrimary={showPrimary} observationOnly={Boolean(revisionContext)} inspectedFlow={selectedFlow}
          trackedFlowNumber={trackedFlowNumber} focusTrackedFlow={focusTrackedFlow} onInspect={(flow) => {
          onPause();
          setSelection({ index: position.index, flow });
        }} />
        <PageControls label="replay flow" noun="flows" page={position.flowPage} pageSize={FLOW_PAGE_SIZE}
          total={flows?.total ?? null} onChange={(page) => onPage("flowPage", page)} keepControls />
      </section>
      {children}
      {!revisionContext && <div className="replay-findings-grid">
        <ReplayFindingList type="events" data={events} page={position.eventPage} onPage={(page) => onPage("eventPage", page)} />
        <ReplayFindingList type="incidents" data={incidents} page={position.incidentPage} onPage={(page) => onPage("incidentPage", page)} />
      </div>}
      {selectedFlow && <FlowInspector flow={selectedFlow} provenance={provenance} showPrimary={showPrimary}
        onClose={() => setSelection(null)} />}
    </>
  );
}

function CaptureReplay({ results, apiBase, getAuthHeaders, investigation }) {
  const summary = results.evidence_summary.replay;
  const overview = useEvidencePage(summary.total_windows > 0 ? analysisPath(apiBase, results, "replay") : null, getAuthHeaders);
  const [position, setPosition] = useState(() => ({
    ...windowPosition(investigation?.windowIndex ?? 0),
    flowPage: investigation ? Math.floor(investigation.flowOffset / FLOW_PAGE_SIZE) : 0,
  }));
  const [focusTrackedFlow, setFocusTrackedFlow] = useState(Boolean(investigation));
  const [playRequested, setPlayRequested] = useState(false);
  const [speed, setSpeed] = useState(1);
  const [topologySignal, setTopologySignal] = useState("all");
  const { index, flowPage, eventPage, incidentPage } = position;
  const total = overview.data?.total_windows ?? 0;
  const request = useEvidencePage(summary.total_windows > 0 ? analysisPath(apiBase, results, `replay/windows/${index}`, {
    flow_limit: FLOW_PAGE_SIZE, flow_offset: flowPage * FLOW_PAGE_SIZE,
    event_limit: FINDING_PAGE_SIZE, event_offset: eventPage * FINDING_PAGE_SIZE,
    incident_limit: FINDING_PAGE_SIZE, incident_offset: incidentPage * FINDING_PAGE_SIZE,
  }) : null, getAuthHeaders);
  const snapshot = request.data?.window?.index === index ? request.data : null;
  const playing = playRequested && index < total - 1 && !request.error;

  useEffect(() => {
    if (!playing || snapshot?.window.index !== index) return;
    const timer = setTimeout(() => {
      const next = index + 1;
      setPosition(windowPosition(next, index));
      if (next === total - 1) setPlayRequested(false);
    }, 1000 / speed);
    return () => clearTimeout(timer);
  }, [playing, snapshot, index, speed, total]);

  function pauseForInteraction() {
    setPlayRequested(false);
    setFocusTrackedFlow(false);
  }

  function seek(next) {
    pauseForInteraction();
    setPosition(windowPosition(next, index));
  }

  function togglePlayback() {
    setFocusTrackedFlow(false);
    if (index === total - 1) setPosition(windowPosition(0, index));
    setPlayRequested(!playing);
  }

  function changePage(name, page) {
    pauseForInteraction();
    setPosition((previous) => ({ ...previous, [name]: page, direction: "selection" }));
  }

  return (
    <div className="replay-workspace panel-enter">
      <section className="forensics-card replay-console" aria-labelledby="replay-title">
        <header className="replay-heading">
          <div><h2 id="replay-title"><Clock3 size={21} aria-hidden="true" /> Capture replay</h2><p>{results.filename}</p></div>
          <dl aria-label="Replay coverage">
            <div><dt>{results.revision ? "Recorded flows" : "Analyzed flows"}</dt><dd>{results.total_flows?.toLocaleString() ?? "Unavailable"}</dd></div>
            <div><dt>Timed flows</dt><dd>{summary.timed_flows.toLocaleString()}</dd></div>
            <div><dt>Flows without a replay timestamp</dt><dd>{summary.untimed_flows.toLocaleString()}</dd></div>
          </dl>
        </header>
        <RequestState request={overview} label="capture timeline" />
        {summary.total_windows === 0 && <p className="evidence-message">This capture has no usable timestamps for replay.</p>}
        {overview.data && <ReplayControls overview={overview.data} snapshot={snapshot?.window} index={index} speed={speed}
          direction={position.direction} playing={playing} onSpeed={setSpeed} onPlay={togglePlayback} onSeek={seek}
          failed={Boolean(request.error)} />}
        {results.revision && results.analysis_manifest.evidence_revision.coverage.length > 0 && (
          <details className="evidence-message">
            <summary>Sensor coverage for this revision</summary>
            <ul>
              {results.analysis_manifest.evidence_revision.coverage.map((coverage) => (
                <li key={`${coverage.source_id}:${coverage.start}`}>
                  {coverage.source_id} · {coverage.state} · {utc(coverage.start)} to {utc(coverage.end)}
                </li>
              ))}
            </ul>
          </details>
        )}
        {total > 0 && <nav className="replay-analysis-links" aria-label="Replay analysis tools">
          <a href="#replay-topology" onClick={pauseForInteraction}>Network topology</a>
          <a href="#replay-comparison" onClick={pauseForInteraction}>Compare replay windows</a>
        </nav>}
      </section>
      <RequestState request={{ ...request, retry: () => { setPlayRequested(false); request.retry(); } }} label="window evidence" />
      {total > 0 && <ReplayEvidence snapshot={snapshot} position={position} provenance={results.evidence_summary.provenance}
        loading={request.loading} showPrimary={hasPrimaryModel(results)} onPage={changePage} onPause={pauseForInteraction}
        trackedFlowNumber={investigation?.flowNumber} focusTrackedFlow={focusTrackedFlow}>
        <div id="replay-topology" tabIndex={-1}>
          <TopologyWorkspace results={results} apiBase={apiBase} getAuthHeaders={getAuthHeaders}
            resource={`replay/windows/${index}`} scopeLabel={snapshot ? utc(snapshot.window.start) : `Recorded minute ${index + 1}`}
            signal={topologySignal} onSignalChange={setTopologySignal} onInteract={pauseForInteraction} />
        </div>
        <ReplayComparison results={results} apiBase={apiBase} getAuthHeaders={getAuthHeaders} minute={snapshot?.window}
          currentSignal={topologySignal} formatTime={utc} onInteract={pauseForInteraction} />
      </ReplayEvidence>}
    </div>
  );
}

export default function ReplayWorkspace({ results, apiBase = "", getAuthHeaders, onChooseCapture, investigation }) {
  if (results?.analysis_id && results.evidence_summary?.replay) {
    return <CaptureReplay key={results.analysis_id} results={results} apiBase={apiBase} getAuthHeaders={getAuthHeaders}
      investigation={investigation} />;
  }
  return (
    <section className="forensics-card evidence-empty">
      <h2 className="chart-card-title">{results ? "Replay unavailable" : "No capture analyzed yet"}</h2>
      <p className="chart-card-subtitle">{results ? "Run this capture again to index its recorded minutes." : "Analyze a capture to replay its recorded minutes and findings."}</p>
      <button className="export-csv-btn" type="button" data-cursor="scan" onClick={onChooseCapture}>Go to captures</button>
    </section>
  );
}
