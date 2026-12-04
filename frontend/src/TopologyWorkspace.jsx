import { useId, useState } from "react";
import { Network } from "lucide-react";
import { hasPrimaryModel } from "./detection.mjs";
import { FLOW_SIGNAL_OPTIONS } from "./evidence-utils.mjs";
import { FlowTable, PageControls, RequestState } from "./FlowEvidence.jsx";
import FlowInspector from "./FlowInspector.jsx";
import useEvidencePage, { analysisPath } from "./useEvidencePage.js";
import "./TopologyWorkspace.css";

const EDGE_PAGE_SIZE = 8;
const FLOW_PAGE_SIZE = 20;
const NODE_SPACING = 38;
const COVERAGE = [
  ["scoped_flows", "Flows in scope"],
  ["mapped_flows", "Mapped flows"],
  ["missing_endpoint", "Missing either address"],
  ["missing_source", "Missing source address"],
  ["missing_destination", "Missing destination address"],
  ["missing_timestamp", "Missing timestamp in scope"],
];
const INITIAL_VIEW = { page: 0, edge: null, flowPage: 0 };

export function TopologySignalSelect({ label, value, onChange, showPrimary }) {
  return (
    <label className="topology-signal">
      {label}
      <select className="forensics-filter-select" value={value} onChange={(event) => onChange(event.target.value)}>
        {FLOW_SIGNAL_OPTIONS.filter(([key]) => key !== "primary" || showPrimary).map(([key, name]) => (
          <option key={key} value={key}>{name}</option>
        ))}
      </select>
    </label>
  );
}

export function TopologyCoverage({ coverage, replay = false }) {
  if (!coverage) return null;
  const measures = replay ? [...COVERAGE, ["capture_untimed_flows", "Untimed flows in capture"]] : COVERAGE;
  return (
    <div className="topology-coverage" data-topology-coverage>
      <dl aria-label="Topology coverage">
        {measures.map(([key, label]) => (
          <div key={key} data-gap={key.startsWith("missing_") || key === "capture_untimed_flows" ? coverage[key] > 0 : undefined}>
            <dt>{label}</dt>
            <dd data-coverage={key}>{coverage[key].toLocaleString()}</dd>
          </div>
        ))}
      </dl>
      {replay && coverage.capture_untimed_flows > 0 && (
        <p>Flows without a usable capture timestamp are outside the replay windows.</p>
      )}
    </div>
  );
}

function edgeKey(edge) {
  return JSON.stringify([edge.source, edge.destination]);
}

function edgeData(edge, selected) {
  return {
    "data-topology-edge": "",
    "data-source": edge.source,
    "data-destination": edge.destination,
    "data-flow-count": edge.count,
    "data-selected": selected,
  };
}

function addressPositions(addresses, height) {
  return new Map(addresses.map((address, index) => [address, (index + 0.5) * height / addresses.length]));
}

function ConnectionSegment({ from, to, side }) {
  return <span className="topology-segment" data-side={side} data-rising={from > to}
    style={{ top: Math.min(from, to) - 1, height: Math.abs(from - to) + 2 }} />;
}

function ConnectionGraph({ edges, selected, onSelect, evidenceId }) {
  const height = edges.length * NODE_SPACING;
  const fromPositions = addressPositions([...new Set(edges.map((edge) => edge.source))].sort(), height);
  const toPositions = addressPositions([...new Set(edges.map((edge) => edge.destination))].sort(), height);
  return (
    <div className="topology-graph" role="group" aria-label="Directed connection graph" data-topology-graph>
      <div className="topology-graph-labels" aria-hidden="true">
        <span>Source address</span><span>Flows</span><span>Destination address</span>
      </div>
      <div className="topology-diagram" style={{ height }}>
        <div className="topology-addresses" aria-hidden="true">
          {[...fromPositions].map(([address, top]) => <code key={address} title={address} style={{ top }}>{address}</code>)}
        </div>
        <div className="topology-lines">
          {edges.map((edge, index) => {
            const key = edgeKey(edge);
            const active = selected === key;
            const from = fromPositions.get(edge.source);
            const to = toPositions.get(edge.destination);
            const middle = (index + 0.5) * NODE_SPACING;
            return (
              <div key={key} className="topology-connection" data-selected={active}>
                <div className="topology-path" aria-hidden="true">
                  <ConnectionSegment from={from} to={middle} side="source" />
                  <ConnectionSegment from={middle} to={to} side="destination" />
                  <span className="topology-arrow" style={{ top: to }} />
                </div>
                <button type="button" className="topology-edge-button" style={{ top: middle }}
                  aria-label={`Show ${edge.count.toLocaleString()} ${edge.count === 1 ? "flow" : "flows"} from ${edge.source} to ${edge.destination}`}
                  aria-pressed={active} aria-controls={active ? evidenceId : undefined} onClick={() => onSelect(key)}
                  {...edgeData(edge, active)}>{edge.count.toLocaleString()}</button>
              </div>
            );
          })}
        </div>
        <div className="topology-addresses" aria-hidden="true">
          {[...toPositions].map(([address, top]) => <code key={address} title={address} style={{ top }}>{address}</code>)}
        </div>
      </div>
    </div>
  );
}

function ConnectionTable({ edges, selected, onSelect, evidenceId }) {
  return (
    <div className="topology-table-wrap">
      <table className="topology-table" data-topology-table>
        <caption>Directed connections</caption>
        <thead><tr><th scope="col">Source</th><th scope="col">Destination</th><th scope="col">Flows</th><th scope="col">Evidence</th></tr></thead>
        <tbody>
          {edges.map((edge) => {
            const key = edgeKey(edge);
            const active = selected === key;
            return (
              <tr key={key} {...edgeData(edge, active)}>
                <td><code>{edge.source}</code></td><td><code>{edge.destination}</code></td>
                <td>{edge.count.toLocaleString()}</td>
                <td><button type="button" className="inspect-flow-btn" aria-pressed={active}
                  aria-label={`Show flows from ${edge.source} to ${edge.destination}`}
                  aria-controls={active ? evidenceId : undefined} onClick={() => onSelect(key)}>Show flows</button></td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function ConnectionFlows({ results, apiBase, getAuthHeaders, resource, scopeLabel, signal, edge, onInteract, id,
  flowPage, onFlowPageChange }) {
  const titleId = useId();
  const [localPage, setLocalPage] = useState(0);
  const [inspected, setInspected] = useState(null);
  const page = flowPage ?? localPage;
  const request = useEvidencePage(analysisPath(apiBase, results, `${resource}/topology/flows`, {
    source: edge.source, destination: edge.destination, signal,
    limit: FLOW_PAGE_SIZE, offset: page * FLOW_PAGE_SIZE,
  }), getAuthHeaders);
  const showPrimary = hasPrimaryModel(results);
  return (
    <section className="topology-edge-evidence" id={id} aria-labelledby={titleId} data-topology-edge-evidence>
      <header>
        <h3 id={titleId}>Contributing flows</h3>
        <p>{scopeLabel} · <code>{edge.source}</code> → <code>{edge.destination}</code></p>
      </header>
      <RequestState request={{ ...request, retry: () => { onInteract?.(); request.retry(); } }} label="connection flows" />
      {request.data && (
        <FlowTable rows={request.data.rows} start={page * FLOW_PAGE_SIZE} fullCapture showPrimary={showPrimary}
          inspectedFlow={inspected} onInspect={(flow) => { onInteract?.(); setInspected(flow); }} />
      )}
      <PageControls label="connection flows" noun="contributing flows" page={page} pageSize={FLOW_PAGE_SIZE}
        total={request.data?.total ?? null} onChange={(next) => {
          onInteract?.();
          (onFlowPageChange ?? setLocalPage)(next);
        }} keepControls />
      {inspected && <FlowInspector flow={inspected} showPrimary={showPrimary}
        provenance={results.evidence_summary?.provenance} onClose={() => setInspected(null)} />}
    </section>
  );
}

export function TopologyEdgeEvidence({ edge, ...props }) {
  return edge ? <ConnectionFlows key={JSON.stringify([props.results.analysis_id, props.resource, props.signal, edgeKey(edge)])}
    edge={edge} {...props} /> : null;
}

export default function TopologyWorkspace({ results, apiBase, getAuthHeaders, resource, scopeLabel,
  signal, onSignalChange, onInteract }) {
  const titleId = useId();
  const evidenceId = useId();
  const [views, setViews] = useState({});
  const key = JSON.stringify([results.analysis_id, resource, signal]);
  const view = views[key] ?? INITIAL_VIEW;
  const request = useEvidencePage(analysisPath(apiBase, results, `${resource}/topology`, {
    signal, limit: EDGE_PAGE_SIZE, offset: view.page * EDGE_PAGE_SIZE,
  }), getAuthHeaders);
  const { edges, total, coverage } = request.data ?? {};
  const selected = edges?.find((edge) => edgeKey(edge) === view.edge);

  function updateView(next) {
    setViews((previous) => ({ ...previous, [key]: next }));
  }

  function selectEdge(edge) {
    onInteract?.();
    updateView({ ...view, edge: edge === view.edge ? null : edge, flowPage: 0 });
  }

  return (
    <section className="forensics-card topology-workspace" aria-labelledby={titleId}>
      <header className="topology-heading">
        <div>
          <h2 id={titleId}><Network size={19} aria-hidden="true" /> Network topology</h2>
          <p className="topology-scope">{scopeLabel}</p>
        </div>
        <TopologySignalSelect label="Topology signal" value={signal} showPrimary={hasPrimaryModel(results)}
          onChange={(next) => { onInteract?.(); onSignalChange(next); }} />
      </header>
      <RequestState request={{ ...request, retry: () => { onInteract?.(); request.retry(); } }} label="network topology" />
      <TopologyCoverage coverage={coverage} replay={resource.startsWith("replay/")} />
      {edges?.length > 0 && (
        <div className="topology-connections" key={key} data-topology-scope={resource}>
          <ConnectionGraph edges={edges} selected={view.edge} evidenceId={evidenceId}
            onSelect={selectEdge} />
          <ConnectionTable edges={edges} selected={view.edge} evidenceId={evidenceId}
            onSelect={selectEdge} />
        </div>
      )}
      {total === 0 && <p className="evidence-message">No flows in this selection have both addresses recorded.</p>}
      <PageControls label="topology connections" noun="connections" page={view.page} pageSize={EDGE_PAGE_SIZE}
        total={total ?? null} onChange={(page) => { onInteract?.(); updateView({ ...INITIAL_VIEW, page }); }} keepControls hideEmpty />
      <TopologyEdgeEvidence results={results} apiBase={apiBase} getAuthHeaders={getAuthHeaders} resource={resource}
        scopeLabel={scopeLabel} signal={signal} edge={selected} onInteract={onInteract} id={evidenceId}
        flowPage={view.flowPage} onFlowPageChange={(flowPage) => updateView({ ...view, flowPage })} />
    </section>
  );
}
