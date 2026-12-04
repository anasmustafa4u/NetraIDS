import { useState } from "react";
import { GitCompare, Pin } from "lucide-react";
import { hasPrimaryModel } from "./detection.mjs";
import { PageControls, RequestState } from "./FlowEvidence.jsx";
import { TopologyCoverage, TopologyEdgeEvidence, TopologySignalSelect } from "./TopologyWorkspace.jsx";
import useEvidencePage, { analysisPath } from "./useEvidencePage.js";

const PAGE_SIZE = 12;
const SIDES = [["left", "A"], ["right", "B"]];

function WindowSlot({ name, slot, minute, coverage, showPrimary, formatTime, onPin, onChange }) {
  return (
    <fieldset className="replay-comparison-slot">
      <legend>Window {name}</legend>
      <button className="inspect-flow-btn" type="button" disabled={!minute} onClick={onPin}>
        <Pin size={15} aria-hidden="true" /> Pin current minute as {name}
      </button>
      {slot.window ? (
        <>
          <p className="replay-window-time"><time dateTime={slot.window.start}>{formatTime(slot.window.start)}</time></p>
          <label>Window {name} label
            <input value={slot.label} maxLength={80} onChange={(event) => onChange({ label: event.target.value })} />
          </label>
          <TopologySignalSelect label={`Window ${name} signal`} value={slot.signal} showPrimary={showPrimary}
            onChange={(signal) => onChange({ signal })} />
          {coverage && <TopologyCoverage coverage={coverage} />}
        </>
      ) : <p className="evidence-message">No minute pinned.</p>}
    </fieldset>
  );
}

function ConnectionChanges({ edges, labels, selected, onSelect }) {
  return (
    <div className="data-table-wrap" tabIndex={0} role="region" aria-label="Scrollable connection comparison">
      <table className="forensics-table replay-comparison-table">
        <caption>Recorded connection counts by pinned window</caption>
        <thead><tr>
          <th scope="col">Source address</th><th scope="col">Destination address</th>
          <th scope="col">{labels.left}</th><th scope="col">{labels.right}</th>
          <th scope="col">Change (B − A)</th><th scope="col">Evidence</th>
        </tr></thead>
        <tbody>
          {edges.map((edge) => {
            const { source, destination, left_count, right_count } = edge;
            const delta = right_count - left_count;
            const active = selected?.source === source && selected.destination === destination;
            return (
              <tr key={JSON.stringify([source, destination])} data-source={source} data-destination={destination}
                data-left-count={left_count} data-right-count={right_count}>
                <td><code>{source}</code></td><td><code>{destination}</code></td>
                <td>{left_count.toLocaleString()}</td><td>{right_count.toLocaleString()}</td>
                <td>{delta > 0 ? "+" : ""}{delta.toLocaleString()}</td>
                <td><button className="inspect-flow-btn" type="button" aria-pressed={active}
                  aria-label={`Inspect ${source} to ${destination} in both windows`}
                  onClick={() => onSelect(active ? null : edge)}>Inspect</button></td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}

function emptySlot(name) {
  return { window: null, label: `Window ${name}`, signal: "all" };
}

export default function ReplayComparison({ results, apiBase, getAuthHeaders, minute, currentSignal, formatTime, onInteract }) {
  const [slots, setSlots] = useState(() => ({ left: emptySlot("A"), right: emptySlot("B") }));
  const [page, setPage] = useState(0);
  const [selected, setSelected] = useState(null);
  const { left, right } = slots;
  const showPrimary = hasPrimaryModel(results);
  const labels = { left: left.label.trim() || "Window A", right: right.label.trim() || "Window B" };
  const comparison = useEvidencePage(left.window && right.window ? analysisPath(apiBase, results, "replay/topology/compare", {
    left_window: left.window.index, right_window: right.window.index,
    left_signal: left.signal, right_signal: right.signal, limit: PAGE_SIZE, offset: page * PAGE_SIZE,
  }) : null, getAuthHeaders);

  function changeSlot(side, change) {
    onInteract();
    setSlots((current) => ({ ...current, [side]: { ...current[side], ...change } }));
    if (change.window || change.signal) {
      setPage(0);
      setSelected(null);
    }
  }

  function changePage(next) {
    onInteract();
    setPage(next);
    setSelected(null);
  }

  return (
    <section id="replay-comparison" tabIndex={-1} className="forensics-card replay-comparison" aria-labelledby="replay-comparison-title">
      <h3 id="replay-comparison-title"><GitCompare size={18} aria-hidden="true" /> Compare replay windows</h3>
      <p className="evidence-message">Pin the current minute to one slot, then seek to the minute you want to compare and pin it to the other.</p>
      <div className="replay-comparison-slots">
        {SIDES.map(([side, name]) => (
          <WindowSlot key={side} name={name} slot={slots[side]} minute={minute} showPrimary={showPrimary}
            coverage={comparison.data?.[side]?.coverage} formatTime={formatTime}
            onPin={() => changeSlot(side, { window: minute, signal: slots[side].window ? slots[side].signal : currentSignal })}
            onChange={(change) => changeSlot(side, change)} />
        ))}
      </div>
      <RequestState request={comparison} label="connection comparison" />
      {comparison.data?.total === 0 && <p className="evidence-message">These filters returned no connections with both addresses.</p>}
      {comparison.data?.edges.length > 0 && <ConnectionChanges edges={comparison.data.edges} labels={labels}
        selected={selected} onSelect={(edge) => { onInteract(); setSelected(edge); }} />}
      {left.window && right.window && <PageControls label="connection comparison" noun="connections" page={page} pageSize={PAGE_SIZE}
        total={comparison.data?.total ?? null} onChange={changePage} keepControls hideEmpty />}
      {selected && comparison.data && SIDES.map(([side]) => {
        const label = `${labels[side]} · ${formatTime(slots[side].window.start)}`;
        return selected[`${side}_count`] > 0 ? (
          <TopologyEdgeEvidence key={side} results={results} apiBase={apiBase} getAuthHeaders={getAuthHeaders}
            resource={`replay/windows/${slots[side].window.index}`} scopeLabel={label} signal={slots[side].signal}
            edge={selected} onInteract={onInteract} />
        ) : <p className="evidence-message" key={side}>{label} has no matching flows for this connection.</p>;
      })}
    </section>
  );
}
