import { useEffect, useRef, useState } from "react";
import { Activity, GitBranch, History, KeyRound, RefreshCw } from "lucide-react";
import { RequestState } from "./FlowEvidence.jsx";
import QualifiedServingPanel from "./QualifiedServingPanel.jsx";
import useEvidencePage from "./useEvidencePage.js";
import "./ModelLifecycleWorkspace.css";

const ROLES = [["active", "Active Random Forest"], ["shadow", "Shadow candidate"], ["previous_active", "Rollback model"]];
const ACTION_LABELS = {
  shadow: "Updated shadow model", select_shadow: "Selected shadow model", clear_shadow: "Cleared shadow model",
  promote: "Promoted shadow model", rollback: "Rolled back model",
};
const REQUEST_TIMEOUT = 30_000;
const REASON_LIMIT = 500;
const percentage = new Intl.NumberFormat(undefined, { style: "percent", maximumFractionDigits: 2 });
const number = new Intl.NumberFormat(undefined, { maximumSignificantDigits: 8 });
const date = new Intl.DateTimeFormat(undefined, { dateStyle: "medium", timeStyle: "medium", timeZone: "UTC" });

function count(value) {
  return Number.isFinite(value) ? value.toLocaleString() : "Unavailable";
}

function rate(value) {
  if (!Number.isFinite(value)) return "Unavailable";
  return value > 0 && value < 0.0001 ? `<${percentage.format(0.0001)}` : percentage.format(value);
}

function utcTime(value) {
  const stamp = new Date(value);
  return value && Number.isFinite(stamp.getTime()) ? `${date.format(stamp)} UTC` : "Time unavailable";
}

function Artifact({ artifact }) {
  if (!artifact?.filename) return <span className="lifecycle-muted">None</span>;
  return (
    <span className="lifecycle-artifact">
      <strong>{artifact.filename}</strong>
      {artifact.sha256 && <code aria-label="SHA-256 fingerprint">{artifact.sha256}</code>}
    </span>
  );
}

function ModelRoles({ configuration, capture = false }) {
  return (
    <dl className="lifecycle-roles">
      {ROLES.slice(0, capture ? 2 : undefined).map(([key, label]) => (
        <div key={key}><dt>{label}</dt><dd><Artifact artifact={configuration?.[key]} /></dd></div>
      ))}
    </dl>
  );
}

function bucketLabel({ lower, upper }) {
  if (lower == null && upper == null) return "All values";
  if (lower == null) return `< ${number.format(upper)}`;
  if (upper == null) return `≥ ${number.format(lower)}`;
  return `${number.format(lower)} to < ${number.format(upper)}`;
}

function Distribution({ feature }) {
  if (!feature.buckets?.length) return null;
  const captureShare = (bucket) => feature.observed_rows > 0 ? bucket.capture_count / feature.observed_rows : null;
  const referenceShare = (bucket) => feature.reference_observed_rows > 0 ? bucket.reference_count / feature.reference_observed_rows : null;
  return (
    <details className="lifecycle-details">
      <summary>View distribution</summary>
      <table className="lifecycle-table" aria-label={`${feature.name} distribution`}>
        <thead><tr><th scope="col">Value range</th><th scope="col">Capture</th><th scope="col">Reference</th></tr></thead>
        <tbody>
          {feature.buckets.map((bucket) => (
            <tr key={`${bucket.lower}-${bucket.upper}`}>
              <th scope="row">{bucketLabel(bucket)}</th>
              <td>{rate(captureShare(bucket))} <small>({count(bucket.capture_count)})</small></td>
              <td>{rate(referenceShare(bucket))} <small>({count(bucket.reference_count)})</small></td>
            </tr>
          ))}
        </tbody>
      </table>
    </details>
  );
}

function CaptureDrift({ drift }) {
  if (!drift?.features?.length) return <p className="lifecycle-muted">Drift metrics are unavailable for this capture.</p>;
  const reference = drift.reference;
  return (
    <section className="lifecycle-drift" aria-labelledby="lifecycle-drift-title">
      <h3 id="lifecycle-drift-title"><Activity size={16} aria-hidden="true" /> Feature drift</h3>
      <p className="lifecycle-muted">Total variation distance compares observed feature distributions. Zero means the bucket proportions match.</p>
      {reference && (
        <p className="lifecycle-reference">
          Reference <code>{reference.dataset_version}</code> · <code>{reference.split_version}</code> · {count(reference.training_rows)} training flows
        </p>
      )}
      <ul className="lifecycle-drift-grid">
        {drift.features.map((feature) => (
          <li key={feature.name} className="lifecycle-feature">
            <div className="lifecycle-feature-heading"><h4>{feature.name}</h4><strong>{rate(feature.distance)}</strong></div>
            {Number.isFinite(feature.distance) && <progress max="1" value={feature.distance} aria-label={`${feature.name} distribution shift`} />}
            <p className="lifecycle-muted">{count(feature.observed_rows)} observed · {count(feature.missing_rows)} missing</p>
            <Distribution feature={feature} />
          </li>
        ))}
      </ul>
    </section>
  );
}

function ShadowEvaluation({ active, shadow }) {
  const evaluations = [["Active", active], ["Shadow", shadow]];
  if (evaluations.every(([, result]) => !result?.evaluated_rows)) return null;
  return (
    <table className="lifecycle-table" aria-label="Shadow comparison on labeled flows">
      <thead><tr><th scope="col">Model</th><th scope="col">Labeled flows</th><th scope="col">Attack recall</th><th scope="col">Benign false-alert rate</th></tr></thead>
      <tbody>{evaluations.map(([label, result]) => (
        <tr key={label}>
          <th scope="row">{label}</th><td>{count(result?.evaluated_rows)}</td>
          <td>{rate(result?.attack_recall)}</td><td>{rate(result?.benign_false_positive_rate)}</td>
        </tr>
      ))}</tbody>
    </table>
  );
}

function ShadowComparison({ comparison, error, hasCandidate }) {
  return (
    <section className="lifecycle-shadow-comparison" aria-labelledby="lifecycle-shadow-title">
      <h3 id="lifecycle-shadow-title"><GitBranch size={16} aria-hidden="true" /> Shadow comparison</h3>
      {error && <p className="lifecycle-message" role="status">{error}</p>}
      {comparison ? (
        <>
          <dl className="lifecycle-metrics">
            <div><dt>Flows compared</dt><dd>{count(comparison.compared_rows)}</dd></div>
            <div><dt>Class disagreement</dt><dd>{rate(comparison.class_disagreement_rate)} <small>({count(comparison.class_disagreement_rows)})</small></dd></div>
            <div><dt>Alert disagreement</dt><dd>{rate(comparison.alert_disagreement_rate)} <small>({count(comparison.alert_disagreement_rows)})</small></dd></div>
            <div><dt>Active-only alerts</dt><dd>{count(comparison.active_only_alerts)}</dd></div>
            <div><dt>Shadow-only alerts</dt><dd>{count(comparison.shadow_only_alerts)}</dd></div>
          </dl>
          <div className="data-table-wrap"><ShadowEvaluation active={comparison.active_evaluation} shadow={comparison.shadow_evaluation} /></div>
        </>
      ) : !error && <p className="lifecycle-muted">{hasCandidate ? "Shadow comparison is unavailable." : "Select a shadow candidate before analyzing a capture to compare its decisions here."}</p>}
    </section>
  );
}

function CaptureMonitoring({ results }) {
  const report = results?.model_monitoring;
  return (
    <section className="forensics-card lifecycle-panel" aria-labelledby="lifecycle-capture-title">
      <div className="lifecycle-heading"><h2 id="lifecycle-capture-title">Capture model monitoring</h2>
        {report?.lifecycle_revision != null && <span className="lifecycle-meta">Recorded revision {count(report.lifecycle_revision)}</span>}
      </div>
      {report ? (
        <>
          <p className="lifecycle-capture-name">{results.filename} · {count(results.total_flows)} flows</p>
          <ModelRoles configuration={report} capture />
          <CaptureDrift drift={report.drift} />
          <ShadowComparison comparison={report.comparison} error={report.shadow_error} hasCandidate={Boolean(report.shadow)} />
        </>
      ) : <p className="lifecycle-muted">Analyze a fresh capture to see its recorded models, drift, and shadow decisions.</p>}
    </section>
  );
}

function LifecycleHistory({ history }) {
  return (
    <section className="lifecycle-history" aria-labelledby="lifecycle-history-title">
      <h3 id="lifecycle-history-title"><History size={16} aria-hidden="true" /> Change history</h3>
      {history?.length ? (
        <ol>
          {[...history].sort((left, right) => right.revision - left.revision).map((entry) => (
            <li key={entry.revision}>
              <div className="lifecycle-heading">
                <strong>{ACTION_LABELS[entry.action] ?? entry.action}</strong>
                <small>Revision {count(entry.revision)} · <time dateTime={entry.changed_at}>{utcTime(entry.changed_at)}</time></small>
              </div>
              <p>{entry.reason}</p>
              <details className="lifecycle-details">
                <summary>Model changes</summary>
                <div className="lifecycle-change">
                  <div><p>Before</p><ModelRoles configuration={entry.before} /></div>
                  <div><p>After</p><ModelRoles configuration={entry.after} /></div>
                </div>
              </details>
            </li>
          ))}
        </ol>
      ) : <p className="lifecycle-muted">No model changes recorded yet.</p>}
    </section>
  );
}

function LifecycleChange({ registry, busy, onChange }) {
  const [action, setAction] = useState("shadow");
  const [selection, setSelection] = useState(null);
  const [reason, setReason] = useState("");
  const currentShadow = registry.shadow?.filename ?? "";
  const filename = selection ?? currentShadow;
  const candidates = (registry.candidates ?? []).filter((artifact) => artifact.filename !== registry.active?.filename);
  const target = action === "promote" ? registry.shadow : registry.previous_active;
  const validShadow = (filename !== currentShadow || Boolean(filename && registry.shadow_error)) &&
    (!filename || candidates.some((artifact) => artifact.filename === filename));
  const canApply = action === "shadow" ? validShadow : Boolean(target);
  const label = action === "shadow" ? "Save shadow selection" : action === "promote" ? "Promote shadow model" : "Roll back active model";

  async function submit(event) {
    event.preventDefault();
    if (!canApply || !reason.trim() || busy) return;
    const applied = await onChange(action, {
      expected_revision: registry.revision,
      reason: reason.trim(),
      ...(action === "shadow" ? { filename: filename || null } : {}),
    });
    if (applied) {
      setSelection(null);
      setReason("");
    }
  }

  return (
    <form className="lifecycle-form" onSubmit={submit}>
      <fieldset disabled={busy}>
        <label>Change to apply
          <select value={action} onChange={(event) => setAction(event.target.value)}>
            <option value="shadow">Select or clear shadow</option>
            <option value="promote">Promote shadow model</option>
            <option value="rollback">Roll back active model</option>
          </select>
        </label>
        {action === "shadow" ? (
          <label>Installed candidate
            <select value={filename} onChange={(event) => setSelection(event.target.value)}>
              <option value="">No shadow model</option>
              {candidates.map((artifact) => <option key={artifact.filename} value={artifact.filename}>{artifact.filename}</option>)}
            </select>
          </label>
        ) : <p className="lifecycle-muted">{target?.filename
          ? <>New active model <strong>{target.filename}</strong></>
          : action === "promote" ? "Select a shadow candidate to enable promotion." : "A prior active model is needed to roll back."}</p>}
        <label>Reason for audit history
          <textarea rows={3} maxLength={REASON_LIMIT} required value={reason} onChange={(event) => setReason(event.target.value)} />
        </label>
        <button className="export-csv-btn" type="submit" disabled={!canApply || !reason.trim()}>{label}</button>
      </fieldset>
    </form>
  );
}

export default function ModelLifecycleWorkspace({ apiBase, results, readResponse, getAuthHeaders, onOpenCasebook }) {
  const status = useEvidencePage(`${apiBase}/models/lifecycle/status`, undefined, true);
  const [token, setToken] = useState("");
  const [registry, setRegistry] = useState(null);
  const [pending, setPending] = useState("");
  const [notice, setNotice] = useState(null);
  const activeRequest = useRef(null);
  const registryStale = registry && status.data?.revision > registry.revision;
  const configuration = registry && !registryStale ? registry : status.data;
  useEffect(() => () => activeRequest.current?.abort(), []);

  function fetchOperator(suffix, signal, payload) {
    const headers = { "X-Netra-Integration-Token": token };
    if (payload) headers["Content-Type"] = "application/json";
    return fetch(`${apiBase}/models/lifecycle${suffix}`, {
      headers, signal: AbortSignal.any([signal, AbortSignal.timeout(REQUEST_TIMEOUT)]),
      ...(payload && { method: "POST", body: JSON.stringify(payload) }),
    });
  }

  async function request(action, payload) {
    if (activeRequest.current || !token) return false;
    const controller = new AbortController();
    activeRequest.current = controller;
    setPending(action);
    setNotice(null);
    try {
      const response = await fetchOperator(payload ? `/${action}` : "", controller.signal, payload);
      if (response.status === 409 && payload) {
        const conflict = await response.json().catch(() => null);
        const latest = await readResponse(await fetchOperator("", controller.signal));
        if (controller.signal.aborted) return false;
        setRegistry(latest);
        status.retry();
        setNotice({ error: true, message: typeof conflict?.detail === "string"
          ? `${conflict.detail} Current settings were reloaded.` : "Current settings were reloaded. Review the change before retrying." });
        return false;
      }
      const next = await readResponse(response);
      if (controller.signal.aborted) return false;
      setRegistry(next);
      status.retry();
      if (payload) setNotice({ message: `Model settings saved in revision ${count(next.revision)}.` });
      return true;
    } catch (error) {
      if (!controller.signal.aborted) {
        status.retry();
        setNotice({ error: true, message: error.message || "The model service did not respond." });
      }
      return false;
    } finally {
      if (activeRequest.current === controller) activeRequest.current = null;
      if (!controller.signal.aborted) setPending("");
    }
  }

  return (
    <div className="lifecycle-workspace panel-enter">
      <section className="forensics-card lifecycle-intro" aria-labelledby="lifecycle-title">
        <div className="lifecycle-heading">
          <h2 id="lifecycle-title"><GitBranch size={22} aria-hidden="true" /> Model lifecycle</h2>
          <button className="inspect-flow-btn" type="button" disabled={status.loading || Boolean(pending)} onClick={status.retry}>
            <RefreshCw size={14} aria-hidden="true" /> Refresh live status
          </button>
        </div>
        <RequestState request={status} label="live model settings" />
        {configuration?.available !== false && configuration?.active ? (
          <>
            <p className="lifecycle-meta">Live registry revision {count(configuration.revision)}</p>
            <ModelRoles configuration={configuration} />
            {configuration.shadow_error && <p className="lifecycle-error" role="status">{configuration.shadow_error}</p>}
          </>
        ) : status.data?.available === false && <p className="lifecycle-muted">Model lifecycle is unavailable. Check the detector’s installed artifacts.</p>}
      </section>

      <CaptureMonitoring results={results} />

      {(status.data?.available || status.data?.operator_token_required) && (
        <section className="forensics-card lifecycle-panel" aria-labelledby="lifecycle-operator-title">
          <h2 id="lifecycle-operator-title"><KeyRound size={16} aria-hidden="true" /> Operator controls</h2>
          {status.data.operator_token_required ? (
            <>
              <div className="lifecycle-token">
                <label>Operator token
                  <input type="password" autoComplete="off" maxLength={512} value={token} disabled={Boolean(pending)} onChange={(event) => {
                    setToken(event.target.value);
                    setRegistry(null);
                    setNotice(null);
                  }} />
                </label>
                {status.data.available && (
                  <button className="export-csv-btn" type="button" disabled={!token || Boolean(pending)} onClick={() => request("load")}>
                    {pending === "load" ? "Loading operator state…" : registry ? "Refresh operator state" : "Load operator controls"}
                  </button>
                )}
              </div>
              {registryStale && <p className="lifecycle-message" role="status">The live revision changed. Refresh operator state to apply changes.</p>}
              {pending && pending !== "load" && <p className="lifecycle-muted" role="status">Saving model settings…</p>}
              {notice && <p className={notice.error ? "lifecycle-error" : "lifecycle-message"} role={notice.error ? "alert" : "status"}>{notice.message}</p>}
              {registry && <>
                <LifecycleChange registry={registry} busy={Boolean(pending || registryStale)} onChange={request} />
                <LifecycleHistory history={registry.history} />
              </>}
            </>
          ) : <p className="lifecycle-muted">Set <code>NETRA_INTEGRATION_TOKEN</code> on the backend to enable operator controls.</p>}
        </section>
      )}
      <QualifiedServingPanel apiBase={apiBase} token={token} operatorTokenConfigured={status.data?.operator_token_required}
        results={results} readResponse={readResponse} getAuthHeaders={getAuthHeaders} onOpenCasebook={onOpenCasebook} />
    </div>
  );
}
