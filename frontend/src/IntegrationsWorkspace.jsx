import { useEffect, useRef, useState } from "react";
import { Download, FolderInput, KeyRound, Radio, Send } from "lucide-react";
import { RequestState } from "./FlowEvidence.jsx";
import useEvidencePage from "./useEvidencePage.js";
import "./IntegrationsWorkspace.css";

const ACTION_TIMEOUT = 20_000;
const OCSF_PROFILE = "ocsf-1.4.0-netraids-v1";
const LEGACY_PROFILE = "netra-v1";
const DELIVERY_STATUS = {
  not_sent: "Ready to send",
  pending: "Awaiting collector acknowledgement",
  sending: "Sending to collector",
  unavailable: "Collector unavailable. Retry delivery.",
  rejected: "Collector rejected the export. Check its response logs before retrying.",
  delivered: "Accepted by the collector",
  empty: "No findings to send",
};
const dateFormat = new Intl.DateTimeFormat(undefined, {
  dateStyle: "medium", timeStyle: "short", timeZone: "UTC",
});
const sizeFormat = new Intl.NumberFormat(undefined, { maximumFractionDigits: 1 });

function formatSize(bytes) {
  if (bytes < 1024) return `${bytes.toLocaleString()} B`;
  if (bytes < 1024 * 1024) return `${sizeFormat.format(bytes / 1024)} KiB`;
  return `${sizeFormat.format(bytes / (1024 * 1024))} MiB`;
}

function utcTime(value) {
  const date = new Date(value);
  return Number.isFinite(date.getTime()) ? `${dateFormat.format(date)} UTC` : "Time unavailable";
}

function useIntegrationAction() {
  const active = useRef(null);
  const [pending, setPending] = useState(null);
  const [error, setError] = useState("");
  useEffect(() => () => active.current?.abort(), []);

  async function run(kind, action) {
    if (active.current) return;
    const controller = new AbortController();
    active.current = controller;
    setPending(kind);
    setError("");
    try {
      await action(controller.signal);
    } catch (failure) {
      if (!controller.signal.aborted) setError(failure.message || "The request could not be completed.");
    } finally {
      if (active.current === controller) active.current = null;
      if (!controller.signal.aborted) setPending(null);
    }
  }

  return { run, pending, error };
}

function fetchIntegration(url, signal, options) {
  const timeout = AbortSignal.timeout(ACTION_TIMEOUT);
  return fetch(url, { ...options, signal: AbortSignal.any([signal, timeout]) });
}

function OperatorKey({ value, onChange, disabled }) {
  return (
    <label className="integration-key">
      <span><KeyRound size={15} aria-hidden="true" /> Operator token</span>
      <input type="password" autoComplete="off" maxLength={512} disabled={disabled}
        value={value} onChange={(event) => onChange(event.target.value)} />
    </label>
  );
}

function FeedPanel({ apiBase, configured, tokenRequired, token, busy, detectorReady, jobError, onSubmit, onAccepted, readResponse }) {
  const action = useIntegrationAction();
  const [snapshots, setSnapshots] = useState(null);
  const [submitted, setSubmitted] = useState(false);
  const canLoad = configured && (!tokenRequired || token.length > 0);

  function loadSnapshots() {
    setSubmitted(false);
    return action.run("list", async (signal) => {
      const response = await fetchIntegration(`${apiBase}/integrations/feeds`, signal, {
        headers: { "X-Netra-Integration-Token": token },
      });
      const data = await readResponse(response);
      if (signal.aborted) return;
      setSnapshots(data.snapshots ?? []);
    });
  }

  function submit(snapshot) {
    setSubmitted(true);
    return action.run("submit", async (signal) => {
      const accepted = await onSubmit(snapshot, token);
      if (accepted && !signal.aborted) onAccepted();
    });
  }

  return (
    <section className="forensics-card integration-panel" aria-labelledby="feed-heading">
      <h2 id="feed-heading"><FolderInput size={20} aria-hidden="true" /> Read-only flow feed</h2>
      <p>Import a completed CSV snapshot into your private analysis queue. The source file stays in the feed directory.</p>
      {!configured ? (
        <p className="integration-message">Configure <code>NETRA_FLOW_FEED_DIR</code> and <code>NETRA_INTEGRATION_TOKEN</code> on the backend to enable imports.</p>
      ) : <>
        <button className="export-csv-btn" type="button" onClick={loadSnapshots} disabled={!canLoad || Boolean(action.pending)}>
          {action.pending === "list" ? "Loading snapshots…" : snapshots ? "Refresh snapshots" : "Load snapshots"}
        </button>
        {snapshots?.length === 0 && <p className="integration-message" role="status">No CSV snapshots are available in the configured feed.</p>}
        {snapshots?.length > 0 && (
          <ul className="integration-snapshots">
            {snapshots.map((snapshot) => (
              <li key={snapshot.id}>
                <div><strong>{snapshot.name}</strong><span>{formatSize(snapshot.size)} · <time dateTime={snapshot.modified_at}>{utcTime(snapshot.modified_at)}</time></span></div>
                <button className="export-csv-btn" type="button"
                  disabled={!canLoad || busy || !detectorReady || Boolean(action.pending)} onClick={() => submit(snapshot)}
                  aria-label={`Import ${snapshot.name}`}><FolderInput size={14} aria-hidden="true" /> Import</button>
              </li>
            ))}
          </ul>
        )}
        {action.pending === "submit" && <p className="integration-message" role="status">Submitting snapshot…</p>}
        {busy && !action.pending && <p className="integration-message">Wait for the current analysis before importing another snapshot.</p>}
        {!detectorReady && <p className="integration-message">Analysis becomes available when the detector is ready.</p>}
        {(action.error || (submitted && jobError)) && <p className="integration-error" role="alert">{action.error || jobError.message}</p>}
      </>}
    </section>
  );
}

function SiemPanel({ apiBase, configured, collectorConfigured, tokenRequired, token, results, getAuthHeaders, readResponse }) {
  const action = useIntegrationAction();
  const [receipt, setReceipt] = useState(null);
  const [selectedProfile, setSelectedProfile] = useState(null);
  const [downloadOmissions, setDownloadOmissions] = useState(0);
  const profile = selectedProfile ?? (collectorConfigured ? OCSF_PROFILE : LEGACY_PROFILE);
  const base = results?.job_id ? `${apiBase}/jobs/${encodeURIComponent(results.job_id)}` : null;
  const endpoint = base ? `${base}/siem-export?profile=${profile}` : null;
  const sendToCollector = collectorConfigured && profile === OCSF_PROFILE;
  const canPublish = configured && !action.pending && (!tokenRequired || Boolean(token));
  const delivery = receipt?.delivery;
  const retry = ["unavailable", "rejected", "pending"].includes(delivery?.state);

  function download() {
    return action.run("download", async (signal) => {
      const response = await fetchIntegration(endpoint, signal, { headers: getAuthHeaders() });
      if (!response.ok) return readResponse(response);
      const content = await response.blob();
      if (signal.aborted) return;
      setDownloadOmissions(Number(response.headers.get("X-Netra-Untimed-Findings")));
      const url = URL.createObjectURL(content);
      const link = document.createElement("a");
      link.href = url;
      link.download = `netra-${profile}-${results.job_id}.ndjson`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 60_000);
    });
  }

  function loadDelivery(kind, url, method) {
    return action.run(kind, async (signal) => {
      const response = await fetchIntegration(url, signal, {
        method,
        headers: { ...getAuthHeaders(), "X-Netra-Integration-Token": token },
      });
      const data = await readResponse(response);
      if (!signal.aborted) setReceipt(data);
    });
  }

  return (
    <section className="forensics-card integration-panel" aria-labelledby="siem-heading">
      <h2 id="siem-heading"><Send size={20} aria-hidden="true" /> SIEM export</h2>
      <p>The redacted NDJSON export contains incident summaries and signal counts. It omits endpoints, individual flows, and review notes.</p>
      {!endpoint ? <p className="integration-message">Complete a private capture analysis to export its findings.</p> : <>
        <p className="integration-capture"><strong>{results.filename}</strong></p>
        <label className="integration-key">
          <span>Export profile</span>
          <select value={profile} disabled={Boolean(action.pending)} onChange={(event) => {
            setSelectedProfile(event.target.value);
            setDownloadOmissions(0);
            setReceipt(null);
          }}>
            <option value={OCSF_PROFILE}>OCSF 1.4.0 Detection Finding</option>
            <option value={LEGACY_PROFILE}>NetraIDS incident NDJSON</option>
          </select>
        </label>
        <button className="export-csv-btn" type="button" onClick={download} disabled={Boolean(action.pending)}>
          <Download size={15} aria-hidden="true" /> {action.pending === "download" ? "Downloading…" : "Download redacted NDJSON"}
        </button>
        {configured ? <>
          <button className="export-csv-btn" type="button" onClick={() => loadDelivery("publish", endpoint, "POST")}
            disabled={!canPublish}>
            <Send size={15} aria-hidden="true" /> {action.pending === "publish" ? "Publishing…"
              : sendToCollector ? retry ? "Retry collector delivery" : "Send to collector" : "Publish to SIEM outbox"}
          </button>
          {sendToCollector && <button className="inspect-flow-btn" type="button" disabled={!canPublish}
            onClick={() => loadDelivery("status", `${base}/siem-delivery`, "GET")}>
            {action.pending === "status" ? "Checking delivery…" : "Refresh delivery status"}
          </button>}
        </> : <p className="integration-message">Set <code>NETRA_SIEM_OUTBOX_DIR</code> and <code>NETRA_INTEGRATION_TOKEN</code> on the backend to publish to a local collector.</p>}
        {receipt && (
          <div className="integration-receipt" role="status">
            <strong>{delivery ? DELIVERY_STATUS[delivery.state]
              : receipt.status === "published" ? "Published to the outbox"
                : receipt.status === "duplicate" ? "Already published" : "No findings to publish"}</strong>
            <span>{receipt.record_count.toLocaleString()} {receipt.record_count === 1 ? "record" : "records"}</span>
            {delivery?.attempts > 0 && <span>{delivery.attempts.toLocaleString()} delivery {delivery.attempts === 1 ? "attempt" : "attempts"}</span>}
            {receipt.filename && <code>{receipt.filename}</code>}
          </div>
        )}
        {(receipt?.untimed_count || downloadOmissions) > 0 && <p className="integration-message" role="status">
          {(receipt?.untimed_count || downloadOmissions).toLocaleString()} findings omitted because no capture time is available.
        </p>}
        {action.error && <p className="integration-error" role="alert">{action.error}</p>}
      </>}
    </section>
  );
}

export default function IntegrationsWorkspace({ apiBase, results, getAuthHeaders, busy, detectorReady, jobError, onSubmit, onAccepted, readResponse }) {
  const status = useEvidencePage(`${apiBase}/integrations/status`);
  const [credential, setCredential] = useState({ token: "", revision: 0 });
  const { token, revision } = credential;
  const tokenRequired = status.data?.operator_token_required;
  const showKey = tokenRequired && (status.data.feed_configured || status.data.siem_outbox_configured);
  return (
    <div className="integration-workspace panel-enter">
      <section className="forensics-card integration-intro" aria-labelledby="integrations-title">
        <h2 id="integrations-title"><Radio size={22} aria-hidden="true" /> Integrations</h2>
        <p>Import authorized flow snapshots and prepare redacted findings for a SIEM collector.</p>
        <RequestState request={status} label="integration settings" />
        {showKey && <OperatorKey value={token} disabled={busy}
          onChange={(next) => setCredential((previous) => ({ token: next, revision: previous.revision + 1 }))} />}
      </section>
      <div className="integration-grid">
        {status.data && <FeedPanel key={revision} apiBase={apiBase} configured={status.data.feed_configured}
          tokenRequired={tokenRequired} token={token} busy={busy} detectorReady={detectorReady}
          jobError={jobError} onSubmit={onSubmit} onAccepted={onAccepted} readResponse={readResponse} />}
        <SiemPanel key={`${results?.job_id ?? ""}:${revision}`} apiBase={apiBase} configured={status.data?.siem_outbox_configured}
          collectorConfigured={status.data?.siem_collector_configured}
          tokenRequired={tokenRequired} token={token} results={results} getAuthHeaders={getAuthHeaders} readResponse={readResponse} />
      </div>
    </div>
  );
}
