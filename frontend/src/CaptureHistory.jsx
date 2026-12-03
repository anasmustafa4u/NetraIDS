import { useEffect, useRef, useState } from "react";
import { Archive, RefreshCw } from "lucide-react";
import "./CaptureHistory.css";

const COMPLETE = new Set(["completed", "failed", "canceled"]);
const STATE_LABELS = {
  uploading: "Uploading",
  interrupted: "Upload interrupted",
  queued: "Queued",
  running: "Analyzing",
  canceling: "Canceling",
  completed: "Ready to review",
  failed: "Analysis failed",
  canceled: "Canceled",
};

function jobPath(id) {
  return "/jobs/" + encodeURIComponent(id);
}

function dateTime(value) {
  if (!value) return null;
  const date = new Date(value);
  return Number.isNaN(date.getTime()) ? null : date.toLocaleString();
}

export default function CaptureHistory({ hasSession, request, activeJob, viewedJobId, busy, onOpen, onFollow,
  onRetry, onRetention, onDelete }) {
  const [expanded, setExpanded] = useState(false);
  const [attempt, setAttempt] = useState(0);
  const [snapshot, setSnapshot] = useState(null);
  const [action, setAction] = useState(null);
  const [message, setMessage] = useState(null);
  const [confirmId, setConfirmId] = useState(null);
  const summaryRef = useRef(null);
  const confirmationRef = useRef(null);
  const operation = useRef(null);

  const revision = [attempt, activeJob?.id, activeJob?.state, activeJob?.expires_at].join(":");
  const history = snapshot?.request === request ? snapshot : null;
  const loading = expanded && hasSession && history?.revision !== revision;

  useEffect(() => {
    if (!expanded || !hasSession) return;
    const controller = new AbortController();
    async function load() {
      try {
        const data = await request("/jobs", { signal: controller.signal });
        if (!Array.isArray(data?.jobs)) throw new Error("The service returned an unreadable capture history.");
        if (!controller.signal.aborted) setSnapshot({ request, revision, data });
      } catch (error) {
        if (!controller.signal.aborted) setSnapshot({ request, revision, error });
      }
    }
    void load();
    return () => controller.abort();
  }, [expanded, hasSession, request, revision]);

  useEffect(() => {
    if (confirmId) confirmationRef.current?.focus();
  }, [confirmId]);

  useEffect(() => () => operation.current?.abort(), []);

  function refresh() {
    setAttempt((value) => value + 1);
  }

  function updateRow(id, next) {
    setSnapshot((current) => {
      if (current?.request !== request || !current.data) return current;
      const jobs = next ? current.data.jobs.map((item) => item.id === id ? next : item)
        : current.data.jobs.filter((item) => item.id !== id);
      return { ...current, data: { ...current.data, jobs } };
    });
  }

  async function run(label, perform) {
    if (operation.current) return;
    const controller = new AbortController();
    operation.current = controller;
    setAction(label);
    setMessage(null);
    try {
      const success = await perform(controller.signal);
      if (!controller.signal.aborted && success) setMessage({ text: success });
    } catch (error) {
      if (!controller.signal.aborted) {
        setMessage({ error: true, text: error.message || "The capture history action could not be completed." });
        if ([404, 410].includes(error.status)) refresh();
      }
    } finally {
      operation.current = null;
      if (!controller.signal.aborted) setAction(null);
    }
  }

  function open(job) {
    void run("Opening results…", async (signal) => {
      const status = await request(jobPath(job.id), { signal });
      if (status?.state !== "completed" || !status.result) throw new Error("These results are unavailable.");
      if (!signal.aborted) onOpen(status.result);
    });
  }

  function keep(event, job) {
    event.preventDefault();
    const seconds = Number(new FormData(event.currentTarget).get("seconds"));
    void run("Saving retention…", async (signal) => {
      const updated = await onRetention(job.id, seconds);
      if (!signal.aborted) {
        updateRow(job.id, updated);
        refresh();
      }
      return "Result retention updated.";
    });
  }

  function deleteResult(job) {
    void run("Deleting analysis…", async (signal) => {
      await onDelete(job.id);
      if (!signal.aborted) {
        updateRow(job.id);
        setConfirmId(null);
        summaryRef.current?.focus();
        refresh();
      }
      return "Analysis deleted.";
    });
  }

  const { jobs = [], durable, min_retention_seconds: minimum, max_retention_seconds: maximum } = history?.data ?? {};
  const listError = history?.error;
  const errorText = listError && ([404, 405, 501].includes(listError.status)
    ? "This server does not provide capture history."
    : listError.status === 401 ? "This private analysis session is unavailable."
    : listError.message);

  return (
    <details className="capture-history" onToggle={(event) => setExpanded(event.currentTarget.open)}>
      <summary ref={summaryRef}><Archive size={19} aria-hidden="true" /> Capture history</summary>
      <div className="capture-history-content" aria-busy={loading || Boolean(action)}>
        <div className="capture-history-toolbar">
          <p>Analyses are scoped to this private browser session.</p>
          <button type="button" className="inspect-flow-btn" onClick={refresh} disabled={!hasSession || loading || Boolean(action)}>
            <RefreshCw size={14} aria-hidden="true" /> Refresh history
          </button>
        </div>
        {durable === true && <p className="capture-history-note">Saved results can be reopened after a backend restart until they expire.</p>}
        {durable === false && <p className="capture-history-note">This server holds results for its current run. A backend restart clears them.</p>}
        {!hasSession && <p className="capture-history-note">Submit a capture to start your history.</p>}
        {hasSession && !loading && history?.data && !jobs.length && <p className="capture-history-note">There are no saved analyses in this session.</p>}
        {loading && <p className="capture-history-note" role="status">Checking capture history…</p>}
        {listError && !loading && <p className="capture-history-error" role="alert">{errorText}</p>}
        {action && <p className="capture-history-note" role="status">{action}</p>}
        {message && <p className={message.error ? "capture-history-error" : "capture-history-note"}
          role={message.error ? "alert" : "status"}>{message.text}</p>}
        {hasSession && jobs.length > 0 && (
          <ul className="capture-history-list">
            {jobs.map((job) => {
              const expiry = dateTime(job.expires_at);
              const recorded = dateTime(job.created_at);
              const isViewing = job.id === viewedJobId;
              const ready = job.state === "completed";
              const interrupted = job.state === "interrupted";
              const confirming = confirmId === job.id;
              return (
                <li className="capture-history-record" key={job.id} data-job-id={job.id} data-state={job.state}>
                  <div className="capture-history-record-header">
                    <h3>{job.filename}</h3>
                    <span className="capture-history-state">
                      {isViewing ? "Viewing results" : STATE_LABELS[job.state] ?? job.state}
                    </span>
                  </div>
                  <p className="capture-history-note">
                    {recorded && <>Submitted <time dateTime={job.created_at}>{recorded}</time></>}
                    {expiry && <>{recorded ? " · " : ""}Expires <time dateTime={job.expires_at}>{expiry}</time></>}
                  </p>
                  {job.error && <p className="capture-history-note">{typeof job.error === "string" ? job.error : job.error.message}</p>}
                  <div className="capture-history-actions">
                    {ready && <button type="button" className="inspect-flow-btn" disabled={Boolean(action)}
                      aria-label={"Open results for " + job.filename} onClick={() => open(job)}>Open results</button>}
                    {interrupted && job.submission_source === "upload" && job.submission_id &&
                      <button type="button" className="inspect-flow-btn" disabled={busy || Boolean(action)}
                        aria-label={"Retry upload for " + job.filename} onClick={() => onRetry(job)}>Retry upload</button>}
                    {!COMPLETE.has(job.state) && !interrupted && job.id !== activeJob?.id &&
                      <button type="button" className="inspect-flow-btn" disabled={busy || Boolean(action)}
                        onClick={() => onFollow(job)}>Follow analysis</button>}
                    {ready && durable && job.retention_seconds != null && Number.isFinite(minimum) && Number.isFinite(maximum) && (
                      <form key={job.retention_seconds} className="capture-history-retention" onSubmit={(event) => keep(event, job)}>
                        <label>
                          Retention (seconds)
                          <input className="forensics-filter-select" type="number" name="seconds" required
                            min={minimum} max={maximum} step="1" defaultValue={job.retention_seconds} disabled={Boolean(action)} />
                        </label>
                        <button type="submit" className="inspect-flow-btn" disabled={Boolean(action)}>Save retention</button>
                      </form>
                    )}
                    {COMPLETE.has(job.state) && !confirming && (
                      <button type="button" className="inspect-flow-btn capture-history-delete" disabled={Boolean(action)}
                        aria-label={"Delete analysis for " + job.filename} onClick={() => setConfirmId(job.id)}>Delete analysis</button>
                    )}
                  </div>
                  {confirming && (
                    <div className="capture-history-confirm">
                      <p>Delete {job.filename} and its saved results from this session?</p>
                      <button type="button" className="inspect-flow-btn" ref={confirmationRef} disabled={Boolean(action)}
                        onClick={() => setConfirmId(null)}>Keep analysis</button>
                      <button type="button" className="inspect-flow-btn capture-history-delete" disabled={Boolean(action)}
                        onClick={() => deleteResult(job)}>Confirm deletion</button>
                    </div>
                  )}
                </li>
              );
            })}
          </ul>
        )}
      </div>
    </details>
  );
}
