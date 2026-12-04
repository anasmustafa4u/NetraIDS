import { AlertCircle, CheckCircle2, Clock3, Upload, X } from "lucide-react";
import "./JobProgress.css";

const STAGES = {
  submitting: "Submitting capture",
  uploading: "Uploading capture",
  queued: "Waiting in the analysis queue",
  recovering: "Recovering analysis from saved upload",
  upload_interrupted: "Upload interrupted",
  publishing: "Saving the completed evidence",
  running: "Running capture analysis",
  converting: "Extracting flows from the capture",
  reading: "Reading flow records",
  qualifying_capture: "Checking capture quality",
  predicting: "Running detectors",
  shadow_scoring: "Scoring shadow candidate",
  comparing_models: "Comparing models",
  building_evidence: "Indexing flow evidence",
  correlating_incidents: "Correlating related flows",
  indexing_replay: "Indexing capture replay",
  canceling: "Cancellation requested",
  canceled: "Analysis canceled",
  failed: "Analysis failed",
  expired: "Analysis unavailable",
  completed: "Analysis complete",
  reconnecting: "Reconnecting to analysis",
};

const TERMINAL = new Set(["completed", "failed", "expired", "canceled", "interrupted"]);

function formatBytes(bytes) {
  return `${(bytes / (1024 * 1024)).toLocaleString(undefined, { maximumFractionDigits: 1 })} MiB`;
}

function formatExpiry(expiresAt) {
  if (!expiresAt) return null;
  const expiry = new Date(expiresAt);
  return Number.isNaN(expiry.getTime()) ? null : expiry.toLocaleString();
}

export default function JobProgress({ job, progress = {}, onCancel }) {
  if (!job) return null;

  const finished = TERMINAL.has(job.state);
  const canceling = progress.canceling || job.state === "canceling";
  const uploading = !finished && job.stage === "uploading" && progress.percent != null;
  const label = canceling ? STAGES.canceling : STAGES[job.stage] ?? STAGES[job.state] ?? "Processing capture";
  const expiry = job.state === "completed" ? formatExpiry(job.expires_at) : null;
  const Icon = job.state === "completed" ? CheckCircle2
    : ["failed", "expired", "interrupted"].includes(job.state) ? AlertCircle
    : uploading ? Upload : Clock3;

  return (
    <section className="analysis-job-progress" data-status={job.state} aria-label="Capture analysis job">
      <div className="analysis-job-header">
        <Icon size={17} className="analysis-job-icon" aria-hidden="true" />
        <div>
          <p className="analysis-job-stage" role="status">{label}</p>
          {job.filename && <p className="analysis-job-name">{job.filename}</p>}
        </div>
      </div>
      {uploading && (
        <div className="analysis-upload-meter">
          <progress value={progress.percent} max="100" aria-label="Capture upload progress" />
          <span>{formatBytes(progress.loaded)} of {formatBytes(progress.total)} · {progress.percent}%</span>
        </div>
      )}
      {!finished && !uploading && !canceling && <div className="analysis-work-meter" aria-hidden="true" />}
      {job.state === "uploading" && !uploading && job.upload_bytes_received > 0 && (
        <p className="analysis-job-note">{formatBytes(job.upload_bytes_received)} received by the service.</p>
      )}
      {job.state === "interrupted" && <p className="analysis-job-note">Choose the original file in Capture history to retry.</p>}
      {canceling && <p className="analysis-job-note">Waiting for the current step to stop.</p>}
      {progress.connectionLost && <p className="analysis-job-note" role="status">Connection interrupted. Checking again automatically.</p>}
      {progress.cancelError && <p className="analysis-job-note" role="alert">{progress.cancelError}</p>}
      {expiry && <p className="analysis-job-note">Results available until {expiry}.</p>}
      {job.deduplicated && <p className="analysis-job-note">Reusing the existing analysis for this snapshot.</p>}
      {!finished && (
        <button type="button" className="analysis-cancel-button inspect-flow-btn" onClick={onCancel} disabled={canceling}>
          <X size={15} aria-hidden="true" /> {canceling ? "Canceling…" : "Cancel analysis"}
        </button>
      )}
    </section>
  );
}
