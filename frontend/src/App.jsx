import { lazy, Suspense, useEffect, useRef, useState, useCallback } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowDown,
  BarChart2,
  ClipboardList,
  Clock3,
  Eye,
  FileText,
  Flame,
  FolderOpen,
  GitBranch,
  Layers,
  Moon,
  Network,
  Play,
  Radio,
  RefreshCw,
  Plug,
  Search,
  Shield,
  Square,
  Sun,
  Upload,
  Zap,
} from "lucide-react";
import CaptureHistory from "./CaptureHistory.jsx";
import CaptureModelComparison from "./CaptureModelComparison.jsx";
import CaptureOverview, { CaptureHero, KpiCard } from "./CaptureOverview.jsx";
import CaptureQuality from "./CaptureQuality.jsx";
import Casebook from "./Casebook.jsx";
import DetectionPolicy from "./DetectionPolicy.jsx";
import EvaluationRun from "./EvaluationRun.jsx";
import FlowEvidence from "./FlowEvidence.jsx";
import IncidentWorkspace from "./IncidentWorkspace.jsx";
import InvestigationTrail from "./InvestigationTrail.jsx";
import IntegrationsWorkspace from "./IntegrationsWorkspace.jsx";
import JobProgress from "./JobProgress.jsx";
import ModelBenchmark from "./ModelBenchmark.jsx";
import ModelComparisonWorkspace from "./ModelComparisonWorkspace.jsx";
import ModelLifecycleWorkspace from "./ModelLifecycleWorkspace.jsx";
import PipelineStory from "./PipelineStory.jsx";
import ReplayWorkspace from "./ReplayWorkspace.jsx";
import SignalCursor from "./SignalCursor.jsx";
import { completeAnalysis, reviewDraft, setReviewDraft } from "./analysis-view.mjs";
import useSignalLighting from "./useSignalLighting.js";
import useAnalysisJobs from "./useAnalysisJobs.js";
import useEvidencePage, { analysisPath } from "./useEvidencePage.js";
import "./App.css";
import "./SignalMotion.css";

const APP_NAME = "NetraIDS";
const API_URL = (import.meta.env.VITE_API_URL ?? "http://127.0.0.1:8000").replace(/\/+$/, "");
const EvaluationReview = lazy(() => import("./EvaluationReview.jsx"));
const ThroughputChart = lazy(() => import("./ThroughputChart.jsx"));
const VIEWS = [
  { id: "console", name: "Captures", icon: Shield },
  { id: "replay", name: "Replay", icon: Clock3, description: "Scrub recorded minutes to inspect the flows, events, and incidents in each window." },
  { id: "incidents", name: "Incidents", icon: ClipboardList, description: "Review related flows, inspect the evidence, and record analyst feedback." },
  { id: "forensics", name: "Flow evidence", icon: Search, description: "Search a capture, trace events to their flows, and compare detector signals." },
  { id: "casebook", name: "Casebook", icon: FolderOpen, description: "Save evidence and review investigation decisions with collaborators." },
  { id: "evaluation", name: "Evaluation", icon: BarChart2, description: "Compare model predictions, inspect detection thresholds, and explore benchmark results." },
  { id: "lifecycle", name: "Model lifecycle", icon: GitBranch, description: "Measure feature drift, compare shadow decisions, and review model changes." },
  { id: "integrations", name: "Integrations", icon: Plug, description: "Import authorized flow snapshots and export redacted findings." },
  { id: "architecture", name: "Detection pipeline", icon: Layers, description: "See how models and behavioral rules contribute evidence." },
  { id: "simulator", name: "Simulator", icon: Radio, description: "Explore a synthetic telemetry stream for dashboard demonstrations." },
];
const API_STATUS_LABELS = {
  checking: "Connecting",
  online: "Detector ready",
  degraded: "Models unavailable",
  offline: "API offline",
};

async function readResponse(response) {
  const data = await response.json().catch(() => null);
  if (!response.ok) {
    throw new Error(typeof data?.detail === "string" ? data.detail : `The API returned HTTP ${response.status}.`);
  }
  if (!data) throw new Error("The API returned an unreadable response.");
  return data;
}

/* ─────────────────────────── HOOKS ─────────────────────────── */

function useClock() {
  const [time, setTime] = useState(() => new Date().toLocaleTimeString("en-GB", { hour12: false }));
  useEffect(() => {
    const id = setInterval(() => setTime(new Date().toLocaleTimeString("en-GB", { hour12: false })), 1000);
    return () => clearInterval(id);
  }, []);
  return time;
}

function getInitialTheme() {
  try {
    const saved = localStorage.getItem("netra-theme");
    if (saved === "light" || saved === "dark") return saved;
  } catch { /* storage unavailable */ }
  return "dark";
}

function Clock() {
  const time = useClock();
  return <span className="live-clock">{time}</span>;
}

function captureSize(size) {
  return size < 1024
    ? `${size.toLocaleString()} B`
    : `${(size / 1024).toLocaleString(undefined, { maximumFractionDigits: 1 })} KiB`;
}

/* ─────────────────────────── MAIN APPLICATION ─────────────────────────── */

export default function App() {
  const lightingRoot = useSignalLighting();
  const mainRef = useRef(null);
  const captureInputRef = useRef(null);
  const [theme, setTheme] = useState(getInitialTheme);
  const [activeTab, setActiveTab] = useState("console");
  const activeTabRef = useRef("console");
  const [apiStatus, setApiStatus] = useState("checking");
  const [apiLatency, setApiLatency] = useState(null);
  const [advertisedUploadLimit, setAdvertisedUploadLimit] = useState(null);
  const [samples, setSamples] = useState([]);
  const [file, setFile] = useState(null);
  const [dragging, setDragging] = useState(false);
  const dragDepth = useRef(0);
  const [analysisView, setAnalysisView] = useState({ viewed: null, latest: null, drafts: {} });
  const { viewed: results, latest } = analysisView;
  const onComplete = useCallback((result) => {
    const followLatest = activeTabRef.current === "console";
    setAnalysisView((view) => completeAnalysis(view, result, followLatest));
  }, [setAnalysisView]);
  const [fileError, setFileError] = useState(null);
  const [exportError, setExportError] = useState(null);
  const [initialSignal, setInitialSignal] = useState("all");
  const [investigation, setInvestigation] = useState(null);
  const [retryTarget, setRetryTarget] = useState(null);
  const {
    job, pendingCapture, busy, progress, error: jobError, maxUploadBytes,
    submit, submitSample, submitFeed, cancel, getAuthHeaders,
    hasSession, historyRequest, casebookRequest, followJob, updateResultRetention, forgetResult,
  } = useAnalysisJobs({ apiUrl: API_URL, readResponse, onComplete });
  const trace = investigation?.analysisId === results?.analysis_id && results?.job_id ? investigation : null;
  const traceVisit = trace ? `${trace.analysisId}:${trace.visit}` : undefined;
  const position = useEvidencePage(trace ? analysisPath(API_URL, results, "replay/position", {
    flow_number: trace.flowNumber,
  }) : null, getAuthHeaders);
  const linkedReplay = position.data?.window_index != null ? {
    flowNumber: position.data.flow_number,
    windowIndex: position.data.window_index,
    flowOffset: position.data.flow_offset,
    start: position.data.start,
  } : null;
  const traceAvailable = Boolean(results?.job_id && results.evidence_summary?.replay);

  // Simulator state
  const [simRunning, setSimRunning] = useState(false);
  const [simTelemetry, setSimTelemetry] = useState({ throughput_mbps: 0, packets_per_second: 0, active_connections: 0 });
  const [simThroughputHistory, setSimThroughputHistory] = useState([]);
  const [simFlows, setSimFlows] = useState([]);

  const limit = maxUploadBytes ?? advertisedUploadLimit;
  const interrupted = job?.state === "interrupted" ? job : null;
  const retry = retryTarget && !(job?.id === retryTarget.id && job.upload_committed) ? retryTarget : null;
  const error = fileError ?? jobError;
  const showingEarlierResults = Boolean(results && job && results.job_id !== job.id);
  const newer = latest && latest.analysis_id !== results?.analysis_id ? latest : null;
  const otherDraftCaptures = Object.values(analysisView.drafts).filter(({ capture }) =>
    capture.analysis_id !== results?.analysis_id && capture.analysis_id !== newer?.analysis_id);
  const savedReview = Object.entries(analysisView.drafts[results?.analysis_id]?.reviews ?? {}).at(-1);
  const initialReview = savedReview ? { incidentId: savedReview[0], page: savedReview[1].page } : null;
  const view = VIEWS.find(({ id }) => id === activeTab);

  // Apply theme class
  useEffect(() => {
    document.documentElement.setAttribute("data-theme", theme);
    try { localStorage.setItem("netra-theme", theme); } catch { /* ignore */ }
  }, [theme]);

  const checkApi = useCallback(async (signal) => {
    const t0 = performance.now();
    try {
      const timeout = AbortSignal.timeout(3000);
      const requestSignal = signal ? AbortSignal.any([signal, timeout]) : timeout;
      const response = await fetch(`${API_URL}/health`, { signal: requestSignal });
      const health = await readResponse(response);
      if (signal?.aborted) return;
      setApiStatus(health.detector_ready ? "online" : "degraded");
      setApiLatency(Math.round(performance.now() - t0));
      setAdvertisedUploadLimit(health.managed_job_max_upload_bytes ?? null);
    } catch {
      if (signal?.aborted) return;
      setApiStatus("offline");
      setApiLatency(null);
    }
  }, []);

  useEffect(() => {
    const controller = new AbortController();
    const poll = () => void checkApi(controller.signal);
    poll();
    const timer = setInterval(poll, 8000);
    return () => {
      controller.abort();
      clearInterval(timer);
    };
  }, [checkApi]);

  useEffect(() => {
    if (apiStatus !== "online") return;
    const controller = new AbortController();
    fetch(`${API_URL}/samples`, { signal: controller.signal })
      .then(readResponse)
      .then((data) => { if (Array.isArray(data) && !controller.signal.aborted) setSamples(data); })
      .catch(() => {});
    return () => controller.abort();
  }, [apiStatus]);

  useEffect(() => {
    if (!simRunning || activeTab !== "simulator") return;
    const controller = new AbortController();
    let timer;
    const fetchStream = async () => {
      try {
        const response = await fetch(`${API_URL}/simulate-stream`, {
          signal: AbortSignal.any([controller.signal, AbortSignal.timeout(5000)]),
        });
        const data = await readResponse(response);
        if (controller.signal.aborted) return;
        setSimTelemetry({
          throughput_mbps: data.throughput_mbps,
          packets_per_second: data.packets_per_second,
          active_connections: data.active_connections,
        });
        const nowStr = new Date().toLocaleTimeString("en-GB", { hour12: false });
        setSimThroughputHistory(prev => [...prev.slice(-14), { time: nowStr, mbps: data.throughput_mbps }]);
        setSimFlows(prev => [...(data.flows || []), ...prev].slice(0, 50));
      } catch {
        // A failed poll leaves the last successful telemetry visible.
      } finally {
        if (!controller.signal.aborted) timer = setTimeout(fetchStream, 1600);
      }
    };
    fetchStream();
    return () => {
      controller.abort();
      clearTimeout(timer);
    };
  }, [activeTab, simRunning]);

  const evaluation = results?.evaluation;
  const binaryEvaluation = results?.generalization_evaluation;
  const binarySignal = results?.evaluation_summary?.signals?.binary_classifier;
  const behavioralFindings = results?.behavioral_findings;

  const selectFile = (candidate) => {
    if (!candidate) return;
    if (retry && candidate.name !== retry.filename) {
      setFile(null);
      setFileError({ name: candidate.name, message: "Choose the original " + retry.filename + " file or select a different capture." });
      return;
    }
    if (!/\.(csv|pcap|pcapng|pcap10)$/i.test(candidate.name)) {
      setFile(null);
      setFileError({ name: candidate.name, message: "Choose a CSV, PCAP, PCAPNG, or PCAP10 file." });
      return;
    }
    if (!candidate.size || (limit != null && candidate.size > limit)) {
      setFile(null);
      setFileError({
        name: candidate.name,
        message: candidate.size ? `Choose a file of ${limit / (1024 * 1024)} MiB or less.` : "The capture is empty.",
      });
      return;
    }
    setFile(candidate);
    setFileError(null);
  };

  const handleAnalyzeUpload = async () => {
    if (!file || busy || apiStatus !== "online") return;
    setFileError(null);
    setExportError(null);
    const accepted = await submit(file, retry);
    if (accepted && retry) setRetryTarget((current) => current === retry ? null : current);
  };

  const prepareUploadRetry = (item) => {
    if (busy) return;
    setRetryTarget(item);
    setFile((current) => current?.name === item.filename ? current : null);
    setFileError(null);
    captureInputRef.current?.focus();
  };

  const clearUploadRetry = () => {
    setRetryTarget(null);
    setFile(null);
    setFileError(null);
    captureInputRef.current?.focus();
  };

  const handleImportFeed = (snapshot, operatorToken) => {
    setFileError(null);
    setExportError(null);
    return submitFeed(snapshot, operatorToken);
  };

  const navigate = (tab) => {
    activeTabRef.current = tab;
    setActiveTab(tab);
    window.scrollTo({ top: 0, behavior: "instant" });
  };

  const inspectSignal = (signal) => {
    setInitialSignal(signal);
    navigate("forensics");
  };

  const traceFlow = (flow, incident) => {
    if (!traceAvailable || !Number.isSafeInteger(flow.flow_number) || flow.flow_number < 1) return;
    setInvestigation((previous) => ({
      ...(incident ?? (trace?.flowNumber === flow.flow_number ? trace : null)),
      analysisId: results.analysis_id,
      flowNumber: flow.flow_number,
      visit: (previous?.visit ?? 0) + 1,
    }));
    navigate("replay");
    mainRef.current?.focus({ preventScroll: true });
  };

  const openLinkedEvidence = (tab) => {
    if (tab === "forensics") setInitialSignal("all");
    setInvestigation((previous) => previous && { ...previous, visit: previous.visit + 1 });
    navigate(tab);
    mainRef.current?.focus({ preventScroll: true });
  };

  const clearInvestigation = () => {
    setInvestigation(null);
    mainRef.current?.focus({ preventScroll: true });
  };

  const openStoryWorkspace = (workspace) => {
    if (workspace === "forensics") inspectSignal("all");
    else navigate(workspace);
    mainRef.current?.focus({ preventScroll: true });
  };

  const viewAnalysis = (capture) => {
    setExportError(null);
    if (capture.analysis_id !== results?.analysis_id) setInvestigation(null);
    setAnalysisView((view) => ({ ...view, viewed: capture }));
    mainRef.current?.focus({ preventScroll: true });
  };

  const openHistoryResult = (capture) => {
    viewAnalysis(capture);
    requestAnimationFrame(() => {
      if (activeTabRef.current === "console") document.getElementById("capture-findings")?.focus();
    });
  };

  const updateHistoryRetention = async (id, seconds) => {
    const updated = await historyRequest("/jobs/" + encodeURIComponent(id) + "/retention", {
      method: "PATCH",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ seconds }),
    });
    updateResultRetention(updated);
    return updated;
  };

  const deleteHistoryResult = async (id) => {
    try {
      await historyRequest("/jobs/" + encodeURIComponent(id) + "/result", { method: "DELETE" });
    } catch (error) {
      if (![404, 410].includes(error.status)) throw error;
    }
    forgetResult(id);
    setAnalysisView((view) => {
      const remainingLatest = view.latest?.job_id === id ? null : view.latest;
      const drafts = { ...view.drafts };
      delete drafts[id];
      return {
        ...view, drafts, latest: remainingLatest,
        viewed: view.viewed?.job_id === id ? remainingLatest : view.viewed,
      };
    });
    setInvestigation((current) => current?.analysisId === id ? null : current);
    setRetryTarget((current) => current?.id === id ? null : current);
  };

  // Export results CSV
  const handleExportCSV = async () => {
    if (!results?.download_url) return;
    const link = document.createElement("a");
    const url = `${API_URL}${results.download_url}`;
    let objectUrl;
    setExportError(null);
    try {
      if (results.job_id) {
        const response = await fetch(url, { headers: getAuthHeaders() });
        if (!response.ok) throw new Error("This export is no longer available. Run the capture again.");
        objectUrl = URL.createObjectURL(await response.blob());
      }
    } catch (error) {
      setExportError(error.message || "The export could not be downloaded.");
      return;
    }
    link.href = objectUrl ?? url;
    link.download = `netra_detection_${results.analysis_id || "report"}.csv`;
    document.body.appendChild(link);
    link.click();
    document.body.removeChild(link);
    if (objectUrl) setTimeout(() => URL.revokeObjectURL(objectUrl), 60_000);
  };

  return (
    <div ref={lightingRoot}>
      <SignalCursor />
      {/* ── TOPBAR NAVIGATION ── */}
      <header className="topbar">
        <div className="brand-section">
          <div className="brand-logo-badge">
            <Eye size={20} />
          </div>
          <div>
            <div className="brand-title">
              {APP_NAME}
            </div>
          </div>
        </div>

        <nav className="nav-tabs" aria-label="Workspace">
          {VIEWS.map(({ id, name, icon: Icon }) => (
            <button
              key={id}
              className={`tab-btn ${activeTab === id ? "active" : ""}`}
              aria-current={activeTab === id ? "page" : undefined}
              onClick={() => id === "forensics" ? inspectSignal("all") : navigate(id)}
            >
              <Icon size={15} aria-hidden="true" /> {name}
            </button>
          ))}
        </nav>

        {/* Right Status Meta */}
        <div className="topbar-right">
          <button
            className={`api-status-pill ${apiStatus}`}
            onClick={() => void checkApi()}
            title="Click to re-ping API"
          >
            <span className="status-dot-pulse" />
            {API_STATUS_LABELS[apiStatus]}{apiLatency != null && <span className="api-latency">{apiLatency} ms</span>}
          </button>

          <Clock />

          <button
            className="theme-toggle-btn"
            onClick={() => setTheme(t => t === "dark" ? "light" : "dark")}
            aria-label={theme === "dark" ? "Use light theme" : "Use dark theme"}
          >
            {theme === "dark" ? <Sun size={16} /> : <Moon size={16} />}
          </button>
        </div>
      </header>

      {/* ── APP BODY ── */}
      <main className="app-container" ref={mainRef} tabIndex={-1}>

        {activeTab !== "console" && busy && <JobProgress job={job} progress={progress} onCancel={cancel} />}
        {(newer || otherDraftCaptures.length > 0) && (
          <section className="analysis-job-progress" aria-label="Available capture findings">
            {newer && <>
              <p className="analysis-job-note" role="status">New findings are ready for {newer.filename}.</p>
              <button type="button" className="inspect-flow-btn analysis-cancel-button" onClick={() => viewAnalysis(newer)}>
                Open latest findings
              </button>
            </>}
            {otherDraftCaptures.map(({ capture }) => (
              <div key={capture.analysis_id}>
                <p className="analysis-job-note">Unsaved review for {capture.filename}</p>
                <button type="button" className="inspect-flow-btn" aria-label={`Return to review for ${capture.filename}`} onClick={() => {
                  viewAnalysis(capture);
                  navigate("incidents");
                }}>Return to review</button>
              </div>
            ))}
          </section>
        )}
        {exportError && <p className="analysis-job-note" role="alert">{exportError}</p>}
        {activeTab !== "console" && (
          <div className="view-intro panel-enter" key={activeTab}>
            <h1>{view.name}</h1>
            <p>{view.description}</p>
          </div>
        )}
        {trace && ["incidents", "replay", "forensics"].includes(activeTab) && (
          <InvestigationTrail filename={results.filename} trace={trace} position={position}
            activeTab={activeTab} onNavigate={openLinkedEvidence} onClear={clearInvestigation} />
        )}

        {/* ── 1. DETECTION CONSOLE TAB ── */}
        {activeTab === "console" && (
          <div className="panel-enter">
            <CaptureHero scanning={busy} captureId={results?.analysis_id} />

            <section className="upload-grid-row" id="capture-upload" aria-label="Analyze a capture" tabIndex={-1}>
              <label
                className={`dropzone-box ${file ? "has-file" : ""} ${dragging ? "is-dragging" : ""}`}
                data-motion-surface
                data-cursor="scan"
                onDragEnter={(event) => {
                  if (busy || !event.dataTransfer.types.includes("Files")) return;
                  event.preventDefault();
                  dragDepth.current += 1;
                  setDragging(true);
                }}
                onDragOver={(event) => {
                  event.preventDefault();
                  event.dataTransfer.dropEffect = busy ? "none" : "copy";
                }}
                onDragLeave={() => {
                  dragDepth.current = Math.max(0, dragDepth.current - 1);
                  if (dragDepth.current === 0) setDragging(false);
                }}
                onDrop={(event) => {
                  event.preventDefault();
                  dragDepth.current = 0;
                  setDragging(false);
                  if (!busy) selectFile(event.dataTransfer.files[0]);
                }}
              >
                <input
                  type="file"
                  accept=".csv,.pcap,.pcapng,.pcap10"
                  ref={captureInputRef}
                  aria-label="Choose a network capture"
                  disabled={busy}
                  onChange={(event) => {
                    selectFile(event.target.files[0]);
                    event.target.value = "";
                  }}
                />
                <span className="dropzone-icon-circle" key={file ? "file" : "empty"}>
                  {file ? <FileText size={24} /> : <Upload size={24} />}
                </span>
                <span className="dropzone-title">
                  {dragging ? "Drop to select this capture" : file?.name ?? "Choose a network capture"}
                </span>
                <span className="dropzone-subtitle">
                  {file
                    ? `${captureSize(file.size)} · Click to replace`
                    : `Drag a file here or browse your device${limit == null ? "" : ` · Up to ${limit / (1024 * 1024)} MiB`}`}
                </span>
              </label>

              <div className="upload-action-card" data-processing={busy}>
                <h2 className="action-title">Analyze capture</h2>
                <p className="action-desc">
                  {apiStatus === "online"
                    ? "Analysis runs in the background. Results are private to this browser session."
                    : apiStatus === "checking"
                    ? "Checking detector readiness…"
                    : "Connect to a running API with models loaded to analyze a capture."}
                </p>
                <button
                  type="button"
                  className="run-detection-btn"
                  data-cursor="scan"
                  onClick={handleAnalyzeUpload}
                  disabled={!file || busy || apiStatus !== "online"}
                >
                  {busy ? <RefreshCw size={16} className="spin" /> : <Zap size={16} />}
                  {busy ? "Analyzing…" : retry ? "Retry upload" : "Run analysis"}
                </button>
                {!interrupted && <JobProgress job={job} progress={progress} onCancel={cancel} />}
                {(interrupted || retry) && (
                  <div className="capture-upload-retry">
                    <p role="status">{retry
                      ? "Select the original " + retry.filename + " file. The full file will be uploaded again for this analysis."
                      : interrupted.filename + " was interrupted before it finished uploading."}</p>
                    {retry
                      ? <button type="button" className="inspect-flow-btn" disabled={busy}
                        onClick={clearUploadRetry}>Use a different capture</button>
                      : interrupted.submission_source === "upload" && interrupted.submission_id &&
                        <button type="button" className="inspect-flow-btn" onClick={() => prepareUploadRetry(interrupted)}>Retry interrupted upload</button>}
                  </div>
                )}
                {!busy && results && (
                  <a className="capture-findings-link" href="#capture-findings" data-cursor="inspect">
                    {showingEarlierResults ? "View previous findings" : "View findings"} <ArrowDown size={15} aria-hidden="true" />
                  </a>
                )}
              </div>
            </section>

            {error && (
              <div className="threat-verdict-card danger" role="alert">
                <div className="verdict-left-meta">
                  <div className="verdict-icon-container"><AlertTriangle size={24} /></div>
                  <div>
                    <h2 className="verdict-heading">Could not analyze {error.name}</h2>
                    <p className="verdict-summary-text">{error.message}</p>
                  </div>
                </div>
              </div>
            )}

            <CaptureHistory hasSession={hasSession} request={historyRequest} activeJob={job} viewedJobId={results?.job_id}
              busy={busy} onOpen={openHistoryResult} onFollow={followJob} onRetry={prepareUploadRetry}
              onRetention={updateHistoryRetention} onDelete={deleteHistoryResult} />

            {results && (
              <>
                {showingEarlierResults && <p className="analysis-job-note">Previous findings · {results.filename}</p>}
                <CaptureOverview
                  key={results.analysis_id}
                  results={results}
                  onExport={handleExportCSV}
                  onInspect={inspectSignal}
                  onCompare={() => navigate("evaluation")}
                  onReviewIncidents={() => navigate("incidents")}
                  onReplay={() => navigate("replay")}
                />
                {!results.revision && <>
                  <CaptureQuality key={results.analysis_id} results={results} />
                  <CaptureModelComparison results={results} />
                </>}
              </>
            )}

            {apiStatus === "online" && samples.length > 0 && (
              <section className="benchmarks-strip" aria-labelledby="sample-captures-title">
                <div className="benchmarks-strip-header">
                  <h2 className="benchmarks-title" id="sample-captures-title">
                    <Flame size={16} /> Sample captures
                  </h2>
                  <span className="benchmarks-note">Synthetic fixtures for trying the pipeline</span>
                </div>
                <div className="samples-button-row">
                  {samples.map((sample) => {
                    const route = `/jobs/samples/${encodeURIComponent(sample.id)}`;
                    const processing = pendingCapture?.route === route;
                    return (
                      <button
                        key={sample.id}
                        className="sample-card-btn"
                        data-motion-surface
                        data-cursor="scan"
                        data-processing={processing}
                        onClick={() => {
                          setFileError(null);
                          setExportError(null);
                          void submitSample(sample.id, sample.name);
                          const uploadPanel = document.getElementById("capture-upload");
                          uploadPanel?.focus({ preventScroll: true });
                          uploadPanel?.scrollIntoView({ block: "start" });
                        }}
                        disabled={busy}
                      >
                        <span className="sample-btn-name">{sample.name}</span>
                        <span className="sample-btn-tag">
                          {processing && <RefreshCw size={11} className="spin" aria-hidden="true" />}
                          {processing ? "Processing" : sample.attack_type}
                        </span>
                      </button>
                    );
                  })}
                </div>
              </section>
            )}
            <PipelineStory onOpenWorkspace={openStoryWorkspace} />
          </div>
        )}

        {/* ── 2. MODEL EVALUATION & CONFUSION MATRIX TAB ── */}
        {activeTab === "evaluation" && (
          <div className="panel-enter">
            <Suspense fallback={<p className="evidence-message" role="status">Loading decision review…</p>}>
              <EvaluationReview results={results} apiBase={API_URL} getAuthHeaders={getAuthHeaders}
                onChooseCapture={() => navigate("console")} />
            </Suspense>
            <ModelComparisonWorkspace apiBase={API_URL} results={results} onChooseCapture={() => navigate("console")} />
            <details className="comparison-history">
              <summary>Earlier evaluation and detector policy</summary>
            <CaptureModelComparison results={results} />
            <DetectionPolicy results={results} onInspectDisagreement={() => inspectSignal("disagreement")} />
            <ModelBenchmark />
            <EvaluationRun results={results} />
            {evaluation ? (
              <div>
                <h2 className="chart-card-title">Random Forest class evaluation</h2>
                <div className="chart-card-subtitle">
                  {results.filename} · {evaluation.evaluated_rows.toLocaleString()} labeled flows
                </div>
                {Object.keys(evaluation.unsupported_actual_label_counts ?? {}).length > 0 && (
                  <p className="chart-card-subtitle">
                    Labels outside the Random Forest class set · {Object.entries(evaluation.unsupported_actual_label_counts)
                      .map(([label, count]) => `${label} (${count.toLocaleString()})`).join(", ")}
                  </p>
                )}
                {/* Metric Summary Cards */}
                <div className="evaluation-summary-grid">
                  <div className="eval-metric-card">
                    <div className="eval-metric-label">Overall Accuracy</div>
                    <div className="eval-metric-val">{(evaluation.accuracy * 100).toFixed(2)}%</div>
                  </div>
                  <div className="eval-metric-card">
                    <div className="eval-metric-label">Balanced Accuracy</div>
                    <div className="eval-metric-val">{(evaluation.balanced_accuracy * 100).toFixed(2)}%</div>
                  </div>
                  <div className="eval-metric-card">
                    <div className="eval-metric-label">Macro F1-Score</div>
                    <div className="eval-metric-val">{(evaluation.f1_macro * 100).toFixed(2)}%</div>
                  </div>
                  <div className="eval-metric-card">
                    <div className="eval-metric-label">Macro Precision</div>
                    <div className="eval-metric-val">{(evaluation.precision_macro * 100).toFixed(2)}%</div>
                  </div>
                  <div className="eval-metric-card">
                    <div className="eval-metric-label">Macro Recall</div>
                    <div className="eval-metric-val">{(evaluation.recall_macro * 100).toFixed(2)}%</div>
                  </div>
                </div>

                {/* Interactive Confusion Matrix */}
                <div className="confusion-matrix-box">
                  <div className="chart-card-title">Confusion Matrix Heatmap</div>
                  <div className="chart-card-subtitle">
                    Random Forest predictions compared with ground-truth labels
                  </div>

                  <div className="cm-table-wrap">
                    <table className="cm-table">
                      <thead>
                        <tr>
                          <th>Actual \ Predicted</th>
                          {evaluation.classes.map(c => (
                            <th key={c}>{c}</th>
                          ))}
                        </tr>
                      </thead>
                      <tbody>
                        {evaluation.classes.map((actualClass, rowIdx) => (
                          <tr key={actualClass}>
                            <th>{actualClass}</th>
                            {evaluation.classes.map((predClass, colIdx) => {
                              const count = evaluation.confusion_matrix?.[rowIdx]?.[colIdx] ?? 0;
                              const isDiag = rowIdx === colIdx;
                              return (
                                <td
                                  key={predClass}
                                  className={
                                    count === 0 ? "cm-cell-zero"
                                    : isDiag ? "cm-cell-diag"
                                    : "cm-cell-off"
                                  }
                                >
                                  {count.toLocaleString()}
                                </td>
                              );
                            })}
                          </tr>
                        ))}
                      </tbody>
                    </table>
                  </div>
                </div>

                {/* Classification Report Table */}
                {evaluation.classification_report && (
                  <div className="forensics-card" style={{ marginTop: 24 }}>
                    <div className="chart-card-title">Per-Class Classification Report</div>
                    <div className="chart-card-subtitle">Detailed breakdown of Precision, Recall, and F1-Score per attack family:</div>
                    <div className="data-table-wrap" style={{ marginTop: 12 }}>
                      <table className="forensics-table">
                        <thead>
                          <tr>
                            <th>Class Family</th>
                            <th>Precision</th>
                            <th>Recall</th>
                            <th>F1-Score</th>
                            <th>Support (Samples)</th>
                          </tr>
                        </thead>
                        <tbody>
                          {Object.entries(evaluation.classification_report)
                            .filter(([k]) => !["accuracy", "macro avg", "weighted avg"].includes(k))
                            .map(([cls, metrics]) => (
                              <tr key={cls}>
                                <td><strong>{cls}</strong></td>
                                <td>{(metrics.precision * 100).toFixed(2)}%</td>
                                <td>{(metrics.recall * 100).toFixed(2)}%</td>
                                <td>{(metrics["f1-score"] * 100).toFixed(2)}%</td>
                                <td>{metrics.support?.toLocaleString()}</td>
                              </tr>
                            ))}
                        </tbody>
                      </table>
                    </div>
                  </div>
                )}
              </div>
            ) : (
              <div className="forensics-card" style={{ textAlign: "center", padding: "64px 24px" }}>
                <BarChart2 size={48} color="var(--accent)" style={{ marginBottom: 16 }} />
                <h3 style={{ fontFamily: "var(--sora)", fontSize: 18, marginBottom: 8 }}>
                  No Ground-Truth Evaluation in Current Capture
                </h3>
                <p style={{ color: "var(--text-3)", maxWidth: 600, margin: "0 auto 24px", lineHeight: 1.6 }}>
                  To calculate a rigorous academic Confusion Matrix, Precision, Recall, and F1-Score, the input file must contain an actual <code>Label</code> column (such as the CIC-IDS2017 dataset).
                </p>
                <button
                  className="export-csv-btn"
                  onClick={() => navigate("console")}
                >
                  <Upload size={14} /> Upload a labeled CSV
                </button>
              </div>
            )}
            {binaryEvaluation && (
              <section className="forensics-card" aria-labelledby="binary-evaluation-title">
                <h2 className="chart-card-title" id="binary-evaluation-title">Binary classifier evaluation</h2>
                <p className="chart-card-subtitle">{binaryEvaluation.evaluated_rows.toLocaleString()} labeled flows evaluated</p>
                <div className="evaluation-summary-grid">
                  {[
                    ["Balanced accuracy", !binarySignal || (binarySignal.attack_recall != null &&
                      binarySignal.benign_false_positive_rate != null) ? binaryEvaluation.balanced_accuracy : null],
                    ["Attack precision", binarySignal ? binarySignal.attack_precision : binaryEvaluation.precision_attack],
                    ["Attack recall", binarySignal ? binarySignal.attack_recall : binaryEvaluation.recall_attack],
                    ["Attack F1", !binarySignal || binarySignal.attack_recall != null ? binaryEvaluation.f1_attack : null],
                  ].map(([title, value]) => (
                    <div className="eval-metric-card" key={title}>
                      <div className="eval-metric-label">{title}</div>
                      <div className="eval-metric-val">{Number.isFinite(value) ? `${(value * 100).toFixed(2)}%` : "Unavailable"}</div>
                    </div>
                  ))}
                </div>
              </section>
            )}
            </details>
          </div>
        )}

        {/* ── 3. 3-LAYER HYBRID ARCHITECTURE TAB ── */}
        {activeTab === "architecture" && (
          <div className="panel-enter">
            <div className="architecture-layers-grid">
              <section className="layer-card">
                <span className="layer-num-badge">Known classes</span>
                <h2 className="layer-title">Random Forest</h2>
                <p className="layer-desc">Predicts a traffic label from the model’s trained class set.</p>
              </section>
              <section className="layer-card">
                <span className="layer-num-badge">Binary evidence</span>
                <h2 className="layer-title">Binary classifier</h2>
                <p className="layer-desc">An optional model flags flows whose attack score exceeds its saved threshold.</p>
              </section>
              <section className="layer-card">
                <span className="layer-num-badge">Outlier evidence</span>
                <h2 className="layer-title">Isolation Forest</h2>
                <p className="layer-desc">Flags statistically unusual flows for analyst review.</p>
              </section>
              <section className="layer-card">
                <span className="layer-num-badge">Behavioral evidence</span>
                <h2 className="layer-title">Minute-window rules</h2>
                <p className="layer-desc">Groups flows into fixed minute windows to flag source bursts, multiport activity, and unanswered traffic arriving at a target.</p>
              </section>
            </div>

            {/* Live Behavioral Findings Details */}
            {behavioralFindings && (
              <div className="forensics-card">
                <div className="chart-card-title">Active Behavioral Analysis Findings</div>
                <div className="chart-card-subtitle">
                  Classification: <strong>{behavioralFindings.classification || "No behavioral signals observed"}</strong>
                </div>

                <div className="kpi-grid" style={{ marginTop: 16 }}>
                  <KpiCard
                    title="Target Flood Flows"
                    rawValue={behavioralFindings.target_flood_flow_count || 0}
                    subtitle="Flows in matched target windows"
                    tone={behavioralFindings.target_flood_flow_count > 0 ? "danger" : "ok"}
                    icon={Flame}
                    onInspect={() => inspectSignal("target")}
                  />
                  <KpiCard
                    title="High-Rate Multiport Events"
                    rawValue={behavioralFindings.high_rate_multiport_event_count || 0}
                    subtitle="Source windows above both thresholds"
                    tone={behavioralFindings.high_rate_multiport_event_count > 0 ? "warn" : "ok"}
                    icon={Network}
                    onInspect={() => inspectSignal("multiport")}
                  />
                  <KpiCard
                    title="Source Burst Events"
                    rawValue={behavioralFindings.source_burst_event_count || 0}
                    subtitle="Source windows above the flow threshold"
                    tone={behavioralFindings.source_burst_event_count > 0 ? "warn" : "ok"}
                    icon={Activity}
                    onInspect={() => inspectSignal("source")}
                  />
                </div>
              </div>
            )}
          </div>
        )}

        {/* ── 4. REAL-TIME STREAM SIMULATOR TAB ── */}
        {activeTab === "simulator" && (
          <div className="simulator-panel panel-enter">
            <div className="sim-controls-bar">
              <div>
                <div className="chart-card-title">Synthetic telemetry</div>
                <div className="chart-card-subtitle">Displays generated throughput, connection counts, and example flow labels.</div>
              </div>
              <div className="sim-btn-group">
                <div className="sim-stat-chips">
                  <div className="sim-chip">
                    <span className="sim-chip-val">{simTelemetry.throughput_mbps} Mbps</span>
                    <span className="sim-chip-label">Bandwidth</span>
                  </div>
                  <div className="sim-chip">
                    <span className="sim-chip-val">{simTelemetry.packets_per_second.toLocaleString()}</span>
                    <span className="sim-chip-label">Packets / Sec</span>
                  </div>
                  <div className="sim-chip">
                    <span className="sim-chip-val">{simTelemetry.active_connections}</span>
                    <span className="sim-chip-label">Connections</span>
                  </div>
                </div>

                <button
                  className={`sim-toggle-btn ${simRunning ? "running" : ""}`}
                  onClick={() => setSimRunning(r => !r)}
                >
                  {simRunning ? <Square size={14} /> : <Play size={14} />}
                  {simRunning ? "Pause Simulation" : "Start Live Simulation"}
                </button>
              </div>
            </div>

            <Suspense fallback={<p role="status">Loading throughput chart…</p>}>
              <ThroughputChart history={simThroughputHistory} />
            </Suspense>

            {/* Live streaming packet table */}
            <div className="data-table-wrap">
              <table className="live-stream-table">
                <thead>
                  <tr>
                    <th>Timestamp</th>
                    <th>Flow ID</th>
                    <th>Source IP</th>
                    <th>Destination Port</th>
                    <th>Protocol</th>
                    <th>Predicted Classification</th>
                    <th>Anomaly</th>
                    <th>Attack Probability</th>
                  </tr>
                </thead>
                <tbody>
                  {simFlows.length > 0 ? (
                    simFlows.slice(0, 16).map((f, i) => (
                      <tr key={f.flow_id || i}>
                        <td>{f.timestamp}</td>
                        <td><code>{f.flow_id}</code></td>
                        <td>{f.source_ip}</td>
                        <td>:{f.destination_port}</td>
                        <td>{f.protocol === 6 ? "TCP" : "UDP"}</td>
                        <td>
                          <span className={`status-badge ${f.predicted_class !== "BENIGN" ? "danger" : "ok"}`}>
                            {f.predicted_class}
                          </span>
                        </td>
                        <td>
                          {f.is_anomaly ? (
                            <span className="status-badge warn">ANOMALY</span>
                          ) : (
                            <span style={{ color: "var(--text-5)" }}>—</span>
                          )}
                        </td>
                        <td>{(f.attack_probability * 100).toFixed(1)}%</td>
                      </tr>
                    ))
                  ) : (
                    <tr>
                      <td colSpan="8" style={{ textAlign: "center", padding: "32px 0", color: "var(--text-4)" }}>
                        Click &quot;Start Live Simulation&quot; above to begin streaming synthetic packet flows.
                      </td>
                    </tr>
                  )}
                </tbody>
              </table>
            </div>
          </div>
        )}

        {activeTab === "casebook" && (
          <Casebook currentCapture={results} trace={trace} replayPosition={linkedReplay}
            request={casebookRequest} onChooseCapture={() => navigate("console")} />
        )}

        {activeTab === "lifecycle" && (
          <ModelLifecycleWorkspace apiBase={API_URL} results={results} readResponse={readResponse}
            getAuthHeaders={getAuthHeaders} onOpenCasebook={() => navigate("casebook")} />
        )}

        {activeTab === "integrations" && (
          <IntegrationsWorkspace apiBase={API_URL} results={results} getAuthHeaders={getAuthHeaders}
            busy={busy} detectorReady={apiStatus === "online"} jobError={jobError}
            onSubmit={handleImportFeed} onAccepted={() => navigate("console")} readResponse={readResponse} />
        )}

        {activeTab === "replay" && !position.loading && (
          <ReplayWorkspace key={traceVisit} apiBase={API_URL} results={results} investigation={linkedReplay}
            getAuthHeaders={results?.job_id ? getAuthHeaders : undefined} onChooseCapture={() => navigate("console")} />
        )}

        {activeTab === "incidents" && (
          <IncidentWorkspace key={traceVisit} apiBase={API_URL} results={results} investigation={trace}
            getAuthHeaders={results?.job_id ? getAuthHeaders : undefined} onChooseCapture={() => navigate("console")}
            onTraceFlow={traceAvailable ? traceFlow : undefined}
            initialReview={initialReview}
            getReviewDraft={(incidentId) => reviewDraft(analysisView, results.analysis_id, incidentId)}
            onReviewDraftChange={(incidentId, draft) => setAnalysisView((view) => setReviewDraft(view, results, incidentId, draft))} />
        )}

        {activeTab === "forensics" && (
          <FlowEvidence
            key={traceVisit}
            apiBase={API_URL}
            getAuthHeaders={results?.job_id ? getAuthHeaders : undefined}
            results={results}
            initialSignal={initialSignal}
            trackedFlowNumber={trace?.flowNumber}
            onTraceFlow={traceAvailable ? traceFlow : undefined}
            onExport={handleExportCSV}
            onChooseCapture={() => navigate("console")}
          />
        )}

        <footer className="site-footer">
          <span className="footer-copy">{APP_NAME} · Network intrusion detection research</span>
        </footer>

      </main>
    </div>
  );
}
