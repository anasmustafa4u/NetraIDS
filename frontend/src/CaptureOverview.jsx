import { useEffect, useRef, useState } from "react";
import {
  Activity,
  AlertTriangle,
  ArrowDown,
  ArrowUpRight,
  BarChart3,
  ClipboardCheck,
  ClipboardList,
  Clock3,
  Download,
  Eye,
  Flame,
  Network,
  ShieldAlert,
  ShieldCheck,
  Upload,
} from "lucide-react";
import { summarizeDetection } from "./detection.mjs";
import NetworkRadar from "./NetworkRadar.jsx";

export function CaptureHero({ scanning, captureId, preview = false }) {
  return (
    <section className="hero-header-card" data-motion-surface data-cursor-surface="dark">
      <div className="hero-signal-field" aria-hidden="true">
        <span /><span /><span /><span />
      </div>
      <div className="hero-copy">
        <span className="hero-kicker"><Activity size={15} /> Network intrusion detection</span>
        <h1 className="hero-headline">
          <span className="hero-title-line"><span>Network</span></span>{" "}
          <span className="hero-title-line"><span className="hero-gradient-text">capture analysis</span></span>
        </h1>
        <p className="hero-subtitle">
          {preview
            ? "See how network captures become flow evidence, incidents, and replay."
            : "Analyze a capture for known attack classes, statistical anomalies, and unusual network behavior."}
        </p>
        {!preview && <div className="hero-capabilities" aria-label="Supported file formats">
          <span>CSV</span><span>PCAP</span><span>PCAPNG</span><span>PCAP10</span>
        </div>}
        <div className="hero-actions">
          {!preview && <a href="#capture-upload" className="hero-capture-link" data-cursor="scan">
            <Upload size={16} aria-hidden="true" /> Analyze a capture
          </a>}
          <a href="#pipeline-story" className="hero-story-link" data-cursor="scroll">
            Follow the detection pipeline <ArrowDown size={15} aria-hidden="true" />
          </a>
        </div>
      </div>
      <div className="hero-radar" aria-hidden="true">
        <div className="radar-depth">
          <div className="radar-orbit radar-orbit-outer" />
          <div className="radar-orbit radar-orbit-inner" />
          <div className="radar-spark radar-spark-top" />
          <div className="radar-spark radar-spark-bottom" />
          <div className="radar-screen">
            <NetworkRadar scanning={scanning} captureId={captureId} />
          </div>
        </div>
      </div>
    </section>
  );
}

export function KpiCard({ title, rawValue, subtitle, tone = "", icon: Icon, onInspect }) {
  return (
    <div className={`kpi-card ${tone}`} data-motion-surface>
      <div className="kpi-top-row">
        <span className="kpi-title">{title}</span>
        {Icon && <span className="kpi-icon-pill"><Icon size={14} /></span>}
      </div>
      <div className="kpi-value-number">{rawValue?.toLocaleString() ?? "—"}</div>
      <div className="kpi-subtext">{subtitle}</div>
      {onInspect && rawValue > 0 && (
        <button type="button" className="inspect-flow-btn" data-cursor="inspect" onClick={onInspect}>
          Inspect flows <ArrowUpRight size={13} />
        </button>
      )}
    </div>
  );
}

function ClassDistribution({ counts, benign, known }) {
  const classes = Object.entries(counts ?? {})
    .filter(([label]) => label.trim().toUpperCase() !== "BENIGN")
    .sort(([, a], [, b]) => b - a);
  const peak = classes[0]?.[1] ?? 1;
  const benignShare = benign + known > 0 ? 100 * benign / (benign + known) : 0;

  return (
    <div className="charts-two-col">
      <section className="chart-card-box">
        <h3 className="chart-card-title">Known attack predictions</h3>
        {classes.length > 0 ? (
          <ul className="class-bars">
            {classes.map(([label, count]) => (
              <li key={label}>
                <div><span>{label}</span><strong>{count.toLocaleString()}</strong></div>
                <progress aria-label={label} value={count} max={peak} />
              </li>
            ))}
          </ul>
        ) : <p className="chart-card-subtitle">Random Forest reported zero non-benign predictions.</p>}
      </section>
      <section className="chart-card-box">
        <h3 className="chart-card-title">Random Forest class mix</h3>
        <div className="class-mix-track" aria-hidden="true">
          <span style={{ width: `${benignShare}%` }} />
        </div>
        <dl className="class-mix-legend">
          <div><dt><span className="class-mix-dot benign" />Benign class</dt><dd>{benign.toLocaleString()}</dd></div>
          <div><dt><span className="class-mix-dot" />Attack classes</dt><dd>{known.toLocaleString()}</dd></div>
        </dl>
      </section>
    </div>
  );
}

export default function CaptureOverview({ results, onExport, onInspect, onCompare, onReviewIncidents, onReplay }) {
  const findingsRef = useRef(null);
  const [visible, setVisible] = useState(false);
  const signals = summarizeDetection(results);
  const { tone, title, label } = signals.verdict;
  const VerdictIcon = { danger: ShieldAlert, warn: AlertTriangle, ok: ShieldCheck }[tone];
  const total = results.total_flows;
  const investigation = results.behavioral_findings;
  const targetEvents = investigation?.target_flood_events?.length ?? 0;
  const sourceEvents = results.source_burst_event_count ?? 0;
  const hasPreviewScore = results.results?.some(
    (row) => row.generalized_attack_probability != null || row.binary_classifier_score != null,
  );
  const binaryAvailable = results.evidence_summary?.provenance?.binary_available
    ?? Boolean(hasPreviewScore || signals.binary > 0);
  const primary = signals.primary;

  useEffect(() => {
    if (typeof IntersectionObserver === "undefined") return;
    const observer = new IntersectionObserver((entries) => {
      if (entries.some((entry) => entry.isIntersecting)) {
        setVisible(true);
        observer.disconnect();
      }
    }, { threshold: 0.12 });
    observer.observe(findingsRef.current);
    return () => observer.disconnect();
  }, []);

  if (results.revision) {
    const revision = results.revision;
    return (
      <section id="capture-findings" aria-labelledby="capture-findings-title" tabIndex={-1}
        className="capture-findings" ref={findingsRef} data-visible={visible}>
        <div className="threat-verdict-card">
          <div>
            <h2 className="verdict-heading" id="capture-findings-title">Recorded observations</h2>
            <p className="verdict-summary-text">
              <strong>{results.filename}</strong> · {total.toLocaleString()} flows · {revision.late_flows.toLocaleString()} late
            </p>
            <p className="verdict-summary-text">
              Available through <time dateTime={revision.as_of}>{revision.as_of.replace("T", " ").replace("Z", " UTC")}</time>.
              {" "}Detector scores are unavailable for this revision.
            </p>
          </div>
          <div className="capture-review-actions">
            <button type="button" className="export-csv-btn open-evidence-btn" onClick={() => onInspect("all")}>
              <Eye size={16} aria-hidden="true" /> Open flow evidence
            </button>
            {results.evidence_summary?.replay?.total_windows > 0 && onReplay && (
              <button type="button" className="export-csv-btn open-evidence-btn" onClick={onReplay}>
                <Clock3 size={16} aria-hidden="true" /> Replay capture
              </button>
            )}
            <button type="button" className="export-csv-btn" onClick={onExport}>
              <Download size={16} aria-hidden="true" /> Export CSV
            </button>
          </div>
        </div>
      </section>
    );
  }

  return (
    <section
      id="capture-findings"
      aria-labelledby="capture-findings-title"
      tabIndex={-1}
      className="capture-findings"
      ref={findingsRef}
      data-visible={visible}
    >
      <div className={`threat-verdict-card ${tone}`}>
        <div className="verdict-left-meta">
          <div className="verdict-icon-container"><VerdictIcon size={24} aria-hidden="true" /></div>
          <div>
            <div className="verdict-header-row">
              <h2 className="verdict-heading" id="capture-findings-title">{title}</h2>
              <span className="verdict-chip">{label}</span>
            </div>
            <p className="verdict-summary-text">
              <strong>{results.filename}</strong> · {total.toLocaleString()} flows analyzed
              {primary
                ? primary.eligible != null && <> · {primary.eligible.toLocaleString()} scored by primary detector</>
                : signals.flagged != null && <> · {signals.flagged.toLocaleString()} flagged by models</>}
            </p>
          </div>
        </div>
        <div className="capture-review-actions">
          {results.evidence_summary?.replay?.total_windows > 0 && onReplay && (
            <button type="button" className="export-csv-btn open-evidence-btn" data-cursor="inspect" onClick={onReplay}>
              <Clock3 size={16} aria-hidden="true" /> Replay capture
            </button>
          )}
          {results.evidence_summary?.incidents && onReviewIncidents && (
            <button type="button" className="export-csv-btn open-evidence-btn" data-cursor="inspect" onClick={onReviewIncidents}>
              <ClipboardList size={16} aria-hidden="true" /> Review incidents
            </button>
          )}
          <button type="button" className="export-csv-btn" onClick={onCompare}>
            <BarChart3 size={16} aria-hidden="true" /> Compare models
          </button>
          <a href="#capture-quality" className="export-csv-btn capture-quality-link">
            <ClipboardCheck size={16} aria-hidden="true" /> Capture quality
          </a>
          <button type="button" className="export-csv-btn open-evidence-btn" data-cursor="inspect" onClick={() => onInspect("all")}>
            <Eye size={16} aria-hidden="true" /> Open flow evidence
          </button>
          {results.download_url && (
            <button type="button" className="export-csv-btn" onClick={onExport}>
              <Download size={16} aria-hidden="true" /> Export CSV
            </button>
          )}
        </div>
      </div>

      <div className={primary ? "kpi-grid has-primary" : "kpi-grid"}>
        {primary && <KpiCard title="Primary detector alerts" rawValue={primary.alerts} icon={ShieldAlert}
          subtitle={primary.unscored != null ? `${primary.unscored.toLocaleString()} unscored of ${total.toLocaleString()} flows` : "Scoring coverage unavailable"}
          tone={primary.alerts > 0 ? "danger" : ""} onInspect={() => onInspect("primary")} />}
        <KpiCard title="Known attack classes" rawValue={signals.known} icon={ShieldAlert}
          subtitle="Random Forest non-benign predictions" tone={signals.known ? "danger" : ""}
          onInspect={() => onInspect("known")} />
        <KpiCard title="Binary attack signals" rawValue={binaryAvailable ? signals.binary : null} icon={Activity}
          subtitle={binaryAvailable ? "Binary classifier above threshold" : "Binary scorer unavailable"}
          tone={signals.binary ? "warn" : ""} onInspect={() => onInspect("binary")} />
        <KpiCard title="Statistical anomalies" rawValue={signals.anomalies} icon={Eye}
          subtitle="Isolation Forest outliers" tone={signals.anomalies ? "warn" : ""}
          onInspect={() => onInspect("anomaly")} />
        <KpiCard title="Source-minute events" rawValue={sourceEvents} icon={Network}
          subtitle={`${signals.sourceBurst.toLocaleString()} flows in matched windows`}
          tone={sourceEvents ? "warn" : ""} onInspect={() => onInspect("source")} />
        <KpiCard title="Target flood events" rawValue={targetEvents} icon={Flame}
          subtitle={`${signals.targetFlood.toLocaleString()} flows in matched windows`}
          tone={targetEvents ? "warn" : ""} onInspect={() => onInspect("target")} />
      </div>
      <ClassDistribution counts={results.class_counts} benign={signals.benign} known={signals.known} />
    </section>
  );
}
