import { useState } from "react";
import { ArrowDownToLine, BarChart3, HardDrive, Rows3 } from "lucide-react";
import {
  comparisonFilename, falseAlertScale, formatComparisonRate, isRate, predictionDistribution,
} from "./model-comparison.mjs";
import { sharedFeatureExclusionLabel } from "./evidence-utils.mjs";
import useEvidencePage from "./useEvidencePage.js";
import "./ModelComparisonWorkspace.css";

const SCOPES = [["development_benchmark", "Development benchmark", HardDrive], ["upload", "Current capture", Rows3]];
const ROLE = { primary: "Primary", candidate: "Candidate", baseline: "Baseline" };
const METRICS = [
  ["accuracy", "Accuracy", "labeled_rows", "labeled flows"],
  ["attack_recall", "Attack recall", "attack_rows", "labeled attack flows"],
  ["benign_false_positive_rate", "Benign false-alert rate", "benign_rows", "labeled benign flows"],
];
const POLICY_COMPONENTS = { random_forest: "Random Forest", binary_classifier: "Binary classifier", isolation_forest: "Isolation Forest" };

function count(value) {
  return Number.isSafeInteger(value) && value >= 0 ? value.toLocaleString() : "Unavailable";
}

function countDifference(total, subset) {
  return Number.isSafeInteger(total) && Number.isSafeInteger(subset) && subset >= 0 && subset <= total
    ? total - subset : null;
}

function words(value) {
  return typeof value === "string" ? value.replaceAll("_", " ") : "";
}

function downloadableReport(report, scope) {
  return report?.schema_version === 1 && report.scope === scope && Array.isArray(report.models)
    && (report.status === "available" || report.status === "unavailable");
}

function download(report) {
  const blob = new Blob([`${JSON.stringify(report, null, 2)}\n`], { type: "application/json" });
  const url = URL.createObjectURL(blob);
  const link = document.createElement("a");
  link.href = url;
  link.download = comparisonFilename(report);
  document.body.append(link);
  link.click();
  link.remove();
  window.setTimeout(() => URL.revokeObjectURL(url), 1000);
}

function Digest({ label, value, empty = "Unavailable" }) {
  return <div><dt>{label}</dt><dd>{value ? <code>{value}</code> : empty}</dd></div>;
}

function Population({ population, reference, benchmark }) {
  const groups = population.recording_groups;
  const groupCount = Array.isArray(groups) ? groups.length : groups;
  const covered = Number.isSafeInteger(population.total_rows) && population.total_rows > 0 && Number.isSafeInteger(population.eligible_rows)
    ? population.eligible_rows / population.total_rows : null;
  const exclusions = Object.entries(population.exclusions ?? {});
  const facts = [
    ["Input flows", population.total_rows], ["Eligible flows", population.eligible_rows],
    ["Excluded flows", countDifference(population.total_rows, population.eligible_rows)],
    ["Labeled eligible flows", population.labeled_rows],
    ["Unlabeled eligible flows", countDifference(population.eligible_rows, population.labeled_rows)],
    ["Labeled attack flows", population.attack_rows], ["Labeled benign flows", population.benign_rows],
  ];

  return (
    <section className="comparison-population" aria-labelledby="comparison-population-title">
      <div className="comparison-heading">
        <div>
          <h3 id="comparison-population-title">{population.label ?? population.id ?? "Scoring population"}</h3>
          {population.split && <p className="comparison-muted">Split <code>{population.split}</code></p>}
        </div>
        {isRate(covered) && <p className="comparison-coverage">{formatComparisonRate(covered)} eligible</p>}
      </div>
      {isRate(covered) && <progress className="comparison-eligibility" value={covered} max={1} aria-label="Share of input flows eligible for comparison" />}
      <dl className="comparison-facts">
        {facts.map(([title, value]) => <div key={title}><dt>{title}</dt><dd>{count(value)}</dd></div>)}
      </dl>
      {population.eligible_rows === 0 && <p className="comparison-muted">Check the exclusions below for the fields or protocols this capture needs for comparison.</p>}
      <details className="comparison-disclosure">
        <summary>Population identity and exclusions</summary>
        <dl className="comparison-identities">
          {population.id && population.id !== population.sha256 && <div><dt>Population ID</dt><dd><code>{population.id}</code></dd></div>}
          {population.analysis_id && <div><dt>Analysis ID</dt><dd><code>{population.analysis_id}</code></dd></div>}
          <Digest label="Population SHA-256" value={population.sha256} />
          <Digest label="Feature contract SHA-256" value={population.feature_contract_sha256} />
          {reference && <Digest label={benchmark ? "Benchmark receipt SHA-256" : "Calibration selection SHA-256"} value={reference} />}
          {groupCount > 0 && <div><dt>Recording groups</dt><dd>{count(groupCount)}</dd></div>}
        </dl>
        {Array.isArray(groups) && groups.length > 0 && <ul className="comparison-recordings">
          {groups.map((group) => <li key={group}><code>{group}</code></li>)}
        </ul>}
        {exclusions.length > 0 && <dl className="comparison-exclusions">
          {exclusions.map(([reason, rows]) => <div key={reason}><dt>{sharedFeatureExclusionLabel(reason)}</dt><dd>{count(rows)} excluded</dd></div>)}
        </dl>}
      </details>
    </section>
  );
}

function Cutoff({ cutoff }) {
  if (cutoff?.components?.length) return <span className="comparison-cutoff">Combined decision policy</span>;
  if (!Number.isFinite(cutoff?.threshold)) return null;
  return <span className="comparison-cutoff">Cutoff <code>{cutoff.comparison} {String(cutoff.threshold)}</code></span>;
}

function ModelName({ model }) {
  return (
    <>
      <strong>{model.label ?? model.id}</strong>
      {ROLE[model.role] && <span className="comparison-role" data-role={model.role}>{ROLE[model.role]}</span>}
      <Cutoff cutoff={model.cutoff} />
    </>
  );
}

function Rate({ model, metric, scale }) {
  const value = model.metrics?.[metric];
  const interval = model.metrics?.[`${metric}_interval_95`];
  return (
    <div className="comparison-rate" data-metric={metric}>
      <strong>{formatComparisonRate(value)}</strong>
      {isRate(value) && <span className="comparison-bar" aria-hidden="true">
        <span className="comparison-fill" style={{ "--comparison-fill": `${(value / scale) * 100}%` }} />
      </span>}
      {Array.isArray(interval) && interval.length === 2 && interval.every(isRate) && (
        <small>95% interval {interval.map(formatComparisonRate).join("–")}</small>
      )}
    </div>
  );
}

function Metrics({ models, population }) {
  const falseAlertMaximum = falseAlertScale(models);
  return (
    <div className="comparison-table-wrap" role="region" aria-label="Ground-truth model metrics" tabIndex={0}>
      <table className="comparison-table">
        <caption>Accuracy, attack recall, and benign false-alert rate on labeled eligible flows</caption>
        <thead><tr>
          <th scope="col">Model</th>
          {METRICS.map(([metric, title, denominator, unit]) => <th scope="col" key={metric}>
            {title}
            <span>{count(population[denominator])} {unit}</span>
            <span>Bar scale 0–{formatComparisonRate(metric === "benign_false_positive_rate" ? falseAlertMaximum : 1)}</span>
          </th>)}
        </tr></thead>
        <tbody>
          {models.map((model) => <tr key={model.id}>
            <th scope="row"><ModelName model={model} /></th>
            {model.status === "scored" ? METRICS.map(([metric]) => <td key={metric}>
              <Rate model={model} metric={metric} scale={metric === "benign_false_positive_rate" ? falseAlertMaximum : 1} />
            </td>) : <td colSpan={METRICS.length} className="comparison-muted">{model.reason ?? "Scoring unavailable"}</td>}
          </tr>)}
        </tbody>
      </table>
    </div>
  );
}

function Predictions({ models }) {
  return (
    <ul className="comparison-predictions" aria-label="Prediction distribution across eligible flows">
      {models.map((model) => {
        const distribution = model.status === "scored" ? predictionDistribution(model.predictions) : null;
        return (
          <li key={model.id}>
            <div className="comparison-model-name"><ModelName model={model} /></div>
            {distribution ? <div className="comparison-distribution">
              <dl>
                <div><dt>Scored flows</dt><dd>{count(distribution.attack + distribution.benign)}</dd></div>
                <div><dt>Predicted attack</dt><dd>{count(distribution.attack)}</dd></div>
                <div><dt>Predicted benign</dt><dd>{count(distribution.benign)}</dd></div>
              </dl>
              {isRate(distribution.attackShare) && <>
                <div className="comparison-distribution-bar" aria-hidden="true">
                  <span className="comparison-fill" style={{ "--comparison-fill": `${distribution.attackShare * 100}%` }} />
                </div>
                <p className="comparison-muted">{formatComparisonRate(distribution.attackShare)} predicted attack</p>
              </>}
            </div> : <p className="comparison-muted">{model.reason ?? "Prediction counts unavailable"}</p>}
          </li>
        );
      })}
    </ul>
  );
}

function OperatingPoint({ cutoff }) {
  if (!cutoff) return <div><dt>Decision cutoff</dt><dd>Unavailable</dd></div>;
  const components = cutoff.components ?? [];
  return (
    <>
      <div><dt>Decision cutoff</dt><dd>{Number.isFinite(cutoff.threshold)
        ? <code>{cutoff.comparison} {String(cutoff.threshold)}</code>
        : components.length ? "Combined decision policy" : "No numeric cutoff"}</dd></div>
      {cutoff.source && <div><dt>Cutoff source</dt><dd>{words(cutoff.source)} {cutoff.version}</dd></div>}
      {cutoff.sha256 && <Digest label="Cutoff receipt SHA-256" value={cutoff.sha256} />}
      {components.length > 0 && <div>
        <dt>Decision rules</dt>
        <dd>
          <ul className="comparison-rules">
            {components.map(({ id, rule, comparison, threshold }) => <li key={id}>
              <strong>{POLICY_COMPONENTS[id] ?? words(id)}</strong>
              {rule && <span>{rule}</span>}
              {Number.isFinite(threshold) && <code>{comparison} {String(threshold)}</code>}
            </li>)}
          </ul>
        </dd>
      </div>}
    </>
  );
}

function ModelDetails({ models, hasLabels }) {
  return (
    <details className="comparison-disclosure">
      <summary>Model fingerprints and operating points</summary>
      <ul className="comparison-artifacts">
        {models.map((model) => {
          const details = Object.entries(model.artifacts ?? {});
          const matrix = model.metrics?.confusion_matrix;
          const [[tn, fp], [fn, tp]] = hasLabels && Array.isArray(matrix) && matrix.length === 2 && matrix.every(Array.isArray)
            ? matrix : [[], []];
          return (
            <li key={model.id}>
              <h4>{model.label ?? model.id}</h4>
              <dl className="comparison-identities">
                <Digest label="Model artifact SHA-256" value={model.artifact_sha256} empty={model.role === "baseline" ? "No fitted artifact" : undefined} />
                {details.map(([id, artifact]) => <Digest key={id}
                  label={`${artifact?.label ?? artifact?.filename ?? words(id)} SHA-256`}
                  value={typeof artifact === "string" ? artifact : artifact?.sha256} />)}
                {model.score_kind && <div><dt>Score type</dt><dd>{words(model.score_kind)}</dd></div>}
                <OperatingPoint cutoff={model.cutoff} />
                {[tn, fp, fn, tp].every(Number.isSafeInteger) && <div>
                  <dt>Confusion counts</dt><dd>{count(tp)} attacks flagged · {count(fn)} attacks missed · {count(fp)} benign alerts · {count(tn)} benign cleared</dd>
                </div>}
              </dl>
            </li>
          );
        })}
      </ul>
    </details>
  );
}

function Report({ report }) {
  const population = report.population ?? {};
  const models = report.models;
  const hasLabels = population.labeled_rows > 0;
  const hasScores = models.some((model) => model.status === "scored");
  const [view, setView] = useState(hasLabels ? "metrics" : "predictions");
  const showMetrics = view === "metrics" && hasLabels && hasScores;

  return (
    <div className="comparison-report">
      {report.population && <Population population={population} reference={report.reference_sha256} benchmark={report.scope === "development_benchmark"} />}
      {report.note && <p className="comparison-muted">{report.note}</p>}
      {models.length > 0 && (
        <section className="comparison-results" aria-labelledby="comparison-results-title">
          <div className="comparison-heading">
            <h3 id="comparison-results-title">{showMetrics ? "Model performance" : "Model predictions"}</h3>
            {hasLabels && hasScores && <div className="comparison-choices" role="group" aria-label="Comparison view">
              <button type="button" aria-pressed={view === "metrics"} onClick={() => setView("metrics")}>Ground-truth metrics</button>
              <button type="button" aria-pressed={view === "predictions"} onClick={() => setView("predictions")}>Prediction counts</button>
            </div>}
          </div>
          {!hasLabels && <p className="comparison-muted">{population.labeled_rows === 0
            ? "Accuracy unavailable. No eligible flows have ground-truth labels."
            : "Accuracy unavailable. Ground-truth label coverage is unavailable."}</p>}
          {showMetrics ? <Metrics models={models} population={population} /> : <Predictions models={models} />}
          <ModelDetails models={models} hasLabels={hasLabels} />
        </section>
      )}
      {!hasScores && !report.note && <p className="comparison-muted">This report has no scores available for comparison.</p>}
    </div>
  );
}

export default function ModelComparisonWorkspace({ results, apiBase, onChooseCapture, benchmarkReport }) {
  const [scope, setScope] = useState(results?.model_comparison ? "upload" : "development_benchmark");
  const benchmark = useEvidencePage(benchmarkReport ? null : `${apiBase}/models/comparison/benchmark`, undefined, true);
  const isBenchmark = scope === "development_benchmark";
  const candidateReport = isBenchmark ? benchmarkReport ?? benchmark.data : results?.model_comparison;
  const report = downloadableReport(candidateReport, scope) ? candidateReport : null;

  return (
    <section className="forensics-card comparison-workspace" aria-labelledby="comparison-title">
      <header className="comparison-heading">
        <div className="comparison-title">
          <span className="comparison-icon"><BarChart3 size={21} aria-hidden="true" /></span>
          <h2 id="comparison-title">Model comparison</h2>
        </div>
        {report && <button type="button" className="export-csv-btn" onClick={() => download(report)}>
          <ArrowDownToLine size={15} aria-hidden="true" /> Download comparison JSON
        </button>}
      </header>
      {!benchmarkReport && <div className="comparison-choices comparison-scopes" role="group" aria-label="Evidence source">
        {SCOPES.map(([value, label, Icon]) => <button type="button" key={value} aria-pressed={scope === value} onClick={() => setScope(value)}>
          <Icon size={16} aria-hidden="true" /> {label}
        </button>)}
      </div>}
      {report && <Report report={report} key={`${scope}-${report.population?.id}`} />}
      {isBenchmark && benchmark.loading && <p className="comparison-muted" role="status">Loading development benchmark…</p>}
      {isBenchmark && (benchmark.error || (candidateReport && !report)) && (
        <div className="comparison-empty" role="alert">
          <p>The development benchmark could not be loaded.</p>
          <button type="button" className="inspect-flow-btn" onClick={benchmark.retry}>Try again</button>
        </div>
      )}
      {!isBenchmark && !report && <div className="comparison-empty">
        <p>{results ? "This analysis has no comparison report. Analyze the capture again to compare models." : "Analyze a capture to compare model decisions on its eligible flows."}</p>
        <button type="button" className="export-csv-btn" onClick={onChooseCapture}>Go to captures</button>
      </div>}
    </section>
  );
}
