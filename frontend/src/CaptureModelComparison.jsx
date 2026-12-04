import { useState } from "react";
import { BarChart3 } from "lucide-react";
import "./CaptureModelComparison.css";

const MODELS = [
  ["random_forest", "Random Forest"],
  ["linear_regression", "Linear Regression"],
  ["deep_learning", "Deep Learning"],
];
const count = new Intl.NumberFormat();
const percent = new Intl.NumberFormat(undefined, { style: "percent", maximumFractionDigits: 2 });

function validRate(value) {
  return Number.isFinite(value) && value >= 0 && value <= 1;
}

function formatCount(value) {
  return Number.isSafeInteger(value) && value >= 0 ? count.format(value) : "Unavailable";
}

function ComparisonCoverage({ coverage }) {
  return (
    <dl className="capture-comparison-coverage" aria-label="Capture comparison coverage">
      <div><dt>Input flows</dt><dd>{formatCount(coverage.total_rows)}</dd></div>
      <div><dt>Scored flows</dt><dd>{formatCount(coverage.scored_rows)}</dd></div>
      <div><dt>Labeled flows</dt><dd>{formatCount(coverage.labeled_rows)}</dd></div>
      <div><dt>Evaluated flows</dt><dd>{formatCount(coverage.evaluated_rows)}</dd></div>
    </dl>
  );
}

function ModelChart({ name, model, index, showAccuracy }) {
  const evaluation = model.evaluation;
  const predictions = model.predicted_benign + model.predicted_attack;
  const value = showAccuracy ? evaluation.accuracy : predictions > 0 ? model.predicted_attack / predictions : null;
  const interval = evaluation?.accuracy_interval_95;
  const hasInterval = Array.isArray(interval) && interval.length === 2 && interval.every(validRate);

  return (
    <article className="capture-model-chart" data-mode={showAccuracy ? "accuracy" : "predictions"}>
      <h3>{name}</h3>
      <div className="capture-model-value">
        <strong>{validRate(value) ? percent.format(value) : "Unavailable"}</strong>
        <span>{showAccuracy ? "Accuracy" : "Predicted attack share"}</span>
      </div>
      {validRate(value) && <>
        <div className="capture-model-bar" aria-hidden="true" style={{ "--plot-delay": `${index * 65}ms` }}>
          <span style={{ "--plot-share": `${value * 100}%` }} />
        </div>
        <div className="capture-model-axis" aria-hidden="true"><span>0%</span><span>50%</span><span>100%</span></div>
      </>}
      {showAccuracy ? (
        <dl className="capture-model-stats">
          <div><dt>Evaluated flows</dt><dd>{formatCount(evaluation.evaluated_rows)}</dd></div>
          {hasInterval && (
            <div><dt>95% accuracy interval</dt><dd>{percent.format(interval[0])}–{percent.format(interval[1])}</dd></div>
          )}
          <div><dt>Attack recall</dt><dd>{validRate(evaluation.attack_recall) ? percent.format(evaluation.attack_recall) : "Unavailable"}</dd></div>
        </dl>
      ) : (
        <dl className="capture-model-stats capture-model-classes">
          <div><dt>Predicted attack</dt><dd>{formatCount(model.predicted_attack)}</dd></div>
          <div><dt>Predicted benign</dt><dd>{formatCount(model.predicted_benign)}</dd></div>
        </dl>
      )}
    </article>
  );
}

function ComparisonCharts({ report }) {
  const [predictionsSelected, setPredictionsSelected] = useState(false);
  const models = MODELS.map(([key, fallback]) => {
    const model = report.models?.[key];
    return { key, name: model?.label ?? fallback, model };
  });
  if (models.some(({ model }) => !model)) {
    return <p className="capture-comparison-note" role="status">The comparison for this capture is incomplete. Run the analysis again.</p>;
  }

  const hasAccuracy = report.labeled_flows > 0 && models.every(({ model }) => validRate(model.evaluation?.accuracy));
  const showAccuracy = hasAccuracy && !predictionsSelected;
  const coverage = report.coverage ?? {
    total_rows: report.total_flows,
    scored_rows: report.total_flows,
    labeled_rows: report.labeled_flows,
    evaluated_rows: models[0].model.evaluation?.evaluated_rows ?? (report.labeled_flows === 0 ? 0 : null),
  };

  return (
    <>
      <div className="capture-comparison-controls">
        <p className="capture-comparison-note">
          {hasAccuracy
            ? "Accuracy uses the labeled flows evaluated by each model."
            : report.labeled_flows === 0 ? "Accuracy unavailable. No scored flows have ground-truth labels." : "Accuracy unavailable for this comparison."}
        </p>
        {hasAccuracy && (
          <div className="capture-comparison-toggle" role="group" aria-label="Comparison chart metric">
            <button type="button" aria-pressed={showAccuracy} onClick={() => setPredictionsSelected(false)}>Accuracy</button>
            <button type="button" aria-pressed={!showAccuracy} onClick={() => setPredictionsSelected(true)}>Predictions</button>
          </div>
        )}
      </div>
      <ComparisonCoverage coverage={coverage} />
      <div className="capture-comparison-grid">
        {models.map(({ key, name, model }, index) => (
          <ModelChart key={key} name={name} model={model} index={index} showAccuracy={showAccuracy} />
        ))}
      </div>
    </>
  );
}

export default function CaptureModelComparison({ results }) {
  if (!results) return null;

  const report = results.capture_model_comparison;

  return (
    <section className="forensics-card capture-model-comparison" aria-labelledby="capture-model-comparison-title">
      <header className="capture-comparison-heading">
        <span className="capture-comparison-icon"><BarChart3 size={22} aria-hidden="true" /></span>
        <div>
          <h2 id="capture-model-comparison-title">Capture model comparison</h2>
          <p><strong>{results.filename}</strong> · {count.format(results.total_flows)} analyzed flows · Phase 5.2 models</p>
        </div>
      </header>
      {report?.status === "available" ? (
        <ComparisonCharts key={results.analysis_id} report={report} />
      ) : <>
        <p className="capture-comparison-note capture-comparison-unavailable" role="status">
          {report?.message ?? report?.reason ?? "Run a new analysis to see the three model results for this capture."}
        </p>
        {report?.coverage && <ComparisonCoverage coverage={report.coverage} />}
      </>}
    </section>
  );
}
