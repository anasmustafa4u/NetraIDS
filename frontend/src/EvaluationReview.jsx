import { useId, useState } from "react";
import { GitCompareArrows } from "lucide-react";
import { FlowTable, PageControls, RequestState } from "./FlowEvidence.jsx";
import FlowInspector from "./FlowInspector.jsx";
import useEvidencePage, { analysisPath } from "./useEvidencePage.js";
import "./EvaluationReview.css";

const DISAGREEMENT = "evaluation/disagreement";
const PAGE_SIZE = 25;
const CATEGORIES = [
  ["both_alert", "Both alert"],
  ["active_only", "Active only"],
  ["challenger_only", "Challenger only"],
  ["neither", "Neither"],
];
const PREVIEW_METRICS = [
  ["missed_attacks", "Missed attacks"],
  ["false_alerts", "False alerts"],
  ["false_alerts_per_10000_benign", "False alerts per 10,000 benign flows"],
];
const number = new Intl.NumberFormat(undefined, { maximumFractionDigits: 3 });

function count(value) {
  return Number.isFinite(value) ? number.format(value) : "Unavailable";
}

function falseAlertRate(value) {
  return value > 0 && value < 0.001 ? `<${number.format(0.001)}` : count(value);
}

function Counts({ items }) {
  return <dl className="review-counts">
    {items.map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{count(value)}</dd></div>)}
  </dl>;
}

function ReviewPopulation({ population, active, challenger }) {
  return (
    <div className="review-population">
      <Counts items={[
        ["Capture flows", population.total_rows],
        ["Flows with both decisions", population.paired_rows],
        ["Unscored by one or both", population.unscored_rows],
        ["Labeled paired flows", population.paired_labeled_rows],
        ["Unlabeled paired flows", population.paired_unlabeled_rows],
        ["Unlabeled in capture", population.unlabeled_rows],
      ]} />
      <details className="review-provenance">
        <summary>Population and policy fingerprints</summary>
        <dl>
          <div><dt>Capture SHA-256</dt><dd><code>{population.capture_sha256 ?? "Unavailable"}</code></dd></div>
          <div><dt>Policy SHA-256</dt><dd><code>{population.policy_sha256 ?? "Unavailable"}</code></dd></div>
          {[active, challenger].map((model) => (
            <div key={model.id}><dt>{model.label} artifact SHA-256</dt>
              <dd><code>{model.artifact_sha256 ?? "Unavailable"}</code></dd>
              {model.cutoff && <dd>Saved cutoff <code>{model.cutoff.operator} {String(model.cutoff.value)}</code></dd>}
            </div>
          ))}
        </dl>
      </details>
    </div>
  );
}

function CategoryFlows({ results, apiBase, getAuthHeaders, pair, labels, category, title, id }) {
  const [page, setPage] = useState(0);
  const [inspected, setInspected] = useState(null);
  const request = useEvidencePage(analysisPath(apiBase, results, DISAGREEMENT, {
    ...pair, category, limit: PAGE_SIZE, offset: page * PAGE_SIZE,
  }), getAuthHeaders);
  const current = request.data?.page;
  return (
    <section id={id} className="review-flows" aria-labelledby={`${id}-title`}>
      <h3 id={`${id}-title`}>{title} flows</h3>
      <RequestState request={request} label="supporting flows" />
      {current?.total === 0 && <p className="evidence-message">No flows in this category.</p>}
      {current?.total > 0 && (
        <FlowTable rows={current.rows} start={current.offset} comparisonPair={labels}
          fullCapture inspectedFlow={inspected} onInspect={setInspected} />
      )}
      <PageControls label="decision evidence" noun="flows" page={page} pageSize={PAGE_SIZE}
        total={current?.total ?? null} onChange={setPage} keepControls hideEmpty />
      {inspected && (
        <FlowInspector flow={inspected} provenance={results.evidence_summary?.provenance}
          comparisonPair={labels} onClose={() => setInspected(null)} />
      )}
    </section>
  );
}

function CutoffMetrics({ data }) {
  const { population, saved, preview } = data;
  return (
    <div className="review-preview-result" role="region" aria-label="Cutoff preview results">
      <Counts items={[
        ["Paired flows", population.paired_rows],
        ["Labeled pairs with a challenger score", population.evaluated_rows],
        ["Benign flows evaluated", population.benign_rows],
        ["Attack flows evaluated", population.attack_rows],
      ]} />
      <table className="review-preview-table">
        <thead><tr>
          <th scope="col">Metric</th>
          <th scope="col">Saved <code>{data.operator} {String(data.saved_cutoff)}</code></th>
          <th scope="col">Preview <code>{data.operator} {String(data.cutoff)}</code></th>
        </tr></thead>
        <tbody>
          {PREVIEW_METRICS.map(([name, label]) => (
            <tr key={name}><th scope="row">{label}</th>
              <td>{falseAlertRate(saved[name])}</td><td>{falseAlertRate(preview[name])}</td></tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

function CutoffPreview({ results, apiBase, getAuthHeaders, pair, challenger, allowed, labeled }) {
  const [submitted, setSubmitted] = useState(null);
  const request = useEvidencePage(submitted == null ? null : analysisPath(apiBase, results, "evaluation/cutoff-preview", {
    ...pair, cutoff: submitted,
  }), getAuthHeaders);
  const cutoff = challenger.cutoff;
  let unavailable = "Cutoff preview requires an approved development capture and labeled pairs with finite challenger scores.";
  if (!labeled) unavailable = "Cutoff preview requires ground-truth labels on flows with both decisions.";
  else if (!cutoff) unavailable = "Choose a challenger with a recorded score and cutoff.";
  return (
    <section className="review-budget" aria-labelledby="cutoff-preview-title">
      <h3 id="cutoff-preview-title">Alert-budget preview</h3>
      {!allowed || !cutoff ? <p className="review-note">{unavailable}</p> : (
        <>
          <p className="review-note">Preview a challenger cutoff on this capture’s labeled pairs with a recorded score.</p>
          <form className="review-preview-form" onSubmit={(event) => {
            event.preventDefault();
            const value = event.currentTarget.elements.cutoff.valueAsNumber;
            if (Number.isFinite(value)) setSubmitted(value);
          }}>
            <label>Challenger cutoff
              <input name="cutoff" type="number" step="any" defaultValue={cutoff.value} required />
            </label>
            <button type="submit" className="export-csv-btn">Preview cutoff</button>
          </form>
          <RequestState request={request} label="cutoff preview" />
          {request.data && <CutoffMetrics data={request.data} />}
        </>
      )}
    </section>
  );
}

function PairedReview({ results, apiBase, getAuthHeaders, initial }) {
  const [selectedPair, setSelectedPair] = useState(null);
  const [category, setCategory] = useState(null);
  const evidenceId = useId();
  const pair = selectedPair ?? { active: initial.active, challenger: initial.challenger };
  const pairRequest = useEvidencePage(selectedPair ? analysisPath(apiBase, results, DISAGREEMENT, pair) : null, getAuthHeaders);
  const report = selectedPair ? pairRequest.data : initial;
  const active = initial.models.find((model) => model.id === pair.active);
  const challenger = initial.models.find((model) => model.id === pair.challenger);
  if (!active || !challenger) return <p className="review-note">This capture has fewer than two recorded decision policies.</p>;
  const labels = { active: active.label, challenger: challenger.label };
  const title = CATEGORIES.find(([name]) => name === category)?.[1];

  function select(role, id) {
    const other = role === "active" ? "challenger" : "active";
    const next = { ...pair, [role]: id };
    if (id === pair[other]) next[other] = pair[role];
    setSelectedPair(next.active === initial.active && next.challenger === initial.challenger ? null : next);
    setCategory(null);
  }

  return (
    <>
      <div className="review-pair">
        {[["active", "Active policy"], ["challenger", "Challenger policy"]].map(([role, label]) => (
          <label key={role}>{label}
            <select value={pair[role]} onChange={(event) => select(role, event.target.value)}>
              {initial.models.map((model) => <option key={model.id} value={model.id}>{model.label}</option>)}
            </select>
          </label>
        ))}
      </div>
      <RequestState request={pairRequest} label="paired decisions" />
      {report?.population && (
        <>
          <ReviewPopulation population={report.population} active={active} challenger={challenger} />
          <div className="review-categories" role="group" aria-label="Recorded decision categories">
            {CATEGORIES.map(([name, label]) => (
              <button type="button" className="review-category" key={name} data-review-category={name}
                aria-pressed={category === name} aria-controls={category === name ? evidenceId : undefined}
                onClick={() => setCategory(category === name ? null : name)}>
                <span>{label}</span><strong>{count(report.counts?.[name])}</strong>
              </button>
            ))}
          </div>
          {category && <CategoryFlows key={category} id={evidenceId} results={results} apiBase={apiBase}
            getAuthHeaders={getAuthHeaders} pair={pair} labels={labels} category={category} title={title} />}
          <CutoffPreview key={JSON.stringify(pair)} results={results} apiBase={apiBase}
            getAuthHeaders={getAuthHeaders} pair={pair} challenger={challenger}
            allowed={report.cutoff_preview_allowed} labeled={report.population.paired_labeled_rows > 0} />
        </>
      )}
    </>
  );
}

export default function EvaluationReview({ results, apiBase, getAuthHeaders, onChooseCapture }) {
  const recorded = Boolean(results?.job_id && results.evidence_summary?.evaluation_review);
  const request = useEvidencePage(recorded ? analysisPath(apiBase, results, DISAGREEMENT) : null, getAuthHeaders);
  return (
    <section className="forensics-card evaluation-review" aria-labelledby="evaluation-review-title">
      <div className="comparison-title">
        <span className="comparison-icon"><GitCompareArrows size={21} aria-hidden="true" /></span>
        <div>
          <h2 id="evaluation-review-title">Model disagreement and alert-budget review</h2>
          {results?.filename && <p className="review-note">{results.filename}</p>}
        </div>
      </div>
      {!results && <p className="review-note">Analyze a capture to compare its recorded decisions.{" "}
        <button type="button" className="inspect-flow-btn" onClick={onChooseCapture}>Choose a capture</button></p>}
      {results && !recorded && <p className="review-note">Analyze this capture again to record the paired decisions.</p>}
      <RequestState request={request} label="decision policies" />
      {request.data && <PairedReview key={results.job_id} results={results} apiBase={apiBase}
        getAuthHeaders={getAuthHeaders} initial={request.data} />}
    </section>
  );
}
