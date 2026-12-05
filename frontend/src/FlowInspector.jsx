import { useEffect, useRef } from "react";
import { ArrowRight, Clock3, X } from "lucide-react";
import { matchesSignal } from "./detection.mjs";
import { BEHAVIORS, binaryScore, endpoint, flowLabel, observed, sharedFeatureExclusionLabel } from "./evidence-utils.mjs";

function Fact({ label, value }) {
  return <div className="modal-feature-item"><dt className="feature-key">{label}</dt><dd className="feature-val">{observed(value)}</dd></div>;
}

function Signal({ name, headline, detail, tone }) {
  return (
    <div className="evidence-inspector-signal">
      <div><h4>{name}</h4><span className={`status-badge ${tone ?? ""}`}>{headline}</span></div>
      {detail && <p>{detail}</p>}
    </div>
  );
}

export default function FlowInspector({ flow, provenance, onClose, onTrace, showPrimary = typeof flow.is_primary_model_alert === "boolean",
  comparisonPair }) {
  const dialogRef = useRef(null);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog.open) dialog.showModal();
  }, []);

  const rfClass = flow.predicted_class ?? flow.predicted_label;
  const score = binaryScore(flow);
  const threshold = provenance?.thresholds?.binary_classifier;
  const anomaly = flow.is_anomaly;
  const primary = flow.is_primary_model_alert;
  const behaviors = BEHAVIORS.filter(([flag]) => flow[flag]).map(([, label]) => label);
  const reasons = typeof flow.behavioral_indicators === "string" && flow.behavioral_indicators !== "none"
    ? flow.behavioral_indicators : null;
  // A flow identifier is an extractor key and can be long. Keep the capture row number prominent.
  const externalId = flow.flow_number != null ? (flow.flow_id ?? flow.flow_identifier) : null;
  const verdict = flow.decision_label ?? flow.hybrid_status;
  const explanation = flow.decision_explanation;
  const imputed = flow.imputed_feature_count;
  const sharedExclusion = flow.shared_feature_exclusion;
  const durationUnitUnavailable = sharedExclusion?.startsWith("duration_unit_");
  const timestamp = observed(flow.timestamp);
  const revisionObservation = Boolean(flow.flow_ref);
  const forwardPackets = revisionObservation ? flow.total_forward_packets : flow.forward_packet_count;
  const backwardPackets = revisionObservation ? flow.total_backward_packets : flow.backward_packet_count;
  const duration = revisionObservation ? flow.flow_duration : flow.flow_duration_us;
  const missingPacketCounts = forwardPackets == null || backwardPackets == null;
  const showCoverageNote = timestamp === "Unavailable" || observed(flow.source_ip) === "Unavailable" ||
    observed(flow.destination_ip) === "Unavailable" || missingPacketCounts || imputed > 0 || sharedExclusion;

  return (
    <dialog ref={dialogRef} className="modal-card flow-dialog evidence-inspector" aria-labelledby="flow-inspector-title" onClose={onClose}>
      <div className="modal-header">
        <div>
          <p className="evidence-eyebrow">{flowLabel(flow)}</p>
          <h2 className="modal-title" id="flow-inspector-title">Flow evidence</h2>
          {externalId != null && <p className="flow-inspector-id">{externalId}</p>}
        </div>
        <form method="dialog"><button className="theme-toggle-btn" aria-label="Close flow evidence"><X size={16} aria-hidden="true" /></button></form>
      </div>
      <div className="evidence-inspector-body">
        {onTrace && (
          <button type="button" className="inspect-flow-btn flow-inspector-trace" onClick={() => {
            dialogRef.current?.close();
            onTrace();
          }}>
            <Clock3 size={16} aria-hidden="true" /> Trace in Replay
          </button>
        )}
        {verdict && (
          <section className="evidence-inspector-verdict" aria-label="Analysis decision">
            <h3>{verdict}</h3>
            {explanation && <p>{explanation}</p>}
          </section>
        )}
        {comparisonPair && (
          <section aria-labelledby="flow-review-title">
            <h3 id="flow-review-title">Compared decisions</h3>
            <dl className="evidence-flow-facts">
              <Fact label={comparisonPair.active} value={decisionLabel(flow.active_alert)} />
              <Fact label={comparisonPair.challenger} value={decisionLabel(flow.challenger_alert)} />
              <Fact label="Ground truth" value={flow.actual_class_for_evaluation ?? "Unlabeled"} />
            </dl>
          </section>
        )}
        <section aria-labelledby="observed-flow-title">
          <h3 id="observed-flow-title">Observed flow</h3>
          <div className="evidence-endpoints">
            <div><span>Source</span><code>{endpoint(flow.source_ip, flow.source_port)}</code></div>
            <ArrowRight size={18} aria-hidden="true" />
            <div><span>Destination</span><code>{endpoint(flow.destination_ip, flow.destination_port)}</code></div>
          </div>
          <dl className="evidence-flow-facts">
            <Fact label="Capture timestamp (UTC)" value={flow.timestamp} />
            <Fact label="IP protocol" value={flow.protocol} />
            <Fact label="Duration (µs)" value={durationUnitUnavailable ? null : duration?.toLocaleString()} />
            <Fact label="Forward packets" value={forwardPackets?.toLocaleString()} />
            <Fact label="Backward packets" value={backwardPackets?.toLocaleString()} />
            {!comparisonPair && flow.actual_class_for_evaluation != null &&
              <Fact label="Provided evaluation label" value={flow.actual_class_for_evaluation} />}
          </dl>
        </section>
        {revisionObservation ? <section aria-labelledby="observation-provenance-title">
          <h3 id="observation-provenance-title">Observation provenance</h3>
          <dl className="evidence-flow-facts">
            <Fact label="Sensor" value={flow.source_id} />
            <Fact label="Available at (UTC)" value={flow.availability_time} />
            <Fact label="Source segment SHA-256" value={flow.segment_sha256} />
            <Fact label="Row in source segment" value={flow.segment_ordinal} />
          </dl>
          {flow.late && <p>This observation became available after the previous revision.</p>}
        </section> : <section aria-labelledby="flow-signals-title">
          <h3 id="flow-signals-title">{comparisonPair ? "Recorded detector signals" : "Why this flow was shown"}</h3>
          {!comparisonPair && flow.model_disagreement != null && (
            <p className={`evidence-inspector-comparison ${flow.model_disagreement ? "has-disagreement" : ""}`}>
              {flow.model_disagreement
                ? "Random Forest and the binary classifier disagree on attack versus benign."
                : "Random Forest and the binary classifier agree on attack versus benign."}
            </p>
          )}
          <div className="evidence-inspector-signals">
            {showPrimary && <Signal name="Primary detector"
              headline={primary === true ? "Alert" : primary === false ? "No alert" : "Unscored"}
              tone={primary === true ? "warn" : primary === false ? "ok" : undefined} />}
            <Signal name="Random Forest" headline={observed(rfClass)}
              tone={rfClass ? (matchesSignal(flow, "known") ? "danger" : "ok") : undefined}
              detail={rfClass && "Predicts a known traffic class."} />
            <Signal name="Binary classifier" headline={score == null ? "Unavailable" : matchesSignal(flow, "binary") ? "Flagged" : "No alert flag"}
              tone={score != null && matchesSignal(flow, "binary") ? "warn" : undefined}
              detail={score != null && `Score ${(score * 100).toFixed(1)}%${Number.isFinite(threshold) ? ` · Alert threshold ${(threshold * 100).toFixed(1)}%` : ""}`} />
            <Signal name="Isolation Forest" headline={anomaly == null ? "Unavailable" : anomaly ? "Anomaly" : "No anomaly flag"}
              tone={anomaly ? "warn" : undefined}
              detail={Number.isFinite(flow.anomaly_score) && `Anomaly score ${flow.anomaly_score.toFixed(3)}`} />
            <Signal name="Behavioral rules" headline={behaviors.length ? behaviors.join(" · ") : "No rule flag"}
              tone={behaviors.length ? "warn" : undefined} detail={reasons} />
          </div>
        </section>}
        {showCoverageNote && (
          <section className="evidence-inspector-limits" aria-label="Data limitations">
            <h3>Data limits</h3>
            {timestamp === "Unavailable" && <p>This flow has no usable capture timestamp.</p>}
            {missingPacketCounts && <p>This flow is missing a usable forward or backward packet count.</p>}
            {(observed(flow.source_ip) === "Unavailable" || observed(flow.destination_ip) === "Unavailable") &&
              <p>A missing source or destination can limit the behavioral evidence for this flow.</p>}
            {imputed > 0 && <p>Random Forest preprocessing filled {imputed.toLocaleString()} feature values for this flow.</p>}
            {sharedExclusion && <p>Shared feature exclusion · {sharedFeatureExclusionLabel(sharedExclusion)}</p>}
          </section>
        )}
      </div>
    </dialog>
  );
}

function decisionLabel(alert) {
  if (alert == null) return "Unscored";
  return alert ? "Alert" : "No alert";
}
