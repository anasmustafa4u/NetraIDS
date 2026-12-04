import { ClipboardCheck } from "lucide-react";
import { sharedFeatureExclusionLabel } from "./evidence-utils.mjs";
import "./CaptureQuality.css";

const MEASUREMENTS = [
  ["flow_duration_us", "Flow duration"],
  ["forward_packets", "Forward packet count"],
  ["backward_packets", "Backward packet count"],
  ["forward_payload_bytes", "Forward payload"],
  ["backward_payload_bytes", "Backward payload"],
  ["packets_per_second", "Packet rate"],
  ["payload_bytes_per_second", "Payload rate"],
];

const SOURCES = {
  csv_contract_assumption: "CSV feature contract assumption",
  csv_declaration: "CSV declaration",
  known_filename: "Recognized original filename",
  pcap_converter: "Packet capture converter",
  upload_filename: "Upload filename",
};

function formatCount(value) {
  return Number.isSafeInteger(value) && value >= 0 ? value.toLocaleString() : "Unavailable";
}

function formatName(value) {
  return value ? SOURCES[value] ?? value.replaceAll("_", " ") : "Unavailable";
}

function Counts({ entries, label }) {
  return (
    <dl className="capture-quality-counts" aria-label={label}>
      {entries.map(([name, value]) => <div key={name}><dt>{name}</dt><dd>{formatCount(value)}</dd></div>)}
    </dl>
  );
}

function Exclusions({ reasons, label }) {
  const entries = Object.entries(reasons ?? {});
  if (!reasons) return <p className="capture-quality-note">Exclusion reasons unavailable.</p>;
  if (entries.length === 0) return <p className="capture-quality-note">No rows excluded.</p>;
  return <Counts label={label} entries={entries.map(([reason, count]) => [sharedFeatureExclusionLabel(reason), count])} />;
}

function Coverage({ labels, replay, endpoints }) {
  const rows = [
    ["Ground-truth labels", labels?.ground_truth, labels?.missing, null],
    ["Replay timestamps", replay?.eligible, replay?.missing_timestamp, replay?.invalid_timestamp],
    ["Source endpoints", endpoints?.source?.observed, endpoints?.source?.missing, endpoints?.source?.invalid],
    ["Destination endpoints", endpoints?.destination?.observed, endpoints?.destination?.missing, endpoints?.destination?.invalid],
  ];

  return (
    <section className="capture-quality-block" aria-labelledby="capture-quality-coverage-title">
      <h3 id="capture-quality-coverage-title">Evidence coverage</h3>
      <table className="capture-quality-table" aria-label="Evidence coverage across analyzed flows">
        <thead><tr><th scope="col">Field</th><th scope="col">Observed</th><th scope="col">Missing</th><th scope="col">Invalid</th></tr></thead>
        <tbody>{rows.map(([field, observed, missing, invalid]) => <tr key={field}>
          <th scope="row">{field}</th><td>{formatCount(observed)}</td><td>{formatCount(missing)}</td><td>{formatCount(invalid)}</td>
        </tr>)}</tbody>
      </table>
      <Counts label="Endpoint pair coverage" entries={[
        ["Both endpoints", endpoints?.both], ["Source only", endpoints?.source_only],
        ["Destination only", endpoints?.destination_only], ["Neither endpoint", endpoints?.neither],
      ]} />
    </section>
  );
}

function Units({ units }) {
  return (
    <section className="capture-quality-block" aria-labelledby="capture-quality-units-title">
      <h3 id="capture-quality-units-title">Duration units</h3>
      <dl className="capture-quality-facts">
        <div><dt>Input</dt><dd>{units?.duration_input ?? "Unavailable"}</dd></div>
        <div><dt>Expected input</dt><dd>{units?.duration_expected ?? "Unavailable"}</dd></div>
        <div><dt>Shared feature output</dt><dd>{units?.duration_normalized ?? "Unavailable"}</dd></div>
        <div><dt>Unit source</dt><dd>{formatName(units?.source)}</dd></div>
      </dl>
      <Counts label="Duration unit coverage" entries={[
        ["Declared unit", units?.declared_rows], ["Assumed unit", units?.assumed_rows],
        ["Unit mismatch", units?.mismatch_rows], ["Unknown unit", units?.unknown_rows],
        ["Conflicting units", units?.conflicting_rows],
      ]} />
    </section>
  );
}

function PredictionCoverage({ labels }) {
  const predictions = Object.entries(labels?.prediction_counts ?? {}).sort(([, first], [, second]) => second - first);
  return (
    <section className="capture-quality-block" aria-labelledby="capture-quality-predictions-title">
      <h3 id="capture-quality-predictions-title">Random Forest predictions</h3>
      {labels?.accuracy_available === false && <p className="capture-quality-note">{labels.ground_truth === 0
        ? "Accuracy unavailable. The capture has no ground-truth labels."
        : "Accuracy unavailable. No predictions could be evaluated against ground truth."}</p>}
      <Counts label="Prediction coverage" entries={[["Predicted flows", labels?.predictions], ["Evaluated flows", labels?.evaluated]]} />
      {predictions.length > 0 && <Counts label="Predictions by class" entries={predictions} />}
    </section>
  );
}

function Measurements({ measurements }) {
  return (
    <details className="capture-quality-disclosure">
      <summary>Feature measurements and observed zero values</summary>
      <p className="capture-quality-note">Observed zeros are included in observed counts. Derived rates use the shared-feature eligible flows.</p>
      <div className="capture-quality-table-scroll" role="region" tabIndex={0} aria-label="Feature measurements">
        <table className="capture-quality-table">
          <thead><tr>
            <th scope="col">Measurement</th><th scope="col">Unit</th><th scope="col">Rows assessed</th>
            <th scope="col">Observed</th><th scope="col">Observed zero</th><th scope="col">Missing</th><th scope="col">Invalid</th>
          </tr></thead>
          <tbody>{MEASUREMENTS.map(([key, field]) => {
            const value = measurements?.[key];
            return <tr key={key}>
              <th scope="row">{field}</th><td>{formatName(value?.unit)}</td><td>{formatCount(value?.total)}</td>
              <td>{formatCount(value?.observed)}</td><td>{formatCount(value?.zero)}</td>
              <td>{formatCount(value?.missing)}</td><td>{formatCount(value?.invalid)}</td>
            </tr>;
          })}</tbody>
        </table>
      </div>
    </details>
  );
}

function Provenance({ provenance }) {
  const parser = provenance?.parser;
  const feature = provenance?.feature_versions;
  const duplicates = provenance?.duplicate_recordings;
  const recordings = provenance?.recordings ?? [];
  const multipleRecordings = provenance?.recording_identity_count > 1;
  const recorded = [
    ["Original recording ID", multipleRecordings ? "See declared recordings" : provenance?.recording_id],
    ["Original recording group", multipleRecordings ? "See declared recordings" : provenance?.recording_group],
    ["Recording ID source", formatName(provenance?.recording_source)], ["Capture format", provenance?.format],
    ["Capture SHA-256", provenance?.sha256], ["Parser", parser?.name], ["Parser version", parser?.version],
    ["Analysis flow contract", parser?.flow_contract_version], ["Extractor", parser?.extractor?.name],
    ["Extractor version", parser?.extractor?.version], ["Extractor adapter version", parser?.extractor?.adapter_version],
    ["Shared feature contract version", feature?.shared_contract_version],
    ["Shared feature contract SHA-256", feature?.shared_contract_sha256], ["Model feature schema SHA-256", feature?.model_schema_sha256],
  ];

  return (
    <details className="capture-quality-disclosure">
      <summary>Recording provenance and checksums</summary>
      <dl className="capture-quality-facts">
        {recorded.map(([label, value]) => <div key={label}><dt>{label}</dt><dd>{value == null ? "Unavailable" : <code>{value}</code>}</dd></div>)}
      </dl>
      {recordings.length > 0 && <>
        <h3>Declared recordings</h3>
        <div className="capture-quality-table-scroll" role="region" tabIndex={0} aria-label="Declared recording identifiers">
          <table className="capture-quality-table capture-quality-recordings">
            <thead><tr><th scope="col">Recording ID</th><th scope="col">Recording group</th><th scope="col">Rows</th></tr></thead>
            <tbody>{recordings.map(({ id, group, rows }) => <tr key={JSON.stringify([id, group])}>
              <th scope="row">{id ?? "Unavailable"}</th><td>{group ?? "Unavailable"}</td><td>{formatCount(rows)}</td>
            </tr>)}</tbody>
          </table>
        </div>
        <Counts label="Recording identity coverage" entries={[
          ["Recording identities", provenance.recording_identity_count], ["Rows without an ID or group", provenance.recording_unidentified_rows],
        ]} />
        {provenance.recording_identity_count > recordings.length && <p className="capture-quality-note">
          Showing {formatCount(recordings.length)} of {formatCount(provenance.recording_identity_count)} declared recording identities.
        </p>}
      </>}
      <h3>Duplicate recordings in this workspace</h3>
      {duplicates?.length > 0 ? (
        <ul className="capture-quality-duplicates">
          {duplicates.map(({ analysis_id, filename, match }) => <li key={analysis_id}>
            <strong>{filename}</strong> · <code>{analysis_id}</code>{match && <> · {formatName(match)}</>}
          </li>)}
        </ul>
      ) : <p className="capture-quality-note">{Array.isArray(duplicates)
        ? "No matching analyzed recordings found in this workspace."
        : "Workspace duplicate checking unavailable."}</p>}
    </details>
  );
}

export default function CaptureQuality({ results }) {
  const quality = results.capture_quality;
  return (
    <section id="capture-quality" className="forensics-card capture-quality" tabIndex={-1} aria-labelledby="capture-quality-title">
      <header className="capture-quality-heading">
        <ClipboardCheck size={22} aria-hidden="true" />
        <div><h2 id="capture-quality-title">Capture quality and provenance</h2><p>{results.filename}</p></div>
      </header>
      {quality ? <>
        <Counts label="Analysis eligibility" entries={[
          ["Input rows", quality.rows?.total], ["Analyzed flows", quality.rows?.analysis_eligible],
          ["Excluded from analysis", quality.rows?.analysis_excluded], ["Flows with imputed features", quality.rows?.imputed_feature_rows],
        ]} />
        {quality.rows?.analysis_excluded > 0 && <Exclusions reasons={quality.rows.analysis_exclusions} label="Analysis exclusion reasons" />}
        <div className="capture-quality-grid">
          <Coverage labels={quality.labels} replay={quality.replay} endpoints={quality.endpoints} />
          <Units units={quality.units} />
          <section className="capture-quality-block" aria-labelledby="capture-quality-shared-title">
            <h3 id="capture-quality-shared-title">Shared feature eligibility</h3>
            <Counts label="Shared feature rows" entries={[
              ["Rows assessed", quality.shared_features?.total], ["Eligible flows", quality.shared_features?.eligible],
              ["Excluded flows", quality.shared_features?.excluded],
            ]} />
            <Exclusions reasons={quality.shared_features?.exclusions} label="Shared feature exclusion reasons" />
          </section>
          <PredictionCoverage labels={quality.labels} />
        </div>
        <Measurements measurements={quality.measurements} />
        <Provenance provenance={quality.provenance} />
      </> : <p className="capture-quality-note">This analysis has no saved quality report. Run the capture again to generate one.</p>}
    </section>
  );
}
