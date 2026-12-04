export const BEHAVIORS = [
  ["is_source_burst_alert", "Source burst"],
  ["is_high_rate_multiport_activity", "Multiport activity"],
  ["is_target_flood_activity", "Target flood"],
];

export const FLOW_SIGNAL_OPTIONS = [
  ["all", "All flows"],
  ["primary", "Primary detector"],
  ["known", "Known attack classes"],
  ["binary", "Binary attack signals"],
  ["anomaly", "Statistical anomalies"],
  ["behavioral", "All behavioral events"],
  ["source", "Source bursts"],
  ["multiport", "Multiport activity"],
  ["target", "Target floods"],
  ["agreement", "Model agreements"],
  ["disagreement", "Model disagreements"],
];

const SHARED_FEATURE_EXCLUSIONS = {
  conflicting_columns: "Conflicting columns",
  duration_unit_conflict: "Conflicting duration units",
  duration_unit_mismatch: "Duration unit mismatch",
  duration_unit_unknown: "Unknown duration unit",
  inconsistent_counters: "Inconsistent packet or payload counts",
  invalid_features: "Invalid or missing feature values",
  missing_required_columns: "Missing required feature columns",
  unsupported_address_family: "Unsupported address family",
  unsupported_protocol: "Unsupported protocol",
};

export function sharedFeatureExclusionLabel(reason) {
  return SHARED_FEATURE_EXCLUSIONS[reason] ?? reason.replaceAll("_", " ");
}

export function binaryScore(flow) {
  const score = flow.binary_classifier_score ?? flow.generalized_attack_probability;
  return Number.isFinite(score) ? score : null;
}

export function observed(value) {
  return value == null || String(value).trim() === "" ? "Unavailable" : String(value);
}

export function endpoint(ip, port) {
  const host = observed(ip);
  if (port == null || port === "") return host;
  if (host === "Unavailable") return `Port ${port}`;
  return host.includes(":") ? `[${host}]:${port}` : `${host}:${port}`;
}

export function flowLabel(flow) {
  return flow.flow_number == null
    ? (flow.flow_identifier ?? flow.flow_id ?? "Unnamed flow")
    : `Flow ${flow.flow_number.toLocaleString()}`;
}
