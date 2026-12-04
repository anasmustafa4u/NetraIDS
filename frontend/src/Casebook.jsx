import { useEffect, useRef, useState } from "react";
import { ClipboardList, Download, GitCompare, Link2, Plus, UserPlus } from "lucide-react";
import FlowInspector from "./FlowInspector.jsx";
import { endpoint, observed } from "./evidence-utils.mjs";
import "./Casebook.css";

const DECISIONS = {
  open: "Open", investigating: "Investigating", confirmed: "Confirmed", dismissed: "Dismissed", resolved: "Resolved",
};
const PIN_KINDS = [
  { key: "flows", label: "Flow numbers", name: "Flow", minimum: 1, maximum: 100_000, limit: 25 },
  { key: "incidents", label: "Incident IDs", name: "Incident", limit: 15 },
  { key: "windows", label: "Replay window indices", name: "Window", minimum: 0, maximum: 2_147_483_647, limit: 15 },
];

function casePath(id) {
  return "/cases/" + encodeURIComponent(id);
}

function json(method, body, signal) {
  return { method, headers: { "Content-Type": "application/json" }, body: JSON.stringify(body), signal };
}

function dateTime(value, utc = false) {
  if (!value || !Number.isFinite(Date.parse(value))) return "Unavailable";
  return new Date(value).toLocaleString(undefined, utc ? { timeZone: "UTC" } : undefined) + (utc ? " UTC" : "");
}

function pinSummary(pins) {
  return PIN_KINDS.map(({ key, name }) => (pins?.[key]?.length ?? 0) + " " + name.toLowerCase() + (pins?.[key]?.length === 1 ? "" : "s")).join(" · ");
}

function pinReferences(pins) {
  return PIN_KINDS.flatMap(({ key, name }) => (pins?.[key] ?? []).map((ref) => name + " " + ref)).join(", ");
}

function pinInputs(pins) {
  return Object.fromEntries(PIN_KINDS.map(({ key }) => [key, (pins?.[key] ?? []).join(", ")]));
}

function draftFrom(record, initialPins) {
  return {
    title: record?.title ?? "",
    explanation: record?.explanation ?? "",
    decision: record?.decision ?? "open",
    reason: "",
    pins: pinInputs(record?.pins ?? initialPins),
  };
}

function parsePins(values) {
  return Object.fromEntries(PIN_KINDS.map(({ key, label, minimum, maximum, limit }) => {
    const entries = values[key].split(",").map((entry) => entry.trim()).filter(Boolean);
    const refs = minimum == null ? entries : entries.map((entry) => {
      const number = Number(entry);
      if (!/^[0-9]+$/.test(entry) || !Number.isSafeInteger(number) || number < minimum || number > maximum) {
        throw new Error(label + " must be whole numbers from " + minimum + " to " + maximum + ".");
      }
      return number;
    });
    const unique = [...new Set(refs)];
    if (unique.length > limit || (minimum == null && unique.some((identifier) => identifier.length > 96))) {
      throw new Error(label + " exceed the case pin limits.");
    }
    return [key, unique];
  }));
}

function useCaseResource(request, path, version = 0) {
  const [snapshot, setSnapshot] = useState(null);
  useEffect(() => {
    if (!path) return;
    const controller = new AbortController();
    request(path, { signal: controller.signal }).then((data) => {
      if (!controller.signal.aborted) setSnapshot({ path, version, data });
    }).catch((error) => {
      if (!controller.signal.aborted) setSnapshot({ path, version, error });
    });
    return () => controller.abort();
  }, [request, path, version]);
  return snapshot?.path === path && snapshot.version === version
    ? snapshot : { loading: Boolean(path) };
}

function useCaseAction() {
  const running = useRef(null);
  const [status, setStatus] = useState({ busy: false, error: null });
  useEffect(() => () => running.current?.abort(), []);

  async function run(task, onSuccess, onConflict) {
    if (running.current) return;
    const controller = new AbortController();
    running.current = controller;
    setStatus({ busy: true, error: null });
    try {
      const data = await task(controller.signal);
      if (!controller.signal.aborted) {
        onSuccess(data);
        setStatus({ busy: false, error: null });
      }
    } catch (error) {
      if (!controller.signal.aborted) {
        if (onConflict && error.status === 409 && error.detail?.current) {
          onConflict(error.detail.current);
          setStatus({ busy: false, error: null });
        } else {
          setStatus({ busy: false, error: error.message });
        }
      }
    } finally {
      running.current = null;
    }
  }

  return { ...status, run };
}

function RequestStatus({ resource, loadingLabel }) {
  if (resource.error) return <p className="casebook-error" role="alert">{resource.error.message ?? resource.error}</p>;
  if (resource.loading || resource.busy) return <p className="casebook-muted" role="status">{loadingLabel}</p>;
  return null;
}

function CaseEditor({ record, capture, suggestedPins, draft, setDraft, onSave, busy, conflict }) {
  const canPin = !record || record.role === "owner";
  const hasSuggestion = suggestedPins && PIN_KINDS.some(({ key }) => suggestedPins[key].length);
  const edit = (key, value) => setDraft((current) => ({ ...current, [key]: value }));

  function applySuggestion() {
    setDraft((current) => ({
      ...current,
      pins: Object.fromEntries(PIN_KINDS.map(({ key }) => {
        const entries = current.pins[key].split(",").map((entry) => entry.trim()).filter(Boolean);
        return [key, [...new Set([...entries, ...suggestedPins[key].map(String)])].join(", ")];
      })),
    }));
  }

  return (
    <form className="casebook-form" onSubmit={onSave}>
      {capture && <p className="casebook-muted">Source capture <strong>{capture.filename}</strong></p>}
      <label>Case title
        <input name="title" required maxLength={160} readOnly={busy} value={draft.title}
          onChange={(event) => edit("title", event.target.value)} />
      </label>
      <label>Working explanation
        <textarea name="explanation" rows={4} maxLength={12000} readOnly={busy} value={draft.explanation}
          onChange={(event) => edit("explanation", event.target.value)} />
      </label>
      <label>Decision
        <select name="decision" disabled={busy} value={draft.decision} onChange={(event) => edit("decision", event.target.value)}>
          {Object.entries(DECISIONS).map(([key, label]) => <option key={key} value={key}>{label}</option>)}
        </select>
      </label>
      {canPin && (
        <fieldset className="casebook-pin-inputs" disabled={busy}>
          <legend>Pinned evidence</legend>
          <p className="casebook-muted">Separate references with commas. Replay window indices start at 0.</p>
          {hasSuggestion && <button className="inspect-flow-btn casebook-icon-button" type="button" onClick={applySuggestion}>
            <Link2 size={15} aria-hidden="true" /> Pin current trace
          </button>}
          <div>
            {PIN_KINDS.map(({ key, label }) => (
              <label key={key}>{label}
                <input name={key} maxLength={1500} value={draft.pins[key]} onChange={(event) => edit("pins", {
                  ...draft.pins, [key]: event.target.value,
                })} />
              </label>
            ))}
          </div>
        </fieldset>
      )}
      <label>Reason for change
        <input name="reason" required maxLength={1000} readOnly={busy} value={draft.reason}
          onChange={(event) => edit("reason", event.target.value)} />
      </label>
      <button className="inspect-flow-btn casebook-primary" type="submit" disabled={busy || Boolean(conflict)}>
        {record ? "Save revision" : "Create case"}
      </button>
    </form>
  );
}

function ConflictNotice({ current, resolve }) {
  return (
    <section className="casebook-conflict" aria-labelledby="casebook-conflict-title">
      <h3 id="casebook-conflict-title"><GitCompare size={17} aria-hidden="true" /> Revision conflict</h3>
      <p role="alert">The case already has revision {current.revision}. Your draft is still in the editor.</p>
      <dl>
        <dt>Current title</dt><dd>{current.title}</dd>
        <dt>Current decision</dt><dd>{DECISIONS[current.decision]}</dd>
        <dt>Current evidence</dt><dd>{pinReferences(current.pins) || "No pinned evidence."}</dd>
        <dt>Current explanation</dt><dd>{current.explanation || "No explanation added."}</dd>
      </dl>
      <div className="casebook-actions">
        <button className="inspect-flow-btn" type="button" onClick={() => resolve(false)}>Load current revision</button>
        <button className="inspect-flow-btn" type="button" onClick={() => resolve(true)}>Keep my draft for review</button>
      </div>
    </section>
  );
}

function EvidenceFacts({ content, kind, openInspector }) {
  if (kind === "flows") {
    return (
      <>
        <dl>
          <dt>Capture time</dt><dd>{dateTime(content.timestamp, true)}</dd>
          <dt>Source</dt><dd>{endpoint(content.source_ip, content.source_port)}</dd>
          <dt>Destination</dt><dd>{endpoint(content.destination_ip, content.destination_port)}</dd>
          <dt>Detection decision</dt><dd>{observed(content.decision_label ?? content.predicted_class ?? content.predicted_label)}</dd>
        </dl>
        <button className="inspect-flow-btn" type="button" onClick={openInspector}>Inspect flow details</button>
      </>
    );
  }
  if (kind === "incidents") {
    return (
      <>
        <p><strong>{content.title}</strong></p>
        <dl>
          <dt>First observed</dt><dd>{dateTime(content.first_seen, true)}</dd>
          <dt>Last observed</dt><dd>{dateTime(content.last_seen, true)}</dd>
          <dt>Linked flows</dt><dd>{observed(content.flow_count)}</dd>
        </dl>
        {content.reasons?.length > 0 && <ul>{content.reasons.map((reason, index) => <li key={index}>{reason}</li>)}</ul>}
      </>
    );
  }
  return (
    <dl>
      <dt>Window start</dt><dd>{dateTime(content.start, true)}</dd>
      <dt>Window end</dt><dd>{dateTime(content.end, true)}</dd>
      <dt>Flows</dt><dd>{observed(content.flow_count)}</dd>
      <dt>Flagged flows</dt><dd>{observed(content.flagged_flow_count)}</dd>
      <dt>Events</dt><dd>{observed(content.event_count)}</dd>
      <dt>Incidents</dt><dd>{observed(content.incident_count)}</dd>
    </dl>
  );
}

function PinnedEvidence({ record, request }) {
  const [selection, setSelection] = useState(null);
  const [inspected, setInspected] = useState(null);
  const selected = selection && record.pins[selection.kind]?.includes(selection.ref) ? selection : null;
  const path = selected ? casePath(record.id) + "/evidence/" + selected.kind + "/" + encodeURIComponent(selected.ref) : null;
  const resource = useCaseResource(request, path, record.revision);
  return (
    <section className="casebook-card" aria-labelledby="casebook-evidence-title">
      <h2 id="casebook-evidence-title">Pinned evidence</h2>
      <p className="casebook-muted">{pinSummary(record.pins)}</p>
      <div className="casebook-actions casebook-pin-buttons">
        {PIN_KINDS.flatMap(({ key, name }) => record.pins[key].map((ref) => (
          <button className="inspect-flow-btn" type="button" key={key + ":" + ref}
            aria-pressed={selected?.kind === key && selected.ref === ref}
            onClick={() => setSelection({ kind: key, ref, label: name + " " + ref })}>{name} {ref}</button>
        )))}
      </div>
      <RequestStatus resource={resource} loadingLabel="Loading pinned evidence…" />
      {resource.data?.evidence && (
        <div className="casebook-evidence-detail" aria-live="polite">
          <h3>{selected.label}</h3>
          <EvidenceFacts content={resource.data.evidence} kind={resource.data.kind} openInspector={() => setInspected(resource.data.evidence)} />
        </div>
      )}
      {inspected && <FlowInspector flow={inspected} onClose={() => setInspected(null)} />}
    </section>
  );
}

function EvidencePackageDownload({ caseId, revision, request }) {
  const action = useCaseAction();
  const [digest, setDigest] = useState(null);

  function download() {
    setDigest(null);
    const path = casePath(caseId) + `/revisions/${revision}/evidence-package`;
    void action.run((signal) => request(path, { signal }, async (response) => {
      const sha256 = response.headers.get("X-Evidence-SHA256");
      if (!/^[0-9a-f]{64}$/.test(sha256 ?? "") || response.headers.get("Content-Type") !== "application/zip") {
        throw new Error("The service did not return a verifiable evidence package.");
      }
      return { sha256, blob: await response.blob() };
    }), ({ sha256, blob }) => {
      const url = URL.createObjectURL(blob);
      const link = document.createElement("a");
      link.href = url;
      link.download = `netra-case-${caseId}-r${revision}.zip`;
      document.body.appendChild(link);
      link.click();
      link.remove();
      setTimeout(() => URL.revokeObjectURL(url), 60_000);
      setDigest(sha256);
    });
  }

  return (
    <div className="casebook-export-download">
      <button className="inspect-flow-btn casebook-icon-button" type="button" disabled={action.busy} onClick={download}>
        <Download size={16} aria-hidden="true" /> Download evidence package
      </button>
      <RequestStatus resource={action} loadingLabel="Preparing evidence package…" />
      {digest && (
        <div className="casebook-export-digest">
          <p role="status">Revision {revision} package ready.</p>
          <label>Manifest SHA-256
            <input value={digest} readOnly onFocus={(event) => event.target.select()} />
          </label>
          <p className="casebook-muted">Share this digest with the verifier through a trusted channel separate from the ZIP.</p>
        </div>
      )}
    </div>
  );
}

function EvidencePackageExport({ record, revisions, request }) {
  const [revision, setRevision] = useState(record.revision);
  const choices = revisions ?? [{ revision: record.revision }];
  return (
    <div className="casebook-export casebook-form">
      <p className="casebook-muted">The shareable ZIP includes a report and pinned evidence summaries with endpoints and analyst notes redacted.</p>
      <label>Saved revision
        <select value={revision} onChange={(event) => setRevision(Number(event.target.value))}>
          {choices.map((entry) => (
            <option key={entry.revision} value={entry.revision}>
              Revision {entry.revision}{entry.revision === record.revision ? " (current)" : ""}
            </option>
          ))}
        </select>
      </label>
      <EvidencePackageDownload key={revision} caseId={record.id} revision={revision} request={request} />
    </div>
  );
}

function CaseRevisions({ record, request }) {
  const history = useCaseResource(request, casePath(record.id) + "/history", record.revision);
  return (
    <section className="casebook-card" aria-labelledby="casebook-history-title">
      <h2 id="casebook-history-title">Revision history</h2>
      {record.role === "owner" && (
        <EvidencePackageExport key={record.revision} record={record} revisions={history.data?.revisions} request={request} />
      )}
      <RequestStatus resource={history} loadingLabel="Loading revisions…" />
      <ol className="casebook-revisions">
        {history.data?.revisions.map((entry) => (
          <li key={entry.revision}>
            <details>
              <summary><strong>Revision {entry.revision}</strong> · {entry.actor} · {DECISIONS[entry.decision]}</summary>
              <p>{entry.reason}</p>
              <time dateTime={entry.changed_at}>{dateTime(entry.changed_at)}</time>
              <p>{entry.title} · {pinReferences(entry.pins) || "No pinned evidence."}</p>
              {entry.explanation && <p>{entry.explanation}</p>}
            </details>
          </li>
        ))}
      </ol>
    </section>
  );
}

function ReviewerAccess({ record, request }) {
  const [invitation, setInvitation] = useState(null);
  const [refresh, setRefresh] = useState(0);
  const [confirmId, setConfirmId] = useState(null);
  const confirmationRef = useRef(null);
  const refreshRef = useRef(null);
  const invitationRef = useRef(null);
  const members = useCaseResource(request, casePath(record.id) + "/members", refresh);
  const action = useCaseAction();

  useEffect(() => {
    if (confirmId) confirmationRef.current?.focus();
  }, [confirmId]);

  useEffect(() => {
    if (invitation) invitationRef.current?.focus();
  }, [invitation]);

  function refreshMembers() {
    setRefresh((previous) => previous + 1);
  }

  function invite(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const label = String(new FormData(form).get("label")).trim();
    void action.run((signal) => request(casePath(record.id) + "/invites", json("POST", { label }, signal)), (next) => {
      setInvitation(next);
      form.reset();
    });
  }

  function revoke(member) {
    void action.run((signal) => request(casePath(record.id) + "/members/" + encodeURIComponent(member.id), {
      method: "DELETE", signal,
    }), () => {
      setConfirmId(null);
      refreshMembers();
      refreshRef.current?.focus();
    });
  }

  return (
    <section className="casebook-card" aria-labelledby="casebook-reviewers-title">
      <header className="casebook-card-header">
        <h2 id="casebook-reviewers-title">Reviewer access</h2>
        <button className="inspect-flow-btn" type="button" ref={refreshRef}
          onClick={refreshMembers}>Refresh reviewers</button>
      </header>
      <form className="casebook-actions casebook-reviewer-form" onSubmit={invite}>
        <label>Reviewer name <input name="label" required maxLength={80} autoComplete="off" /></label>
        <button className="inspect-flow-btn casebook-icon-button" type="submit" disabled={action.busy}>
          <UserPlus size={16} aria-hidden="true" /> Create reviewer invitation
        </button>
      </form>
      {invitation && (
        <div className="casebook-invite-result">
          <label>Invitation code
            <input ref={invitationRef} value={invitation.token} readOnly autoComplete="off"
              onFocus={(event) => event.target.select()} />
          </label>
          <p className="casebook-muted">Share this single-use code privately. It expires {dateTime(invitation.expires_at)}.</p>
          <p className="casebook-muted">In a separate browser session, the reviewer can open Casebook and choose Join a case.</p>
        </div>
      )}
      <RequestStatus resource={members} loadingLabel="Loading reviewers…" />
      <RequestStatus resource={action} loadingLabel="Updating reviewer access…" />
      <ul className="casebook-members">
        {members.data?.members.map((member) => (
          <li key={member.id}>
            <span>{member.label} · {member.role === "owner" ? "Owner" : "Reviewer"}</span>
            {member.role === "reviewer" && (confirmId === member.id
              ? <div className="casebook-actions">
                <button className="inspect-flow-btn" type="button" ref={confirmationRef}
                  onClick={() => setConfirmId(null)}>Keep reviewer</button>
                <button className="inspect-flow-btn casebook-danger" type="button" disabled={action.busy}
                  onClick={() => revoke(member)}>Confirm revoke</button>
              </div>
              : <button className="inspect-flow-btn" type="button" disabled={action.busy}
                aria-label={"Revoke " + member.label} onClick={() => setConfirmId(member.id)}>Revoke access</button>)}
          </li>
        ))}
      </ul>
    </section>
  );
}

function EditableCase({ initial, capture, suggestedPins, request, onSaved }) {
  const [record, setRecord] = useState(initial);
  const [draft, setDraft] = useState(() => draftFrom(initial, suggestedPins));
  const [conflict, setConflict] = useState(null);
  const [saved, setSaved] = useState(false);
  const action = useCaseAction();

  function save(event) {
    event.preventDefault();
    setSaved(false);
    void action.run(async (signal) => {
      const content = {
        title: draft.title.trim(), explanation: draft.explanation, decision: draft.decision,
        pins: record?.role === "reviewer" ? record.pins : parsePins(draft.pins), reason: draft.reason.trim(),
      };
      return record
        ? request(casePath(record.id), json("PATCH", { ...content, expected_revision: record.revision }, signal))
        : request("/cases", json("POST", { ...content, job_id: capture.job_id }, signal));
    }, (next) => {
      setRecord(next);
      setDraft(draftFrom(next));
      setSaved(true);
      onSaved(next);
    }, setConflict);
  }

  function resolveConflict(keepDraft) {
    setRecord(conflict);
    if (!keepDraft) setDraft(draftFrom(conflict));
    setConflict(null);
  }

  return (
    <div className="casebook-workspace">
      <section className="casebook-card" aria-labelledby="casebook-editor-title">
        <header className="casebook-card-header">
          <h2 id="casebook-editor-title">{record ? record.title : "New case"}</h2>
          {record && <span className="casebook-revision">Revision {record.revision} · {record.role === "owner" ? "Owner" : "Reviewer"}</span>}
        </header>
        {conflict && <ConflictNotice current={conflict} resolve={resolveConflict} />}
        <CaseEditor capture={capture} record={record} suggestedPins={suggestedPins} draft={draft} setDraft={setDraft}
          onSave={save} busy={action.busy} conflict={conflict} />
        <RequestStatus resource={action} loadingLabel="Saving case…" />
        {saved && <p className="casebook-muted" role="status">Revision {record.revision} saved.</p>}
      </section>
      {record && (
        <>
          <PinnedEvidence record={record} request={request} />
          <CaseRevisions record={record} request={request} />
          {record.role === "owner" && <ReviewerAccess record={record} request={request} />}
        </>
      )}
    </div>
  );
}

function OpenCase({ id, currentCapture, suggestedPins, request, onSaved }) {
  const resource = useCaseResource(request, casePath(id));
  if (resource.data) {
    const sourceIsCurrent = resource.data.job_id === currentCapture?.job_id;
    return <EditableCase initial={resource.data} request={request} onSaved={onSaved}
      capture={sourceIsCurrent ? currentCapture : null} suggestedPins={sourceIsCurrent ? suggestedPins : null} />;
  }
  return <div className="casebook-card"><RequestStatus resource={resource} loadingLabel="Opening case…" /></div>;
}

function JoinCase({ request, onJoined }) {
  const action = useCaseAction();
  function join(event) {
    event.preventDefault();
    const form = event.currentTarget;
    const token = String(new FormData(form).get("token")).trim();
    void action.run((signal) => request("/cases/invitations/accept", json("POST", { token }, signal)), (record) => {
      form.reset();
      onJoined(record);
    });
  }
  return (
    <details className="casebook-join">
      <summary>Join a case</summary>
      <form className="casebook-form" onSubmit={join}>
        <label>Invitation code <input type="password" name="token" required minLength={16} maxLength={128} autoComplete="off" /></label>
        <button className="inspect-flow-btn" type="submit" disabled={action.busy}>Accept invitation</button>
      </form>
      <RequestStatus resource={action} loadingLabel="Joining case…" />
    </details>
  );
}

export default function Casebook({ currentCapture, trace, replayPosition, request, onChooseCapture }) {
  const [selected, setSelected] = useState(null);
  const [refresh, setRefresh] = useState(0);
  const listing = useCaseResource(request, "/cases", refresh);
  const cases = listing.data?.cases ?? [];
  const ownsTrace = currentCapture?.job_id && trace && trace.analysisId === currentCapture.analysis_id;
  const hasLinkedWindow = replayPosition?.flowNumber === trace?.flowNumber && Number.isSafeInteger(replayPosition?.windowIndex);
  const suggestedPins = ownsTrace ? {
    flows: [trace.flowNumber],
    incidents: trace.incidentId ? [trace.incidentId] : [],
    windows: hasLinkedWindow ? [replayPosition.windowIndex] : [],
  } : null;
  const reload = () => setRefresh((previous) => previous + 1);

  function onSaved(record) {
    if (selected === "new") setSelected(record.id);
    reload();
  }

  return (
    <div className="casebook-layout panel-enter">
      <section className="casebook-card casebook-library" aria-labelledby="casebook-library-title">
        <header className="casebook-card-header">
          <h2 id="casebook-library-title"><ClipboardList size={19} aria-hidden="true" /> Saved cases</h2>
          {currentCapture?.job_id && <button className="inspect-flow-btn casebook-icon-button" type="button" onClick={() => setSelected("new")}>
            <Plus size={16} aria-hidden="true" /> New case
          </button>}
        </header>
        <RequestStatus resource={listing} loadingLabel="Loading cases…" />
        {listing.error && <button className="inspect-flow-btn" type="button" onClick={reload}>Retry case history</button>}
        {listing.data && cases.length === 0 && <p className="casebook-muted">Your saved and shared cases will appear here.</p>}
        <ul className="casebook-list">
          {cases.map((item) => (
            <li key={item.id}>
              <button type="button" aria-pressed={item.id === selected} onClick={() => setSelected(item.id)}>
                <strong>{item.title}</strong><span>{DECISIONS[item.decision]} · Revision {item.revision}</span>
              </button>
            </li>
          ))}
        </ul>
        <JoinCase request={request} onJoined={(record) => { setSelected(record.id); reload(); }} />
      </section>
      {selected === "new" && currentCapture?.job_id
        ? <EditableCase key={"new:" + currentCapture.job_id} capture={currentCapture} suggestedPins={suggestedPins}
          request={request} onSaved={onSaved} />
        : selected && selected !== "new"
          ? <OpenCase key={selected} id={selected} currentCapture={currentCapture}
            suggestedPins={suggestedPins} request={request} onSaved={onSaved} />
          : <section className="casebook-card casebook-empty">
            <h2>Open an investigation case</h2>
            <p>{currentCapture?.job_id
              ? "Create a case for the open capture, or select a saved case."
              : "Select a saved case, join with an invitation, or analyze a capture to start a new investigation."}</p>
            {!currentCapture?.job_id && <button type="button" className="inspect-flow-btn" onClick={onChooseCapture}>Go to captures</button>}
          </section>}
    </div>
  );
}
