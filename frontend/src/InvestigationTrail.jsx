import { ArrowRight, ClipboardList, Clock3, Crosshair, X } from "lucide-react";
import EvidenceArrival from "./EvidenceArrival.jsx";
import "./InvestigationTrail.css";

const utcMinute = new Intl.DateTimeFormat(undefined, {
  year: "numeric", month: "short", day: "numeric", hour: "2-digit", minute: "2-digit",
  hourCycle: "h23", timeZone: "UTC",
});

function TrailStep({ icon: Icon, title, detail, current, disabled, onClick }) {
  return (
    <li>
      <button className="investigation-step" type="button" aria-current={current ? "step" : undefined}
        disabled={disabled} onClick={onClick}>
        <span className="investigation-step-icon"><Icon size={17} aria-hidden="true" /></span>
        <span className="investigation-step-copy"><strong>{title}</strong><span>{detail}</span></span>
        <ArrowRight className="investigation-step-arrow" size={15} aria-hidden="true" />
      </button>
    </li>
  );
}

export default function InvestigationTrail({ filename, trace, position, activeTab, onNavigate, onClear }) {
  const minute = position.data?.start;
  const time = minute && Number.isFinite(Date.parse(minute)) ? `${utcMinute.format(new Date(minute))} UTC` : null;
  return (
    <section className="investigation-trail analyst-evidence-surface" aria-labelledby="investigation-title"
      data-flow-number={trace.flowNumber}>
      <EvidenceArrival identity={time} direction="forward" />
      <header className="investigation-heading">
        <div><h2 id="investigation-title">Investigation trail</h2><p>{filename}</p></div>
        <button className="inspect-flow-btn investigation-clear" type="button" onClick={onClear}>
          <X size={14} aria-hidden="true" /> Clear trace
        </button>
      </header>
      <ol aria-label="Linked evidence">
        {trace.incidentId && <TrailStep icon={ClipboardList} title="Return to incident" detail={trace.incidentId}
          current={activeTab === "incidents"} onClick={() => onNavigate("incidents")} />}
        <TrailStep icon={Clock3} title="Show linked minute"
          detail={time ? <time dateTime={minute}>{time}</time> : position.loading ? "Locating recorded minute" : "Minute unavailable"}
          disabled={!time} current={activeTab === "replay" && Boolean(time)} onClick={() => onNavigate("replay")} />
        <TrailStep icon={Crosshair} title="View linked flow" detail={`Flow ${trace.flowNumber.toLocaleString()}`}
          current={activeTab === "forensics"} onClick={() => onNavigate("forensics")} />
      </ol>
      <div className="investigation-status" role="status">
        {position.data && !time && <p>This flow has no usable timestamp for replay. Its flow evidence is available.</p>}
      </div>
      {position.error && (
        <p className="investigation-error" role="alert">
          {position.error} <button type="button" className="inspect-flow-btn" onClick={position.retry}>Retry location</button>
        </p>
      )}
    </section>
  );
}
