import { Eye } from "lucide-react";
import { CaptureHero } from "./CaptureOverview.jsx";
import ModelComparisonWorkspace from "./ModelComparisonWorkspace.jsx";
import PipelineStory from "./PipelineStory.jsx";
import SignalCursor from "./SignalCursor.jsx";
import useSignalLighting from "./useSignalLighting.js";
import hostedBenchmark from "./hosted-benchmark.mjs";
import "./App.css";
import "./SignalMotion.css";
import "./HostedPreview.css";

export default function HostedPreview() {
  const lightingRoot = useSignalLighting();

  return (
    <div ref={lightingRoot} className="hosted-preview">
      <SignalCursor />
      <header className="topbar">
        <div className="brand-section">
          <div className="brand-logo-badge"><Eye size={20} aria-hidden="true" /></div>
          <div className="brand-title">NetraIDS</div>
        </div>
        <nav className="hosted-preview-nav" aria-label="Research preview">
          <a href="#pipeline-story">Pipeline</a>
          <a href="#research-benchmark">Benchmark</a>
        </nav>
      </header>
      <main className="app-container">
        <p className="hosted-preview-notice"><strong>Research preview</strong> Interactive pipeline and recorded benchmark. Live CSV and PCAP analysis requires a hosted API.</p>
        <CaptureHero preview />
        <PipelineStory />
        <div id="research-benchmark" tabIndex={-1}>
          <ModelComparisonWorkspace benchmarkReport={hostedBenchmark} />
        </div>
      </main>
    </div>
  );
}
