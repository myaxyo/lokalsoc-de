import React, { useEffect, useState } from "react";

export interface ReadOnlyQueryCall {
  template_id: string;
  arguments: Record<string, string>;
}

export interface LokalSOCOutput {
  verdict: "ESCALATE" | "CLOSE" | "INVESTIGATE";
  confidence: number;
  reason_codes: string[];
  supporting_event_ids: string[];
  contradicting_event_ids: string[];
  mitre_attack: string[];
  missing_evidence: string[];
  next_read_only_queries: ReadOnlyQueryCall[];
  analyst_summary_de: string;
  nis2_relevance: "HIGH" | "MEDIUM" | "LOW" | "NOT_APPLICABLE" | "UNDETERMINED";
}

export const App: React.FC = () => {
  const [health, setHealth] = useState<any>(null);
  const [samples, setSamples] = useState<any[]>([]);
  const [selectedSample, setSelectedSample] = useState<any>(null);
  const [investigationResult, setInvestigationResult] = useState<any>(null);
  const [loading, setLoading] = useState(false);

  useEffect(() => {
    fetch("/api/v1/health").then((r) => r.json()).then(setHealth);
    fetch("/api/v1/samples").then((r) => r.json()).then((s) => {
      setSamples(s);
      if (s.length > 0) setSelectedSample(s[0]);
    });
  }, []);

  const runTriage = async (useLiveLlm: boolean) => {
    if (!selectedSample) return;
    setLoading(true);
    try {
      const resp = await fetch("/api/v1/investigate", {
        method: "POST",
        headers: { "Content-Type": "application/json" },
        body: JSON.stringify({
          investigation_id: selectedSample.bundle.investigation_id,
          alert: selectedSample.bundle.alert,
          events: selectedSample.bundle.events,
          asset_context: selectedSample.bundle.asset_context,
          use_live_llm: useLiveLlm,
        }),
      });
      setInvestigationResult(await resp.json());
    } finally {
      setLoading(false);
    }
  };

  return (
    <div className="lokalsoc-app">
      <header>
        <h1>LokalSOC-DE-7B — Deutsches SOC-Analysten-Cockpit</h1>
        {health && <span>Status: {health.status} | Modell: {health.model}</span>}
      </header>
      <main>
        <button onClick={() => runTriage(true)} disabled={loading}>
          {loading ? "Untersuche mit LokalSOC-DE-7B..." : "Alarm mit LokalSOC-DE-7B untersuchen"}
        </button>
        {investigationResult && (
          <pre>{JSON.stringify(investigationResult.output, null, 2)}</pre>
        )}
      </main>
    </div>
  );
};

export default App;
