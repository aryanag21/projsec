import { useState } from "react";
import { api } from "../services/api";
import {
  LIFECYCLE_STATES,
  type FindingLifecycleState,
  type UnifiedFindingResponse,
} from "../types/api";
import { ConfidenceBadge, LifecycleBadge, SeverityBadge } from "./Badges";

interface DomainFindingsPanelProps {
  token: string;
  findings: UnifiedFindingResponse[];
  emptyMessage: string;
  onFindingUpdated: (updated: UnifiedFindingResponse) => void;
}

export function DomainFindingsPanel({
  token,
  findings,
  emptyMessage,
  onFindingUpdated,
}: DomainFindingsPanelProps) {
  const [selected, setSelected] = useState<UnifiedFindingResponse | null>(null);
  const [nextStatus, setNextStatus] = useState<FindingLifecycleState>("under review");
  const [note, setNote] = useState("");
  const [busy, setBusy] = useState(false);
  const [errMsg, setErrMsg] = useState<string | null>(null);

  async function handleTransition(e: React.FormEvent) {
    e.preventDefault();
    if (!selected) return;
    setBusy(true);
    setErrMsg(null);
    try {
      const updated = await api.findings.updateStatus(token, selected.id, nextStatus, note);
      setSelected(updated);
      setNote("");
      onFindingUpdated(updated);
    } catch (err) {
      setErrMsg(err instanceof Error ? err.message : "Failed to update status");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card">
      {findings.length === 0 ? (
        <p className="page-subtitle">{emptyMessage}</p>
      ) : (
        <table>
          <thead>
            <tr>
              <th>Severity</th>
              <th>Title</th>
              <th>Scanner</th>
              <th>Location</th>
              <th>Confidence</th>
              <th>Risk</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {findings.map((f) => {
              const loc =
                f.location.file_path ??
                f.location.endpoint ??
                (f.location.host ? `${f.location.host}:${f.location.port ?? ""}` : null) ??
                f.location.component_name ??
                f.location.setting_key ??
                f.location.type;
              return (
                <tr
                  key={f.id}
                  onClick={() => {
                    setSelected(f);
                    setNextStatus(f.status);
                  }}
                  style={{ cursor: "pointer" }}
                >
                  <td>
                    <SeverityBadge severity={f.severity} />
                  </td>
                  <td>{f.title}</td>
                  <td className="mono">{f.source_scanner}</td>
                  <td className="mono">{loc}</td>
                  <td>
                    <ConfidenceBadge tier={f.confidence_tier} />
                  </td>
                  <td>
                    <strong>{f.risk_score.toFixed(1)}</strong>
                  </td>
                  <td>
                    <LifecycleBadge status={f.status} />
                  </td>
                </tr>
              );
            })}
          </tbody>
        </table>
      )}

      {selected && (
        <div
          style={{
            marginTop: 16,
            paddingTop: 14,
            borderTop: "1px solid var(--border)",
          }}
        >
          <div className="page-header" style={{ marginBottom: 8 }}>
            <div>
              <h3>{selected.title}</h3>
              <p className="page-subtitle">
                ID: <span className="mono">{selected.id}</span> · Category:{" "}
                <span className="mono">{selected.category}</span>
              </p>
            </div>
            <button
              type="button"
              className="btn"
              onClick={() => setSelected(null)}
            >
              Close
            </button>
          </div>
          {errMsg && <div className="alert alert-error">{errMsg}</div>}
          <p>{selected.description}</p>
          <p>
            <strong>Remediation:</strong> {selected.remediation}
          </p>
          <p className="page-subtitle">
            <strong>Risk Breakdown ({selected.risk_score.toFixed(1)}/100):</strong>{" "}
            {selected.risk_explanation.summary}
          </p>
          <form className="form-row" onSubmit={(e) => void handleTransition(e)}>
            <div className="field">
              <label htmlFor="domain-status">Lifecycle State</label>
              <select
                id="domain-status"
                value={nextStatus}
                onChange={(e) => setNextStatus(e.target.value as FindingLifecycleState)}
              >
                {LIFECYCLE_STATES.map((st) => (
                  <option key={st} value={st}>
                    {st}
                  </option>
                ))}
              </select>
            </div>
            <div className="field" style={{ flex: 1 }}>
              <label htmlFor="domain-note">Audit Note</label>
              <input
                id="domain-note"
                value={note}
                onChange={(e) => setNote(e.target.value)}
                placeholder="Verification or triage justification"
              />
            </div>
            <button type="submit" className="btn primary" disabled={busy}>
              {busy ? "Updating..." : "Save Lifecycle State"}
            </button>
          </form>
        </div>
      )}
    </div>
  );
}
