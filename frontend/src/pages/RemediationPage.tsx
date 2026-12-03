import { useEffect, useState } from "react";
import { LifecycleBadge, SeverityBadge } from "../components/Badges";
import { PageHeader } from "../components/PageHeader";
import { api } from "../services/api";
import type {
  RemediationRecordResponse,
  UnifiedFindingResponse,
  VerifyFixResponse,
} from "../types/api";

interface Props {
  token: string;
  envId: string;
}

export function RemediationPage({ token, envId }: Props) {
  const [findings, setFindings] = useState<UnifiedFindingResponse[]>([]);
  const [history, setHistory] = useState<RemediationRecordResponse[]>([]);
  const [selectedId, setSelectedId] = useState<string>("");
  const [note, setNote] = useState("Verified after patch deployment");
  const [verifyRes, setVerifyRes] = useState<VerifyFixResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function refresh() {
    if (!envId) return;
    try {
      const list = await api.findings.list(token, {
        environment_id: envId,
        sort: "risk_score_desc",
        limit: 100,
      });
      setFindings(list);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load remediation queue");
    }
  }

  useEffect(() => {
    setSelectedId("");
    setHistory([]);
    setVerifyRes(null);
    void refresh();
  }, [token, envId]);

  async function loadHistory(findingId: string) {
    setSelectedId(findingId);
    try {
      const h = await api.findings.remediations(token, findingId);
      setHistory(h);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load remediation history");
    }
  }

  async function handleVerify(findingId: string) {
    setBusy(true);
    setError(null);
    try {
      const res = await api.findings.verify(token, findingId, note);
      setVerifyRes(res);
      await loadHistory(findingId);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Fix verification failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      <PageHeader
        title="Remediation Queue & Fix Verification"
        subtitle="Risk-prioritised action queue with automated targeted re-scan verification and full audit trail."
      />
      {error && <div className="alert alert-error">{error}</div>}
      {verifyRes && (
        <div className="alert alert-info">
          Verification result for <span className="mono">{verifyRes.finding_id.slice(0, 8)}</span>:{" "}
          <strong>{verifyRes.verification_result}</strong> · Updated status:{" "}
          <strong>{verifyRes.updated_status}</strong> — {verifyRes.summary}
        </div>
      )}

      <div className="card">
        <div className="form-row">
          <div className="field" style={{ flex: 1 }}>
            <label htmlFor="verify-note">Verification Audit Note</label>
            <input
              id="verify-note"
              value={note}
              onChange={(e) => setNote(e.target.value)}
            />
          </div>
        </div>
        <table>
          <thead>
            <tr>
              <th>Risk</th>
              <th>Severity</th>
              <th>Finding</th>
              <th>Status</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {findings.map((f) => (
              <tr key={f.id}>
                <td>
                  <strong>{f.risk_score.toFixed(1)}</strong>
                </td>
                <td>
                  <SeverityBadge severity={f.severity} />
                </td>
                <td>
                  <strong>{f.title}</strong>
                  <div className="page-subtitle">{f.remediation}</div>
                </td>
                <td>
                  <LifecycleBadge status={f.status} />
                </td>
                <td>
                  <div className="btn-row">
                    <button
                      type="button"
                      className="btn"
                      onClick={() => void loadHistory(f.id)}
                    >
                      History
                    </button>
                    <button
                      type="button"
                      className="btn primary"
                      disabled={busy}
                      onClick={() => void handleVerify(f.id)}
                    >
                      Verify Fix
                    </button>
                  </div>
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      {selectedId && (
        <div className="card">
          <h3>Remediation History ({selectedId.slice(0, 8)})</h3>
          {history.length === 0 ? (
            <p className="page-subtitle">No remediation transitions recorded yet.</p>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Timestamp</th>
                  <th>Transition</th>
                  <th>Verification</th>
                  <th>Note</th>
                </tr>
              </thead>
              <tbody>
                {history.map((h) => (
                  <tr key={h.id}>
                    <td className="mono">{h.created_at}</td>
                    <td>
                      {h.previous_status} -&gt; <strong>{h.new_status}</strong>
                    </td>
                    <td className="mono">{h.verification_result ?? "manual"}</td>
                    <td>{h.action_note}</td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      )}
    </div>
  );
}
