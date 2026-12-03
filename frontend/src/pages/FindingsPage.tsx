import { useEffect, useState } from "react";
import { ConfidenceBadge, LifecycleBadge, SeverityBadge } from "../components/Badges";
import { PageHeader } from "../components/PageHeader";
import { api } from "../services/api";
import {
  LIFECYCLE_STATES,
  type CorrelationGroupResponse,
  type FindingLifecycleState,
  type Severity,
  type UnifiedFindingResponse,
} from "../types/api";

interface Props {
  token: string;
  envId: string;
  initialFindingId?: string;
}

export function FindingsPage({ token, envId, initialFindingId }: Props) {
  const [findings, setFindings] = useState<UnifiedFindingResponse[]>([]);
  const [severityFilter, setSeverityFilter] = useState<string>("");
  const [statusFilter, setStatusFilter] = useState<string>("");
  const [search, setSearch] = useState("");
  const [selected, setSelected] = useState<UnifiedFindingResponse | null>(null);
  const [related, setRelated] = useState<CorrelationGroupResponse[]>([]);
  const [explanation, setExplanation] = useState<Record<string, string> | null>(null);
  const [nextStatus, setNextStatus] = useState<FindingLifecycleState>("under review");
  const [note, setNote] = useState("");
  const [verifying, setVerifying] = useState(false);
  const [explainingAi, setExplainingAi] = useState(false);
  const [statusMsg, setStatusMsg] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  async function refresh() {
    try {
      const list = await api.findings.list(token, {
        environment_id: envId || undefined,
        severity: (severityFilter || undefined) as Severity | undefined,
        status: (statusFilter || undefined) as FindingLifecycleState | undefined,
        search: search.trim() || undefined,
        sort: "risk_score_desc",
      });
      setFindings(list);
      setError(null);
      return list;
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load findings");
      return [];
    }
  }

  useEffect(() => {
    void refresh();
  }, [token, envId, severityFilter, statusFilter, search]);

  async function selectFinding(f: UnifiedFindingResponse) {
    setSelected(f);
    setNextStatus(f.status);
    setExplanation(null);
    try {
      const [rel, exp] = await Promise.all([
        api.correlation.relatedForFinding(token, f.id),
        api.findings.explain(token, f.id, false),
      ]);
      setRelated(rel);
      setExplanation(exp);
    } catch {
      setRelated([]);
    }
  }

  useEffect(() => {
    if (!initialFindingId || findings.length === 0) return;
    const match = findings.find((f) => f.id === initialFindingId);
    if (match && selected?.id !== match.id) {
      void selectFinding(match);
    }
  }, [initialFindingId, findings]);

  async function handleStatusSubmit(e: React.FormEvent) {
    e.preventDefault();
    if (!selected) return;
    try {
      const updated = await api.findings.updateStatus(token, selected.id, nextStatus, note);
      setSelected(updated);
      setNote("");
      setStatusMsg(`Updated status to '${updated.status}'.`);
      setFindings((prev) => prev.map((x) => (x.id === updated.id ? updated : x)));
    } catch (err) {
      setError(err instanceof Error ? err.message : "Status update failed");
    }
  }

  async function handleVerifyFix() {
    if (!selected || verifying) return;
    setVerifying(true);
    setError(null);
    try {
      const res = await api.findings.verify(
        token,
        selected.id,
        note.trim() || "Verified via Unified Findings Explorer",
      );
      setStatusMsg(`Verification result (${res.verification_result}): ${res.summary}`);
      const list = await refresh();
      const updated = list.find((f) => f.id === selected.id);
      if (updated) {
        setSelected(updated);
        setNextStatus(updated.status);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : "Fix verification failed");
    } finally {
      setVerifying(false);
    }
  }

  async function handleExplainAi() {
    if (!selected || explainingAi) return;
    setExplainingAi(true);
    setError(null);
    try {
      const exp = await api.findings.explain(token, selected.id, true);
      setExplanation(exp);
      setStatusMsg(
        `Explanation generated via ${exp.source ?? exp.mode ?? "explanation engine"}.`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Explanation request failed");
    } finally {
      setExplainingAi(false);
    }
  }

  return (
    <div>
      <PageHeader
        title="Unified Findings Explorer"
        subtitle="Cross-layer normalised findings with deduplication, explainable risk scoring, and strict 6-state lifecycle tracking."
      />
      {error && <div className="alert alert-error">{error}</div>}
      {statusMsg && <div className="alert alert-info">{statusMsg}</div>}

      <div className="card">
        <div className="form-row">
          <div className="field">
            <label htmlFor="flt-sev">Severity</label>
            <select
              id="flt-sev"
              value={severityFilter}
              onChange={(e) => setSeverityFilter(e.target.value)}
            >
              <option value="">All Severities</option>
              <option value="critical">critical</option>
              <option value="high">high</option>
              <option value="medium">medium</option>
              <option value="low">low</option>
              <option value="informational">informational</option>
            </select>
          </div>
          <div className="field">
            <label htmlFor="flt-status">Lifecycle State</label>
            <select
              id="flt-status"
              value={statusFilter}
              onChange={(e) => setStatusFilter(e.target.value)}
            >
              <option value="">All States</option>
              {LIFECYCLE_STATES.map((st) => (
                <option key={st} value={st}>
                  {st}
                </option>
              ))}
            </select>
          </div>
          <div className="field" style={{ flex: 1 }}>
            <label htmlFor="flt-search">Search Title / Description</label>
            <input
              id="flt-search"
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="Filter by CVE, secret, endpoint, or keyword..."
            />
          </div>
        </div>

        <table>
          <thead>
            <tr>
              <th>Severity</th>
              <th>Title</th>
              <th>Category</th>
              <th>Scanner</th>
              <th>Confidence</th>
              <th>Risk Score</th>
              <th>Status</th>
            </tr>
          </thead>
          <tbody>
            {findings.map((f) => (
              <tr
                key={f.id}
                style={{ cursor: "pointer" }}
                onClick={() => void selectFinding(f)}
              >
                <td>
                  <SeverityBadge severity={f.severity} />
                </td>
                <td>{f.title}</td>
                <td className="mono">{f.category}</td>
                <td className="mono">{f.source_scanner}</td>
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
            ))}
          </tbody>
        </table>
      </div>

      {selected && (
        <div className="card">
          <div className="page-header" style={{ marginBottom: 10 }}>
            <div>
              <h2>{selected.title}</h2>
              <div className="page-subtitle">
                Identifiers:{" "}
                <span className="mono">
                  {selected.vuln_identifiers.length > 0
                    ? selected.vuln_identifiers.join(", ")
                    : "None"}
                </span>{" "}
                · Dedup Fingerprint: <span className="mono">{selected.dedup_fingerprint.slice(0, 16)}</span>
              </div>
            </div>
            <div className="btn-row">
              <button
                type="button"
                className="btn"
                disabled={explainingAi}
                onClick={() => void handleExplainAi()}
              >
                {explainingAi ? "Explaining..." : "AI Explain"}
              </button>
              <button
                type="button"
                className="btn"
                disabled={verifying}
                onClick={() => void handleVerifyFix()}
              >
                {verifying ? "Verifying..." : "Verify Fix"}
              </button>
              <button
                type="button"
                className="btn"
                onClick={() => setSelected(null)}
              >
                Close Detail
              </button>
            </div>
          </div>

          <div className="grid-2">
            <div>
              <h3>Technical Details & Evidence</h3>
              <p>{selected.description}</p>
              <p>
                <strong>Remediation:</strong> {selected.remediation}
              </p>
              {explanation && (
                <div className="alert alert-info">
                  <strong>
                    Plain-English Summary ({explanation.source ?? explanation.mode ?? "deterministic"}):
                  </strong>{" "}
                  {explanation.plain_summary ??
                    explanation.summary ??
                    explanation.plain_english_summary ??
                    JSON.stringify(explanation)}
                </div>
              )}
              <h4>Sanitised Evidence ({selected.evidence.length})</h4>
              <ul>
                {selected.evidence.map((ev, idx) => (
                  <li key={idx}>
                    <span className="mono">[{ev.source_scanner} · {ev.evidence_type}]</span>{" "}
                    {ev.summary}
                  </li>
                ))}
              </ul>
            </div>

            <div>
              <h3>Explainable Risk Breakdown ({selected.risk_score.toFixed(1)} / 100)</h3>
              <div className="risk-bar-bg" style={{ marginBottom: 8 }}>
                <div
                  className="risk-bar-fill"
                  style={{ width: `${Math.min(100, selected.risk_score)}%` }}
                />
              </div>
              <p className="page-subtitle">{selected.risk_explanation.summary}</p>
              <ul className="mono">
                <li>base_severity: {selected.risk_explanation.base_severity}</li>
                <li>confidence_factor: {selected.risk_explanation.confidence_factor}</li>
                <li>exposure_multiplier: {selected.risk_explanation.exposure_multiplier}</li>
                <li>criticality_multiplier: {selected.risk_explanation.criticality_multiplier}</li>
                <li>exploit_bonus: {selected.risk_explanation.exploit_bonus}</li>
                <li>mitigation_deduction: {selected.risk_explanation.mitigation_deduction}</li>
              </ul>

              {related.length > 0 && (
                <>
                  <h4>Related Correlation Groups</h4>
                  <ul>
                    {related.map((r) => (
                      <li key={r.id}>
                        <strong>{r.title}</strong> ({r.composite_risk.toFixed(1)})
                      </li>
                    ))}
                  </ul>
                </>
              )}

              <h4>Lifecycle Triage</h4>
              <form className="form-row" onSubmit={(e) => void handleStatusSubmit(e)}>
                <div className="field">
                  <label htmlFor="detail-status">State</label>
                  <select
                    id="detail-status"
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
                  <label htmlFor="detail-note">Note</label>
                  <input
                    id="detail-note"
                    value={note}
                    onChange={(e) => setNote(e.target.value)}
                    placeholder="Reason for triage transition"
                  />
                </div>
                <button type="submit" className="btn primary">
                  Update State
                </button>
              </form>
            </div>
          </div>
        </div>
      )}
    </div>
  );
}
