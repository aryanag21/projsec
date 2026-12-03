import { useEffect, useState } from "react";
import { SeverityBadge } from "../components/Badges";
import type { PageKey } from "../components/Layout";
import { PageHeader } from "../components/PageHeader";
import { api } from "../services/api";
import type {
  AssetPriorityResponse,
  AssetResponse,
  CorrelationGroupResponse,
  UnifiedFindingResponse,
} from "../types/api";

interface OverviewPageProps {
  token: string;
  envId: string;
  onNavigate: (page: PageKey) => void;
  onQuickProjectAudit: (directoryPath: string) => void;
  onOpenAsset: (assetId: string) => void;
  onOpenFinding: (findingId: string) => void;
}

export function OverviewPage({
  token,
  envId,
  onNavigate,
  onQuickProjectAudit,
  onOpenAsset,
  onOpenFinding,
}: OverviewPageProps) {
  const [findings, setFindings] = useState<UnifiedFindingResponse[]>([]);
  const [assets, setAssets] = useState<AssetResponse[]>([]);
  const [priorities, setPriorities] = useState<AssetPriorityResponse[]>([]);
  const [correlations, setCorrelations] = useState<CorrelationGroupResponse[]>([]);
  const [quickDir, setQuickDir] = useState("");
  const [error, setError] = useState<string | null>(null);
  const [busyCorrelate, setBusyCorrelate] = useState(false);

  useEffect(() => {
    if (!envId) return;
    let active = true;
    async function load() {
      try {
        const [fRes, aRes, pRes, cRes] = await Promise.all([
          api.findings.list(token, { environment_id: envId, limit: 200 }),
          api.assets.list(token, envId),
          api.correlation.priorities(token, envId),
          api.correlation.list(token, envId),
        ]);
        if (!active) return;
        setFindings(fRes);
        setAssets(aRes);
        setPriorities(pRes);
        setCorrelations(cRes);
        setError(null);
      } catch (err) {
        if (active) setError(err instanceof Error ? err.message : "Failed to load overview");
      }
    }
    void load();
    return () => {
      active = false;
    };
  }, [token, envId]);

  async function handleCorrelate() {
    if (!envId) return;
    setBusyCorrelate(true);
    try {
      const [cRes, pRes] = await Promise.all([
        api.correlation.run(token, envId),
        api.correlation.priorities(token, envId),
      ]);
      setCorrelations(cRes);
      setPriorities(pRes);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Correlation failed");
    } finally {
      setBusyCorrelate(false);
    }
  }

  const activeFindings = findings.filter(
    (f) => f.status !== "resolved" && f.status !== "false positive",
  );
  const critCount = activeFindings.filter((f) => f.severity === "critical").length;
  const highCount = activeFindings.filter((f) => f.severity === "high").length;

  return (
    <div>
      <PageHeader
        title="Security posture overview"
        subtitle="Unified risk intelligence, asset priority ranking, and cross-layer correlation across this environment."
        actions={
          <>
            <button
              type="button"
              className="btn"
              disabled={!envId || busyCorrelate}
              onClick={() => void handleCorrelate()}
            >
              {busyCorrelate ? "Correlating..." : "Run correlation"}
            </button>
            <button type="button" className="btn primary" onClick={() => onNavigate("scans")}>
              Launch scan
            </button>
          </>
        }
      />

      {error && <div className="alert alert-error">{error}</div>}

      <section className="cmd" aria-label="Quick project directory audit">
        <form
          onSubmit={(e) => {
            e.preventDefault();
            if (quickDir.trim()) onQuickProjectAudit(quickDir.trim());
          }}
        >
          <div className="bar">
            <div className="field">
              <label htmlFor="overview-quick-dir">Folder</label>
              <input
                id="overview-quick-dir"
                spellCheck={false}
                value={quickDir}
                onChange={(e) => setQuickDir(e.target.value)}
                placeholder="Paste any local project path (e.g. C:\Users\you\projects\my-app)"
              />
            </div>
            <button type="submit" className="btn primary" disabled={!quickDir.trim()}>
              Audit project
            </button>
          </div>
        </form>
        <p className="hint">
          Understands stack &amp; manifests, inspects files &amp; secrets, runs installed CLI scanners, and highlights alerts cleanly.
        </p>
      </section>

      {!envId && (
        <div className="alert alert-warn">
          No environment selected yet. Auditing a project directory above creates one automatically, or visit Settings &amp; prerequisites.
        </div>
      )}

      <div className="grid-4">
        <div className="card">
          <div className="stat-label">Active critical / high</div>
          <div className="stat-value">
            {critCount} / {highCount}
          </div>
          <div className="page-subtitle">{activeFindings.length} open total findings</div>
        </div>
        <div className="card">
          <div className="stat-label">Registered assets</div>
          <div className="stat-value">{assets.length}</div>
          <div className="page-subtitle">Hosts, repos, endpoints &amp; firmware</div>
        </div>
        <div className="card">
          <div className="stat-label">Correlation chains</div>
          <div className="stat-value">{correlations.length}</div>
          <div className="page-subtitle">Cross-layer risk links detected</div>
        </div>
        <div className="card">
          <div className="stat-label">Highest asset risk</div>
          <div className="stat-value">
            {priorities[0] ? priorities[0].priority_score.toFixed(1) : "0.0"}
          </div>
          <div className="page-subtitle">{priorities[0]?.asset_name ?? "No ranked assets"}</div>
        </div>
      </div>

      <div className="grid-2">
        <div className="card">
          <h2>Prioritised assets</h2>
          {priorities.length === 0 ? (
            <p className="page-subtitle">No asset priority rankings available yet.</p>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Asset</th>
                  <th>Exposure</th>
                  <th>Open</th>
                  <th>Priority</th>
                </tr>
              </thead>
              <tbody>
                {priorities.slice(0, 8).map((p) => (
                  <tr
                    key={p.asset_id}
                    style={{ cursor: "pointer" }}
                    onClick={() => onOpenAsset(p.asset_id)}
                  >
                    <td>
                      <strong>{p.asset_name}</strong>
                      <div className="page-subtitle">{p.rationale}</div>
                    </td>
                    <td>{p.exposure}</td>
                    <td>{p.open_findings_count}</td>
                    <td>
                      <strong>{p.priority_score.toFixed(1)}</strong>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>

        <div className="card">
          <h2>Cross-layer correlation groups</h2>
          {correlations.length === 0 ? (
            <p className="page-subtitle">
              No correlation groups identified yet. Run scans and trigger correlation.
            </p>
          ) : (
            <table>
              <thead>
                <tr>
                  <th>Correlation</th>
                  <th>Type</th>
                  <th>Findings</th>
                  <th>Risk</th>
                </tr>
              </thead>
              <tbody>
                {correlations.slice(0, 8).map((c) => (
                  <tr key={c.id}>
                    <td>
                      <strong>{c.title}</strong>
                      <div className="page-subtitle">{c.rationale}</div>
                    </td>
                    <td className="mono">{c.correlation_type}</td>
                    <td>{c.finding_ids.length}</td>
                    <td>
                      <strong>{c.composite_risk.toFixed(1)}</strong>
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          )}
        </div>
      </div>

      <div className="card">
        <h2>Top unresolved findings</h2>
        {activeFindings.length === 0 ? (
          <p className="page-subtitle">No open findings in this environment.</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Severity</th>
                <th>Title</th>
                <th>Scanner</th>
                <th>Risk score</th>
                <th>Status</th>
              </tr>
            </thead>
            <tbody>
              {activeFindings.slice(0, 6).map((f) => (
                <tr
                  key={f.id}
                  style={{ cursor: "pointer" }}
                  onClick={() => onOpenFinding(f.id)}
                >
                  <td>
                    <SeverityBadge severity={f.severity} />
                  </td>
                  <td>{f.title}</td>
                  <td className="mono">{f.source_scanner}</td>
                  <td>{f.risk_score.toFixed(1)}</td>
                  <td>{f.status}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>
    </div>
  );
}
