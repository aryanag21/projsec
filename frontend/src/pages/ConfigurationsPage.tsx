import { useEffect, useState } from "react";
import { DomainFindingsPanel } from "../components/DomainFindingsPanel";
import { PageHeader } from "../components/PageHeader";
import { useAuth } from "../features/auth/AuthContext";
import { api } from "../services/api";
import type {
  AssetResponse,
  BaselineResponse,
  HostAuditResponse,
  UnifiedFindingResponse,
} from "../types/api";

interface Props {
  token: string;
  envId: string;
}

export function ConfigurationsPage({ token, envId }: Props) {
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";
  const [assets, setAssets] = useState<AssetResponse[]>([]);
  const [selectedAssetId, setSelectedAssetId] = useState("");
  const [baselines, setBaselines] = useState<BaselineResponse[]>([]);
  const [findings, setFindings] = useState<UnifiedFindingResponse[]>([]);
  const [lastAudit, setLastAudit] = useState<HostAuditResponse | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function refresh() {
    if (!envId) return;
    try {
      const [aRes, cRes, fRes] = await Promise.all([
        api.assets.list(token, envId),
        api.platformOps.listConfigs(token, envId),
        api.findings.list(token, { environment_id: envId, limit: 250 }),
      ]);
      const hostAssets = aRes.filter((a) => a.asset_type === "host");
      setAssets(hostAssets);
      if (hostAssets[0] && !selectedAssetId) setSelectedAssetId(hostAssets[0].id);
      setBaselines(cRes);
      setFindings(
        fRes.filter(
          (f) =>
            f.category === "config_drift" ||
            f.category === "firewall_misconfig" ||
            f.category === "os_misconfig" ||
            f.category === "host_misconfiguration" ||
            f.source_scanner.includes("collector"),
        ),
      );
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load configuration posture");
    }
  }

  useEffect(() => {
    setLastAudit(null);
    setSelectedAssetId("");
    void refresh();
  }, [token, envId]);

  const activeAssetId = assets.some((a) => a.id === selectedAssetId)
    ? selectedAssetId
    : (assets[0]?.id ?? "");

  async function handleApproveBaseline() {
    if (!activeAssetId) return;
    setBusy(true);
    setError(null);
    try {
      await api.platformOps.approveBaseline(token, activeAssetId);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Baseline approval failed");
    } finally {
      setBusy(false);
    }
  }

  async function handleHostAudit() {
    if (!activeAssetId) return;
    setBusy(true);
    setError(null);
    try {
      const res = await api.platformOps.runHostAudit(token, activeAssetId);
      setLastAudit(res);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Host audit failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      <PageHeader
        title="Host Configuration, Baselines & Patch Audit"
        subtitle="Read-only OS firewall, registry/sysctl posture inspection, software inventory sync, and approved baseline drift checks."
      />
      {error && <div className="alert alert-error">{error}</div>}
      {lastAudit && (
        <div className="alert alert-info">
          Audit completed: recorded {lastAudit.software_recorded} installed packages, created/updated{" "}
          {lastAudit.findings_created_or_updated} findings, drift{" "}
          {lastAudit.drift_detected ? "DETECTED" : "not detected"}.
        </div>
      )}

      <div className="card">
        <h3>Local Host Audit & Baseline Controls</h3>
        <div className="form-row">
          <div className="field">
            <label htmlFor="cfg-host">Host Asset</label>
            <select
              id="cfg-host"
              value={activeAssetId}
              onChange={(e) => setSelectedAssetId(e.target.value)}
            >
              {assets.length === 0 && <option value="">Register a host asset first</option>}
              {assets.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name} ({a.identifier})
                </option>
              ))}
            </select>
          </div>
          {isAdmin && (
            <button
              type="button"
              className="btn"
              disabled={busy || !activeAssetId}
              onClick={() => void handleApproveBaseline()}
            >
              Capture & Approve Baseline
            </button>
          )}
          <button
            type="button"
            className="btn primary"
            disabled={busy || !activeAssetId}
            onClick={() => void handleHostAudit()}
          >
            {busy ? "Running..." : "Run Host Audit"}
          </button>
        </div>
      </div>

      <div className="card">
        <h2>Approved Configuration Baselines ({baselines.length})</h2>
        {baselines.length === 0 ? (
          <p className="page-subtitle">No baselines captured yet.</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Asset ID</th>
                <th>Config Type</th>
                <th>Baseline Hash</th>
                <th>Approved At</th>
                <th>Drift State</th>
              </tr>
            </thead>
            <tbody>
              {baselines.map((b) => (
                <tr key={b.id}>
                  <td className="mono">{b.asset_id.slice(0, 8)}</td>
                  <td className="mono">{b.config_type}</td>
                  <td className="mono">{b.baseline_hash.slice(0, 16)}...</td>
                  <td>{b.approved_at}</td>
                  <td>
                    <span className={`badge ${b.drift_detected ? "sev-high" : "status-resolved"}`}>
                      {b.drift_detected ? "Drift Detected" : "Aligned"}
                    </span>
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <DomainFindingsPanel
        token={token}
        findings={findings}
        emptyMessage="No configuration or baseline drift findings in this environment."
        onFindingUpdated={(updated) =>
          setFindings((prev) => prev.map((x) => (x.id === updated.id ? updated : x)))
        }
      />
    </div>
  );
}
