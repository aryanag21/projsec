import { useEffect, useState } from "react";
import { PageHeader } from "../components/PageHeader";
import { QuickScanForm } from "../components/QuickScanForm";
import { api } from "../services/api";
import type {
  AssetResponse,
  ScanMode,
  ScanResponse,
  ScopeTargetType,
  ToolHealthStatus,
} from "../types/api";

interface Props {
  token: string;
  envId: string;
}

const CATEGORY_DEFAULTS: Record<string, { targetType: ScopeTargetType; mode: ScanMode }> = {
  secrets: { targetType: "repo_path", mode: "passive" },
  sast: { targetType: "repo_path", mode: "passive" },
  dependencies: { targetType: "repo_path", mode: "passive" },
  iac: { targetType: "repo_path", mode: "passive" },
  network_discovery: { targetType: "ip", mode: "safe_active" },
  network_vuln: { targetType: "ip", mode: "safe_active" },
  api: { targetType: "url", mode: "safe_active" },
  firmware: { targetType: "firmware_hash", mode: "passive" },
  traffic: { targetType: "nic_interface", mode: "passive" },
  mock: { targetType: "repo_path", mode: "safe_active" },
};

export function ScansPage({ token, envId }: Props) {
  const [assets, setAssets] = useState<AssetResponse[]>([]);
  const [scans, setScans] = useState<ScanResponse[]>([]);
  const [tools, setTools] = useState<ToolHealthStatus[]>([]);
  const [category, setCategory] = useState("sast");
  const [error, setError] = useState<string | null>(null);

  async function refresh() {
    try {
      const [sRes, tRes, aRes] = await Promise.all([
        api.scans.list(token, envId || undefined),
        api.scans.tools(token),
        envId ? api.assets.list(token, envId) : Promise.resolve([]),
      ]);
      setScans(sRes);
      setTools(tRes);
      setAssets(aRes);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load scans");
    }
  }

  useEffect(() => {
    void refresh();
  }, [token, envId]);

  useEffect(() => {
    const hasActive = scans.some((s) => s.status === "queued" || s.status === "running");
    if (!hasActive) return;
    const timer = window.setInterval(() => {
      void refresh();
    }, 2500);
    return () => window.clearInterval(timer);
  }, [scans]);

  async function handleCancel(scanId: string) {
    try {
      await api.scans.cancel(token, scanId);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Cancellation failed");
    }
  }

  return (
    <div>
      <PageHeader
        title="Scan Execution & Orchestration"
        subtitle="Scope-validated multi-scanner orchestration with per-task isolation and honest coverage tracking."
        actions={
          <button type="button" className="btn" onClick={() => void refresh()}>
            Refresh Status
          </button>
        }
      />

      {error && <div className="alert alert-error">{error}</div>}

      <div className="card">
        <div className="form-row">
          <div className="field">
            <label htmlFor="scan-category-pick">Scan Category</label>
            <select
              id="scan-category-pick"
              value={category}
              onChange={(e) => setCategory(e.target.value)}
            >
              <option value="secrets">secrets (Gitleaks)</option>
              <option value="sast">sast (Semgrep/Opengrep)</option>
              <option value="dependencies">dependencies (Trivy)</option>
              <option value="iac">iac (Checkov / Trivy)</option>
              <option value="network_discovery">network_discovery (Nmap)</option>
              <option value="network_vuln">network_vuln (Nuclei)</option>
              <option value="api">api (OWASP ZAP / Nuclei)</option>
              <option value="firmware">firmware (Binwalk / EMBA)</option>
              <option value="traffic">traffic (Zeek)</option>
              <option value="mock">mock (Local Test Adapter)</option>
            </select>
          </div>
        </div>
        {envId && (
          <QuickScanForm
            key={`${envId}-${category}`}
            token={token}
            envId={envId}
            assets={assets}
            defaultCategory={category}
            defaultTargetType={CATEGORY_DEFAULTS[category]?.targetType ?? "repo_path"}
            defaultMode={CATEGORY_DEFAULTS[category]?.mode ?? "safe_active"}
            title={`Run ${category} Scan`}
            onLaunched={() => void refresh()}
          />
        )}
      </div>

      <div className="card">
        <h2>Scan History ({scans.length})</h2>
        <table>
          <thead>
            <tr>
              <th>Scan</th>
              <th>Category & Target</th>
              <th>Mode</th>
              <th>Status</th>
              <th>Tasks</th>
              <th>Actions</th>
            </tr>
          </thead>
          <tbody>
            {scans.map((s) => (
              <tr key={s.id}>
                <td className="mono">{s.id.slice(0, 8)}</td>
                <td>
                  <strong>{s.scan_category}</strong>
                  <div className="mono">{s.target_summary}</div>
                  {s.coverage_notes.length > 0 && (
                    <div className="page-subtitle">{s.coverage_notes.join(" · ")}</div>
                  )}
                </td>
                <td>{s.scan_mode}</td>
                <td>
                  <span className="badge status-badge">{s.status}</span>
                </td>
                <td className="mono">
                  {s.tasks.map((t) => `${t.tool_name}:${t.status}`).join(", ")}
                </td>
                <td>
                  {(s.status === "queued" || s.status === "running") && (
                    <button
                      type="button"
                      className="btn danger"
                      onClick={() => void handleCancel(s.id)}
                    >
                      Cancel
                    </button>
                  )}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>

      <div className="card">
        <h2>Registered Scanner Availability</h2>
        <table>
          <thead>
            <tr>
              <th>Tool</th>
              <th>Execution Mode</th>
              <th>Available</th>
              <th>Version</th>
              <th>Notes</th>
            </tr>
          </thead>
          <tbody>
            {tools.map((t) => (
              <tr key={t.tool_name}>
                <td className="mono">{t.tool_name}</td>
                <td>{t.execution_mode}</td>
                <td>{t.available ? "Yes" : "Unavailable"}</td>
                <td className="mono">{t.version ?? "—"}</td>
                <td className="page-subtitle">{t.details || t.licence_note}</td>
              </tr>
            ))}
          </tbody>
        </table>
      </div>
    </div>
  );
}
