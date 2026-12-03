import { useEffect, useState } from "react";
import { DomainFindingsPanel } from "../components/DomainFindingsPanel";
import { PageHeader } from "../components/PageHeader";
import { QuickScanForm } from "../components/QuickScanForm";
import { api } from "../services/api";
import type { AssetResponse, DependencyResponse, UnifiedFindingResponse } from "../types/api";

interface Props {
  token: string;
  envId: string;
}

export function DependenciesPage({ token, envId }: Props) {
  const [assets, setAssets] = useState<AssetResponse[]>([]);
  const [deps, setDeps] = useState<DependencyResponse[]>([]);
  const [findings, setFindings] = useState<UnifiedFindingResponse[]>([]);
  const [error, setError] = useState<string | null>(null);

  async function refresh() {
    if (!envId) return;
    try {
      const [aRes, dRes, fRes] = await Promise.all([
        api.assets.list(token, envId),
        api.reports.dependencies(token, envId),
        api.findings.list(token, { environment_id: envId, limit: 250 }),
      ]);
      setAssets(aRes);
      setDeps(dRes);
      setFindings(
        fRes.filter(
          (f) =>
            f.category === "dependency_vulnerability" ||
            f.category === "container_misconfig" ||
            f.category === "container_misconfiguration" ||
            f.source_scanner === "trivy" ||
            f.source_scanner === "syft",
        ),
      );
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load dependencies");
    }
  }

  useEffect(() => {
    void refresh();
  }, [token, envId]);

  return (
    <div>
      <PageHeader
        title="Dependencies, SBOM & Container Supply Chain"
        subtitle="Discovered direct/transitive components, SPDX/CycloneDX packages, and Trivy/Syft CVE matches."
      />
      {error && <div className="alert alert-error">{error}</div>}
      {envId && (
        <QuickScanForm
          token={token}
          envId={envId}
          assets={assets}
          defaultCategory="dependencies"
          defaultTargetType="repo_path"
          title="Run Dependency & SBOM Scan"
          onLaunched={() => void refresh()}
        />
      )}

      <div className="card">
        <h2>Software Components ({deps.length})</h2>
        {deps.length === 0 ? (
          <p className="page-subtitle">No dependencies recorded yet.</p>
        ) : (
          <table>
            <thead>
              <tr>
                <th>Package</th>
                <th>Version</th>
                <th>Ecosystem</th>
                <th>Direct</th>
                <th>Licence</th>
              </tr>
            </thead>
            <tbody>
              {deps.slice(0, 50).map((d) => (
                <tr key={d.id}>
                  <td>
                    <strong>{d.name}</strong>
                    {d.purl && <div className="mono">{d.purl}</div>}
                  </td>
                  <td className="mono">{d.version}</td>
                  <td>{d.ecosystem}</td>
                  <td>{d.is_direct ? "Direct" : "Transitive"}</td>
                  <td>{d.license ?? "Unknown"}</td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <DomainFindingsPanel
        token={token}
        findings={findings}
        emptyMessage="No dependency or container CVE findings recorded."
        onFindingUpdated={(updated) =>
          setFindings((prev) => prev.map((x) => (x.id === updated.id ? updated : x)))
        }
      />
    </div>
  );
}
