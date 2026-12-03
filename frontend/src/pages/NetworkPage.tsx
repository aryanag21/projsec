import { useEffect, useState } from "react";
import { DomainFindingsPanel } from "../components/DomainFindingsPanel";
import { PageHeader } from "../components/PageHeader";
import { QuickScanForm } from "../components/QuickScanForm";
import { api } from "../services/api";
import type { AssetResponse, UnifiedFindingResponse } from "../types/api";

interface Props {
  token: string;
  envId: string;
}

export function NetworkPage({ token, envId }: Props) {
  const [assets, setAssets] = useState<AssetResponse[]>([]);
  const [findings, setFindings] = useState<UnifiedFindingResponse[]>([]);
  const [error, setError] = useState<string | null>(null);

  async function refresh() {
    if (!envId) return;
    try {
      const [aRes, fRes] = await Promise.all([
        api.assets.list(token, envId),
        api.findings.list(token, { environment_id: envId, limit: 250 }),
      ]);
      setAssets(aRes.filter((a) => a.asset_type === "host" || a.asset_type === "service"));
      setFindings(
        fRes.filter(
          (f) =>
            f.source_scanner === "nmap" ||
            f.category === "network_exposure" ||
            f.category === "tls_weakness" ||
            f.category === "network_vulnerability",
        ),
      );
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load network security data");
    }
  }

  useEffect(() => {
    void refresh();
  }, [token, envId]);

  return (
    <div>
      <PageHeader
        title="Network, Ports & TLS Security"
        subtitle="Authorised Nmap host/service discovery and safe Nuclei TLS/network vulnerability checks."
      />
      {error && <div className="alert alert-error">{error}</div>}
      {envId && (
        <QuickScanForm
          token={token}
          envId={envId}
          assets={assets}
          defaultCategory="network_discovery"
          defaultTargetType="ip"
          title="Run Scoped Network Discovery"
          onLaunched={() => void refresh()}
        />
      )}
      <DomainFindingsPanel
        token={token}
        findings={findings}
        emptyMessage="No network or TLS findings in this environment."
        onFindingUpdated={(updated) =>
          setFindings((prev) => prev.map((x) => (x.id === updated.id ? updated : x)))
        }
      />
    </div>
  );
}
