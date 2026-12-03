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

export function ApiSecurityPage({ token, envId }: Props) {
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
      setAssets(
        aRes.filter(
          (a) => a.asset_type === "api_endpoint" || a.asset_type === "application",
        ),
      );
      setFindings(
        fRes.filter(
          (f) =>
            f.source_scanner === "zap" ||
            f.category.startsWith("api_") ||
            f.category.startsWith("web_"),
        ),
      );
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load API security data");
    }
  }

  useEffect(() => {
    void refresh();
  }, [token, envId]);

  return (
    <div>
      <PageHeader
        title="API & Web Application Security"
        subtitle="Registered endpoint assessments using safe OWASP ZAP baselines and Nuclei HTTP templates (rate-limited, scope-locked)."
      />
      {error && <div className="alert alert-error">{error}</div>}
      {envId && (
        <QuickScanForm
          token={token}
          envId={envId}
          assets={assets}
          defaultCategory="api"
          defaultTargetType="url"
          title="Run Safe Web & API Baseline Scan"
          onLaunched={() => void refresh()}
        />
      )}
      <DomainFindingsPanel
        token={token}
        findings={findings}
        emptyMessage="No web or API findings in this environment yet."
        onFindingUpdated={(updated) =>
          setFindings((prev) => prev.map((x) => (x.id === updated.id ? updated : x)))
        }
      />
    </div>
  );
}
