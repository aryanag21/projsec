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

const CODE_CATEGORIES = new Set([
  "secret_exposure",
  "sast",
  "sast_weakness",
  "iac_misconfig",
  "iac_misconfiguration",
]);

export function SourceCodePage({ token, envId }: Props) {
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
      setAssets(aRes.filter((a) => a.asset_type === "repository" || a.asset_type === "application"));
      setFindings(
        fRes.filter(
          (f) =>
            CODE_CATEGORIES.has(f.category) ||
            ["gitleaks", "semgrep", "checkov"].includes(f.source_scanner),
        ),
      );
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load code security data");
    }
  }

  useEffect(() => {
    void refresh();
  }, [token, envId]);

  return (
    <div>
      <PageHeader
        title="Source Code, Secrets & IaC Security"
        subtitle="Static analysis (SAST), masked secret detection (SHA-256 salted storage), and Infrastructure-as-Code posture."
      />
      {error && <div className="alert alert-error">{error}</div>}
      {envId && (
        <QuickScanForm
          token={token}
          envId={envId}
          assets={assets}
          defaultCategory="sast"
          defaultTargetType="repo_path"
          title="Scan Repository (SAST)"
          onLaunched={() => void refresh()}
        />
      )}
      <DomainFindingsPanel
        token={token}
        findings={findings}
        emptyMessage="No source-code, secret, or IaC findings in this environment yet."
        onFindingUpdated={(updated) =>
          setFindings((prev) => prev.map((x) => (x.id === updated.id ? updated : x)))
        }
      />
    </div>
  );
}
