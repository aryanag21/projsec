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

export function FirmwarePage({ token, envId }: Props) {
  const [assets, setAssets] = useState<AssetResponse[]>([]);
  const [findings, setFindings] = useState<UnifiedFindingResponse[]>([]);
  const [file, setFile] = useState<File | null>(null);
  const [uploadStatus, setUploadStatus] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [workerConfigured, setWorkerConfigured] = useState<boolean>(false);

  async function refresh() {
    if (!envId) return;
    try {
      const [aRes, fRes, pRes] = await Promise.all([
        api.assets.list(token, envId, "firmware_image"),
        api.findings.list(token, { environment_id: envId, limit: 250 }),
        api.platformOps.prerequisites(token),
      ]);
      setAssets(aRes);
      setWorkerConfigured(pRes.linux_worker_configured);
      setFindings(
        fRes.filter(
          (f) =>
            f.category.startsWith("firmware") ||
            f.source_scanner === "binwalk" ||
            f.source_scanner === "emba",
        ),
      );
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load firmware workspace");
    }
  }

  useEffect(() => {
    setUploadStatus(null);
    void refresh();
  }, [token, envId]);

  async function handleUpload(e: React.FormEvent) {
    e.preventDefault();
    if (!envId || !file) return;
    try {
      const res = await api.reports.uploadFirmware(token, envId, file);
      setUploadStatus(
        `Uploaded ${res.asset.name} (SHA-256: ${res.sha256.slice(0, 16)}...) and registered asset.`,
      );
      setFile(null);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Firmware upload failed");
    }
  }

  return (
    <div>
      <PageHeader
        title="Static Firmware Analysis"
        subtitle="Bounded archive/filesystem extraction, embedded credentials, private keys, and firmware component checks (no live emulation in v1.0)."
      />
      <div className="alert alert-info">
        Linux Analysis Worker: <strong>{workerConfigured ? "Configured (EMBA/Binwalk dispatch)" : "Local mode (Windows uses Binwalk static analysis; deep EMBA requires Linux Worker)"}</strong>
      </div>
      {error && <div className="alert alert-error">{error}</div>}
      {uploadStatus && <div className="alert alert-info">{uploadStatus}</div>}

      <div className="card">
        <h3>Upload Firmware Binary</h3>
        <form className="form-row" onSubmit={(e) => void handleUpload(e)}>
          <div className="field" style={{ flex: 1 }}>
            <label htmlFor="fw-upload">Firmware Image (.bin / .img / .tar.gz, max 256 MiB)</label>
            <input
              id="fw-upload"
              type="file"
              onChange={(e) => setFile(e.target.files?.[0] ?? null)}
            />
          </div>
          <button type="submit" className="btn primary" disabled={!file || !envId}>
            Upload Firmware
          </button>
        </form>
      </div>

      {envId && (
        <QuickScanForm
          token={token}
          envId={envId}
          assets={assets}
          defaultCategory="firmware"
          defaultTargetType="firmware_hash"
          title="Scan Firmware Image"
          onLaunched={() => void refresh()}
        />
      )}

      <DomainFindingsPanel
        token={token}
        findings={findings}
        emptyMessage="No static firmware findings yet."
        onFindingUpdated={(updated) =>
          setFindings((prev) => prev.map((x) => (x.id === updated.id ? updated : x)))
        }
      />
    </div>
  );
}
