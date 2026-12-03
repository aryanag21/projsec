import { useEffect, useRef, useState } from "react";
import { api } from "../services/api";
import type {
  AssetResponse,
  ScanMode,
  ScopeTargetType,
} from "../types/api";

interface QuickScanFormProps {
  token: string;
  envId: string;
  assets: AssetResponse[];
  defaultCategory: string;
  defaultTargetType: ScopeTargetType;
  defaultMode?: ScanMode;
  title?: string;
  onLaunched?: () => void;
}

function resolveDefaultTarget(asset: AssetResponse | undefined, targetType: ScopeTargetType): string {
  if (!asset) return "";
  if (targetType === "firmware_hash") {
    const sha = asset.metadata?.sha256;
    if (typeof sha === "string" && sha.length === 64) {
      return sha;
    }
  }
  return asset.identifier;
}

export function QuickScanForm({
  token,
  envId,
  assets,
  defaultCategory,
  defaultTargetType,
  defaultMode = "safe_active",
  title = "Launch Scoped Scan",
  onLaunched,
}: QuickScanFormProps) {
  const [assetId, setAssetId] = useState<string>(assets[0]?.id ?? "");
  const [targetType, setTargetType] = useState<ScopeTargetType>(defaultTargetType);
  const [targetValue, setTargetValue] = useState<string>(() =>
    resolveDefaultTarget(assets[0], defaultTargetType),
  );
  const [scanMode, setScanMode] = useState<ScanMode>(defaultMode);
  const [busy, setBusy] = useState(false);
  const [message, setMessage] = useState<string | null>(null);
  const [error, setError] = useState<string | null>(null);

  const selectedAssetId = assets.some((a) => a.id === assetId) ? assetId : (assets[0]?.id ?? "");

  const prevEnvRef = useRef(envId);

  useEffect(() => {
    const active = assets.find((a) => a.id === selectedAssetId);
    if (prevEnvRef.current !== envId) {
      prevEnvRef.current = envId;
      setMessage(null);
      setError(null);
      setTargetValue(active ? resolveDefaultTarget(active, targetType) : "");
      return;
    }
    if (active && !targetValue.trim()) {
      setTargetValue(resolveDefaultTarget(active, targetType));
    }
  }, [envId, assets, selectedAssetId, targetType, targetValue]);

  async function handleCheckScope() {
    setError(null);
    setMessage(null);
    try {
      const check = await api.environments.validateScope(token, envId, {
        target_type: targetType,
        target_value: targetValue.trim(),
        scan_mode: scanMode,
      });
      setMessage(
        check.authorised
          ? `Scope Authorised: ${check.reason}`
          : `Scope Denied: ${check.reason}`,
      );
    } catch (err) {
      setError(err instanceof Error ? err.message : "Scope check failed");
    }
  }

  async function handleLaunch(e: React.FormEvent) {
    e.preventDefault();
    if (!selectedAssetId || !targetValue.trim()) {
      setError("Select an asset and specify a target value inside authorised scope.");
      return;
    }
    setBusy(true);
    setError(null);
    setMessage(null);
    try {
      const scan = await api.scans.create(token, {
        environment_id: envId,
        asset_id: selectedAssetId,
        scan_category: defaultCategory,
        target_type: targetType,
        target_value: targetValue.trim(),
        scan_mode: scanMode,
      });
      setMessage(`Queued scan ${scan.id.slice(0, 8)} (${scan.status})`);
      onLaunched?.();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Scan launch failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div className="card">
      <h3>{title}</h3>
      {error && <div className="alert alert-error">{error}</div>}
      {message && <div className="alert alert-info">{message}</div>}
      <form className="form-row" onSubmit={(e) => void handleLaunch(e)}>
        <div className="field">
          <label htmlFor={`qs-asset-${defaultCategory}`}>Asset</label>
          <select
            id={`qs-asset-${defaultCategory}`}
            value={selectedAssetId}
            onChange={(e) => {
              setAssetId(e.target.value);
              const found = assets.find((a) => a.id === e.target.value);
              if (found) setTargetValue(resolveDefaultTarget(found, targetType));
            }}
          >
            {assets.length === 0 && <option value="">No registered assets</option>}
            {assets.map((a) => (
              <option key={a.id} value={a.id}>
                {a.name} ({a.asset_type})
              </option>
            ))}
          </select>
        </div>

        <div className="field">
          <label htmlFor={`qs-tt-${defaultCategory}`}>Target Type</label>
          <select
            id={`qs-tt-${defaultCategory}`}
            value={targetType}
            onChange={(e) => {
              const nextType = e.target.value as ScopeTargetType;
              setTargetType(nextType);
              const found = assets.find((a) => a.id === selectedAssetId);
              if (found) setTargetValue(resolveDefaultTarget(found, nextType));
            }}
          >
            <option value="repo_path">repo_path</option>
            <option value="ip">ip</option>
            <option value="cidr">cidr</option>
            <option value="hostname">hostname</option>
            <option value="url">url</option>
            <option value="container_ref">container_ref</option>
            <option value="firmware_hash">firmware_hash</option>
            <option value="nic_interface">nic_interface</option>
          </select>
        </div>

        <div className="field" style={{ flex: 1, minWidth: 220 }}>
          <label htmlFor={`qs-tv-${defaultCategory}`}>Target Value</label>
          <input
            id={`qs-tv-${defaultCategory}`}
            value={targetValue}
            onChange={(e) => setTargetValue(e.target.value)}
            placeholder="e.g. C:\repos\app or 192.168.10.20"
          />
        </div>

        <div className="field">
          <label htmlFor={`qs-mode-${defaultCategory}`}>Mode</label>
          <select
            id={`qs-mode-${defaultCategory}`}
            value={scanMode}
            onChange={(e) => setScanMode(e.target.value as ScanMode)}
          >
            <option value="passive">passive</option>
            <option value="safe_active">safe_active</option>
            <option value="intrusive_approved">intrusive_approved (admin)</option>
          </select>
        </div>

        <button
          type="button"
          className="btn"
          disabled={busy || !targetValue.trim()}
          onClick={() => void handleCheckScope()}
        >
          Validate Scope
        </button>
        <button type="submit" className="btn primary" disabled={busy || !selectedAssetId}>
          {busy ? "Launching..." : `Run ${defaultCategory}`}
        </button>
      </form>
    </div>
  );
}
