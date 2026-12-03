import { useEffect, useState } from "react";
import { DomainFindingsPanel } from "../components/DomainFindingsPanel";
import { PageHeader } from "../components/PageHeader";
import { api } from "../services/api";
import type { AssetResponse, UnifiedFindingResponse } from "../types/api";

interface Props {
  token: string;
  envId: string;
}

export function TrafficPage({ token, envId }: Props) {
  const [assets, setAssets] = useState<AssetResponse[]>([]);
  const [findings, setFindings] = useState<UnifiedFindingResponse[]>([]);
  const [assetId, setAssetId] = useState("");
  const [nic, setNic] = useState("eth0");
  const [file, setFile] = useState<File | null>(null);
  const [notes, setNotes] = useState<string[]>([]);
  const [error, setError] = useState<string | null>(null);
  const [busy, setBusy] = useState(false);

  async function refresh() {
    if (!envId) return;
    try {
      const [aRes, fRes] = await Promise.all([
        api.assets.list(token, envId),
        api.findings.list(token, { environment_id: envId, limit: 250 }),
      ]);
      setAssets(aRes);
      if (aRes[0] && !assetId) setAssetId(aRes[0].id);
      setFindings(
        fRes.filter(
          (f) => f.category.startsWith("traffic_") || f.source_scanner === "zeek",
        ),
      );
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load traffic workspace");
    }
  }

  useEffect(() => {
    setAssetId("");
    setNotes([]);
    void refresh();
  }, [token, envId]);

  async function handleAnalyzePcap(e: React.FormEvent) {
    e.preventDefault();
    const chosenAsset = assets.some((a) => a.id === assetId) ? assetId : (assets[0]?.id ?? "");
    if (!envId || !chosenAsset || !file) return;
    setBusy(true);
    setError(null);
    try {
      const res = await api.platformOps.analyzePcap(token, envId, chosenAsset, nic.trim(), file);
      setNotes(res.coverage_notes);
      setFile(null);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "PCAP analysis failed");
    } finally {
      setBusy(false);
    }
  }

  return (
    <div>
      <PageHeader
        title="Passive Network Traffic & Data Leakage"
        subtitle="Authorised packet capture ingestion and Zeek protocol metadata analysis (cleartext protocols, credential leakage, suspicious destinations)."
      />
      {error && <div className="alert alert-error">{error}</div>}
      {notes.length > 0 && (
        <div className="alert alert-info">{notes.join(" · ")}</div>
      )}

      <div className="card">
        <h3>Ingest & Analyse Bounded PCAP</h3>
        <form className="form-row" onSubmit={(e) => void handleAnalyzePcap(e)}>
          <div className="field">
            <label htmlFor="pcap-asset">Target Asset</label>
            <select
              id="pcap-asset"
              value={assets.some((a) => a.id === assetId) ? assetId : (assets[0]?.id ?? "")}
              onChange={(e) => setAssetId(e.target.value)}
            >
              {assets.map((a) => (
                <option key={a.id} value={a.id}>
                  {a.name}
                </option>
              ))}
            </select>
          </div>
          <div className="field">
            <label htmlFor="pcap-nic">Authorised NIC Scope Rule</label>
            <input
              id="pcap-nic"
              value={nic}
              onChange={(e) => setNic(e.target.value)}
              placeholder="eth0"
            />
          </div>
          <div className="field" style={{ flex: 1 }}>
            <label htmlFor="pcap-file">PCAP File (max 100 MiB)</label>
            <input
              id="pcap-file"
              type="file"
              accept=".pcap,.pcapng"
              onChange={(e) => setFile(e.target.files?.[0] ?? null)}
            />
          </div>
          <button
            type="submit"
            className="btn primary"
            disabled={busy || !file || assets.length === 0}
          >
            {busy ? "Analysing..." : "Upload & Analyse PCAP"}
          </button>
        </form>
      </div>

      <DomainFindingsPanel
        token={token}
        findings={findings}
        emptyMessage="No passive traffic or data-leakage findings recorded yet."
        onFindingUpdated={(updated) =>
          setFindings((prev) => prev.map((x) => (x.id === updated.id ? updated : x)))
        }
      />
    </div>
  );
}
