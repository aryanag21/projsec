import { useEffect, useState } from "react";
import { AssetGraphCanvas } from "../components/AssetGraphCanvas";
import { PageHeader } from "../components/PageHeader";
import { useAuth } from "../features/auth/AuthContext";
import { api } from "../services/api";
import type {
  AssetCriticality,
  AssetExposure,
  AssetGraphResponse,
  AssetResponse,
  AssetType,
  AttackPathResponse,
  RelationType,
} from "../types/api";

interface AssetsPageProps {
  token: string;
  envId: string;
  initialAssetId?: string;
}

export function AssetsPage({ token, envId, initialAssetId }: AssetsPageProps) {
  const { user } = useAuth();
  const isAdmin = user?.role === "admin";

  const [assets, setAssets] = useState<AssetResponse[]>([]);
  const [selectedAssetId, setSelectedAssetId] = useState<string>("");
  const [graph, setGraph] = useState<AssetGraphResponse | null>(null);
  const [attackPaths, setAttackPaths] = useState<AttackPathResponse[]>([]);
  const [typeFilter, setTypeFilter] = useState<string>("");
  const [error, setError] = useState<string | null>(null);

  const [newName, setNewName] = useState("");
  const [newIdent, setNewIdent] = useState("");
  const [newType, setNewType] = useState<AssetType>("host");
  const [newExposure, setNewExposure] = useState<AssetExposure>("internal");
  const [newCrit, setNewCrit] = useState<AssetCriticality>("medium");

  const [srcRel, setSrcRel] = useState("");
  const [dstRel, setDstRel] = useState("");
  const [relType, setRelType] = useState<RelationType>("runs_on");

  async function refresh() {
    if (!envId) return;
    try {
      const [aRes, pRes] = await Promise.all([
        api.assets.list(token, envId, (typeFilter || undefined) as AssetType | undefined),
        api.assets.attackPaths(token, envId),
      ]);
      setAssets(aRes);
      setAttackPaths(pRes);
      if (initialAssetId && aRes.some((a) => a.id === initialAssetId)) {
        setSelectedAssetId(initialAssetId);
      } else if (aRes[0] && !aRes.some((a) => a.id === selectedAssetId)) {
        setSelectedAssetId(aRes[0].id);
      }
      if (aRes[0] && !srcRel) setSrcRel(aRes[0].id);
      if (aRes[1] && !dstRel) setDstRel(aRes[1].id);
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "Failed to load assets");
    }
  }

  useEffect(() => {
    setSelectedAssetId("");
    setSrcRel("");
    setDstRel("");
    setGraph(null);
    void refresh();
  }, [token, envId, typeFilter]);

  useEffect(() => {
    if (!selectedAssetId) {
      setGraph(null);
      return;
    }
    let active = true;
    api.assets
      .graph(token, selectedAssetId, 2)
      .then((g) => {
        if (active) setGraph(g);
      })
      .catch(() => {
        if (active) setGraph(null);
      });
    return () => {
      active = false;
    };
  }, [token, selectedAssetId]);

  async function handleCreateAsset(e: React.FormEvent) {
    e.preventDefault();
    if (!envId) return;
    try {
      const created = await api.assets.create(token, envId, {
        asset_type: newType,
        name: newName.trim(),
        identifier: newIdent.trim(),
        exposure: newExposure,
        criticality: newCrit,
      });
      setNewName("");
      setNewIdent("");
      setSelectedAssetId(created.id);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Asset creation failed");
    }
  }

  async function handleCreateRel(e: React.FormEvent) {
    e.preventDefault();
    if (!envId || !srcRel || !dstRel) return;
    try {
      await api.assets.createRelationship(token, envId, {
        source_asset_id: srcRel,
        target_asset_id: dstRel,
        relation_type: relType,
      });
      const g = await api.assets.graph(token, srcRel, 2);
      setSelectedAssetId(srcRel);
      setGraph(g);
      await refresh();
    } catch (err) {
      setError(err instanceof Error ? err.message : "Relationship creation failed");
    }
  }

  return (
    <div>
      <PageHeader
        title="Assets & Relationship Graph"
        subtitle="Manage environment hosts, repositories, services, firmware images, and inspect NetworkX attack paths."
      />

      {error && <div className="alert alert-error">{error}</div>}

      {isAdmin && envId && (
        <div className="grid-2">
          <div className="card">
            <h3>Register Asset</h3>
            <form className="form-row" onSubmit={(e) => void handleCreateAsset(e)}>
              <div className="field">
                <label htmlFor="asset-type">Type</label>
                <select
                  id="asset-type"
                  value={newType}
                  onChange={(e) => setNewType(e.target.value as AssetType)}
                >
                  <option value="host">host</option>
                  <option value="service">service</option>
                  <option value="repository">repository</option>
                  <option value="application">application</option>
                  <option value="api_endpoint">api_endpoint</option>
                  <option value="container_image">container_image</option>
                  <option value="firmware_image">firmware_image</option>
                  <option value="network_zone">network_zone</option>
                </select>
              </div>
              <div className="field">
                <label htmlFor="asset-name">Name</label>
                <input
                  id="asset-name"
                  required
                  value={newName}
                  onChange={(e) => setNewName(e.target.value)}
                  placeholder="edge-gw-01"
                />
              </div>
              <div className="field" style={{ flex: 1 }}>
                <label htmlFor="asset-ident">Identifier</label>
                <input
                  id="asset-ident"
                  required
                  value={newIdent}
                  onChange={(e) => setNewIdent(e.target.value)}
                  placeholder="192.168.10.20 or C:\repo"
                />
              </div>
              <div className="field">
                <label htmlFor="asset-exp">Exposure</label>
                <select
                  id="asset-exp"
                  value={newExposure}
                  onChange={(e) => setNewExposure(e.target.value as AssetExposure)}
                >
                  <option value="external">external</option>
                  <option value="dmz">dmz</option>
                  <option value="internal">internal</option>
                  <option value="isolated">isolated</option>
                </select>
              </div>
              <div className="field">
                <label htmlFor="asset-crit">Criticality</label>
                <select
                  id="asset-crit"
                  value={newCrit}
                  onChange={(e) => setNewCrit(e.target.value as AssetCriticality)}
                >
                  <option value="critical">critical</option>
                  <option value="high">high</option>
                  <option value="medium">medium</option>
                  <option value="low">low</option>
                </select>
              </div>
              <button type="submit" className="btn primary">
                Add Asset
              </button>
            </form>
          </div>

          <div className="card">
            <h3>Link Relationship Edge</h3>
            <form className="form-row" onSubmit={(e) => void handleCreateRel(e)}>
              <div className="field">
                <label htmlFor="rel-src">Source Asset</label>
                <select
                  id="rel-src"
                  value={srcRel}
                  onChange={(e) => setSrcRel(e.target.value)}
                >
                  {assets.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name}
                    </option>
                  ))}
                </select>
              </div>
              <div className="field">
                <label htmlFor="rel-type">Relation</label>
                <select
                  id="rel-type"
                  value={relType}
                  onChange={(e) => setRelType(e.target.value as RelationType)}
                >
                  <option value="runs_on">runs_on</option>
                  <option value="exposes">exposes</option>
                  <option value="serves">serves</option>
                  <option value="builds_into">builds_into</option>
                  <option value="depends_on">depends_on</option>
                  <option value="communicates_with">communicates_with</option>
                  <option value="targets_device">targets_device</option>
                  <option value="contained_in_zone">contained_in_zone</option>
                </select>
              </div>
              <div className="field">
                <label htmlFor="rel-dst">Target Asset</label>
                <select
                  id="rel-dst"
                  value={dstRel}
                  onChange={(e) => setDstRel(e.target.value)}
                >
                  {assets.map((a) => (
                    <option key={a.id} value={a.id}>
                      {a.name}
                    </option>
                  ))}
                </select>
              </div>
              <button type="submit" className="btn primary" disabled={assets.length < 2}>
                Link Edge
              </button>
            </form>
          </div>
        </div>
      )}

      <div className="grid-2">
        <div className="card">
          <div className="form-row" style={{ justifyContent: "space-between" }}>
            <h2 style={{ margin: 0 }}>Asset Inventory ({assets.length})</h2>
            <select
              aria-label="Filter Asset Type"
              value={typeFilter}
              onChange={(e) => setTypeFilter(e.target.value)}
            >
              <option value="">All Asset Types</option>
              <option value="host">host</option>
              <option value="service">service</option>
              <option value="repository">repository</option>
              <option value="application">application</option>
              <option value="api_endpoint">api_endpoint</option>
              <option value="container_image">container_image</option>
              <option value="firmware_image">firmware_image</option>
              <option value="network_zone">network_zone</option>
            </select>
          </div>

          <table>
            <thead>
              <tr>
                <th>Name</th>
                <th>Type</th>
                <th>Identifier</th>
                <th>Exposure</th>
                <th>Criticality</th>
                {isAdmin && <th>Action</th>}
              </tr>
            </thead>
            <tbody>
              {assets.map((a) => (
                <tr
                  key={a.id}
                  style={{ cursor: "pointer" }}
                  onClick={() => setSelectedAssetId(a.id)}
                >
                  <td>
                    <strong>{a.name}</strong>
                  </td>
                  <td className="mono">{a.asset_type}</td>
                  <td className="mono">{a.identifier}</td>
                  <td>{a.exposure}</td>
                  <td>{a.criticality}</td>
                  {isAdmin && (
                    <td>
                      <button
                        type="button"
                        className="btn danger"
                        onClick={(e) => {
                          e.stopPropagation();
                          void api.assets
                            .delete(token, a.id)
                            .then(() => refresh())
                            .catch((err: unknown) =>
                              setError(
                                err instanceof Error ? err.message : "Asset deletion failed",
                              ),
                            );
                        }}
                      >
                        Delete
                      </button>
                    </td>
                  )}
                </tr>
              ))}
            </tbody>
          </table>
        </div>

        <div className="card">
          <h2>2-Hop Relationship Neighbourhood</h2>
          {graph ? (
            <AssetGraphCanvas graph={graph} onSelectNode={setSelectedAssetId} />
          ) : (
            <p className="page-subtitle">Select an asset row to inspect its relationship graph.</p>
          )}
          <h3 style={{ marginTop: 16 }}>Exposed Attack Paths ({attackPaths.length})</h3>
          {attackPaths.length === 0 ? (
            <p className="page-subtitle">
              No paths currently link External/DMZ assets to High/Critical targets.
            </p>
          ) : (
            <ul>
              {attackPaths.map((p, idx) => (
                <li key={idx} className="mono">
                  {p.node_ids.map((id) => assets.find((a) => a.id === id)?.name ?? id.slice(0, 8)).join(" -> ")}
                </li>
              ))}
            </ul>
          )}
        </div>
      </div>
    </div>
  );
}
