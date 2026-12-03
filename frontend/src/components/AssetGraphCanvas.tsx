import type { AssetGraphResponse } from "../types/api";

interface AssetGraphCanvasProps {
  graph: AssetGraphResponse;
  onSelectNode?: (assetId: string) => void;
}

export function AssetGraphCanvas({ graph, onSelectNode }: AssetGraphCanvasProps) {
  if (graph.nodes.length === 0) {
    return <p className="page-subtitle">No relationships recorded for this asset yet.</p>;
  }

  const width = 680;
  const height = 340;
  const cx = width / 2;
  const cy = height / 2;
  const radius = 160;

  const others = graph.nodes.filter((n) => n.id !== graph.root_asset_id);
  const positions = new Map<string, { x: number; y: number }>();
  positions.set(graph.root_asset_id, { x: cx, y: cy });

  others.forEach((node, idx) => {
    const angle = (2 * Math.PI * idx) / Math.max(others.length, 1);
    positions.set(node.id, {
      x: cx + radius * Math.cos(angle),
      y: cy + radius * Math.sin(angle),
    });
  });

  return (
    <svg
      viewBox={`0 0 ${width} ${height}`}
      style={{
        width: "100%",
        maxHeight: 340,
        background: "var(--side)",
        borderRadius: 8,
        border: "1px solid var(--line)",
      }}
      role="img"
      aria-label="Asset Relationship Topology Graph"
    >
      {graph.edges.map((edge, idx) => {
        const src = positions.get(edge.source);
        const dst = positions.get(edge.target);
        if (!src || !dst) return null;
        const mx = (src.x + dst.x) / 2;
        const my = (src.y + dst.y) / 2;
        return (
          <g key={`${edge.source}-${edge.target}-${idx}`}>
            <line
              x1={src.x}
              y1={src.y}
              x2={dst.x}
              y2={dst.y}
              stroke="var(--muted)"
              strokeWidth={1.6}
            />
            <text
              x={mx}
              y={my - 6}
              fill="var(--muted)"
              fontSize={11}
              fontWeight={600}
              textAnchor="middle"
            >
              {edge.relation_type}
            </text>
          </g>
        );
      })}

      {graph.nodes.map((node) => {
        const pos = positions.get(node.id);
        if (!pos) return null;
        const isRoot = node.id === graph.root_asset_id;
        return (
          <g
            key={node.id}
            style={{ cursor: onSelectNode ? "pointer" : "default" }}
            onClick={() => onSelectNode?.(node.id)}
          >
            <circle
              cx={pos.x}
              cy={pos.y}
              r={isRoot ? 24 : 18}
              fill={isRoot ? "var(--accent)" : "var(--panel)"}
              stroke={node.exposure === "external" ? "var(--crit)" : "var(--accent)"}
              strokeWidth={2}
            />
            <text
              x={pos.x}
              y={pos.y + 36}
              fill="var(--ink)"
              fontSize={12}
              fontWeight={isRoot ? 700 : 500}
              textAnchor="middle"
            >
              {node.name} ({node.asset_type})
            </text>
          </g>
        );
      })}
    </svg>
  );
}
