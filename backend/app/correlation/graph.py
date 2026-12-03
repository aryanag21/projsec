"""NetworkX in-memory asset relationship graph hydrated from SQLite."""

import threading
from typing import Any

import networkx as nx
from sqlalchemy import inspect, select
from sqlalchemy.orm import Session

from app.assets.schemas import AttackPathResponse, GraphEdge, GraphNode
from app.workers.db_models import AssetRecord, AssetRelationshipRecord


class AssetGraphService:
    """Thread-safe NetworkX MultiDiGraph per environment backed by SQLite records."""

    def __init__(self) -> None:
        self._lock = threading.RLock()
        self._graphs: dict[str, nx.MultiDiGraph] = {}

    def _get_or_create_graph(self, environment_id: str) -> nx.MultiDiGraph:
        if environment_id not in self._graphs:
            self._graphs[environment_id] = nx.MultiDiGraph()
        return self._graphs[environment_id]

    def hydrate_from_session(self, session: Session) -> None:
        """Load all persisted assets and directed relationships into NetworkX."""
        inspector = inspect(session.get_bind())
        if not (inspector.has_table("assets") and inspector.has_table("asset_relationships")):
            return
        assets = session.scalars(select(AssetRecord)).all()
        relationships = session.scalars(select(AssetRelationshipRecord)).all()
        with self._lock:
            self._graphs.clear()
            for asset in assets:
                self.upsert_asset(asset)
            for rel in relationships:
                self.add_relationship(rel)

    def upsert_asset(self, asset: AssetRecord) -> None:
        with self._lock:
            graph = self._get_or_create_graph(asset.environment_id)
            graph.add_node(
                asset.id,
                name=asset.name,
                asset_type=asset.asset_type,
                identifier=asset.identifier,
                exposure=asset.exposure,
                criticality=asset.criticality,
            )

    def remove_asset(self, environment_id: str, asset_id: str) -> None:
        with self._lock:
            graph = self._graphs.get(environment_id)
            if graph is not None and graph.has_node(asset_id):
                graph.remove_node(asset_id)

    def add_relationship(self, rel: AssetRelationshipRecord) -> None:
        with self._lock:
            graph = self._get_or_create_graph(rel.environment_id)
            graph.add_edge(
                rel.source_asset_id,
                rel.target_asset_id,
                key=rel.relation_type,
                relation_type=rel.relation_type,
                confidence=rel.confidence,
            )

    def get_neighbourhood(
        self, environment_id: str, asset_id: str, depth: int = 2
    ) -> tuple[list[GraphNode], list[GraphEdge]]:
        """Return undirected N-hop neighbourhood nodes and directed edges."""
        with self._lock:
            graph = self._graphs.get(environment_id)
            if graph is None or not graph.has_node(asset_id):
                return [], []

            undirected = graph.to_undirected(as_view=True)
            lengths = nx.single_source_shortest_path_length(undirected, asset_id, cutoff=depth)
            sub_node_ids = set(lengths.keys())
            subgraph = graph.subgraph(sub_node_ids)

            nodes = [
                self._node_to_schema(nid, data)
                for nid, data in subgraph.nodes(data=True)
                if data
            ]
            edges = [
                GraphEdge(
                    source=str(u),
                    target=str(v),
                    relation_type=str(data.get("relation_type", "")),
                    confidence=float(data.get("confidence", 1.0)),
                )
                for u, v, data in subgraph.edges(data=True)
            ]
            return nodes, edges

    def find_exposed_paths(
        self,
        environment_id: str,
        *,
        entry_exposures: set[str] | None = None,
        target_criticalities: set[str] | None = None,
        max_hops: int = 6,
    ) -> list[AttackPathResponse]:
        """Discover directed paths from exposed assets to critical/high assets."""
        entries = entry_exposures or {"external", "dmz"}
        targets = target_criticalities or {"critical", "high"}

        with self._lock:
            graph = self._graphs.get(environment_id)
            if graph is None:
                return []

            entry_nodes = [
                nid for nid, data in graph.nodes(data=True) if data.get("exposure") in entries
            ]
            target_nodes = [
                nid for nid, data in graph.nodes(data=True) if data.get("criticality") in targets
            ]

            paths: list[AttackPathResponse] = []
            # Consider both forward edges (e.g. external app -> depends_on -> db)
            # and reverse service exposure edges (e.g. host -> exposes -> service)
            undirected_simple = nx.Graph(graph)
            for entry_id in entry_nodes:
                for target_id in target_nodes:
                    if entry_id == target_id:
                        continue
                    try:
                        node_path = nx.shortest_path(undirected_simple, entry_id, target_id)
                    except nx.NetworkXNoPath:
                        continue
                    if len(node_path) - 1 > max_hops:
                        continue
                    relations: list[str] = []
                    for u, v in zip(node_path, node_path[1:], strict=False):
                        if graph.has_edge(u, v):
                            edge_data = next(iter(graph.get_edge_data(u, v).values()))
                            relations.append(str(edge_data.get("relation_type", "linked")))
                        elif graph.has_edge(v, u):
                            edge_data = next(iter(graph.get_edge_data(v, u).values()))
                            relations.append(f"rev:{edge_data.get('relation_type', 'linked')}")
                    paths.append(
                        AttackPathResponse(
                            entry_asset_id=str(entry_id),
                            target_asset_id=str(target_id),
                            node_ids=[str(n) for n in node_path],
                            relations=relations,
                        )
                    )
            return paths

    @staticmethod
    def _node_to_schema(node_id: Any, data: dict[str, Any]) -> GraphNode:
        return GraphNode(
            id=str(node_id),
            name=str(data.get("name", "")),
            asset_type=str(data.get("asset_type", "")),
            identifier=str(data.get("identifier", "")),
            exposure=str(data.get("exposure", "internal")),
            criticality=str(data.get("criticality", "medium")),
        )
