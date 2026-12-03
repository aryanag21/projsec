"""Pydantic schemas for asset inventory, relationships, and NetworkX graph queries."""

import json
from typing import Any

from pydantic import BaseModel, Field

from shared.schemas.enums import AssetCriticality, AssetExposure, AssetType, RelationType


class AssetCreateRequest(BaseModel):
    asset_type: AssetType
    name: str = Field(min_length=1, max_length=256)
    identifier: str = Field(min_length=1, max_length=1024)
    os_name: str | None = Field(default=None, max_length=128)
    os_version: str | None = Field(default=None, max_length=128)
    exposure: AssetExposure = AssetExposure.INTERNAL
    criticality: AssetCriticality = AssetCriticality.MEDIUM
    metadata: dict[str, Any] = Field(default_factory=dict)


class AssetUpdateRequest(BaseModel):
    name: str | None = Field(default=None, min_length=1, max_length=256)
    os_name: str | None = Field(default=None, max_length=128)
    os_version: str | None = Field(default=None, max_length=128)
    exposure: AssetExposure | None = None
    criticality: AssetCriticality | None = None
    metadata: dict[str, Any] | None = None


class AssetResponse(BaseModel):
    id: str
    environment_id: str
    asset_type: AssetType
    name: str
    identifier: str
    os_name: str | None
    os_version: str | None
    exposure: AssetExposure
    criticality: AssetCriticality
    metadata: dict[str, Any]
    first_seen_at: str
    last_seen_at: str

    @classmethod
    def from_record(cls, row: Any) -> "AssetResponse":
        return cls(
            id=row.id,
            environment_id=row.environment_id,
            asset_type=AssetType(row.asset_type),
            name=row.name,
            identifier=row.identifier,
            os_name=row.os_name,
            os_version=row.os_version,
            exposure=AssetExposure(row.exposure),
            criticality=AssetCriticality(row.criticality),
            metadata=json.loads(row.metadata_json or "{}"),
            first_seen_at=row.first_seen_at,
            last_seen_at=row.last_seen_at,
        )


class RelationshipCreateRequest(BaseModel):
    source_asset_id: str
    target_asset_id: str
    relation_type: RelationType
    confidence: float = Field(default=1.0, ge=0.0, le=1.0)
    metadata: dict[str, Any] = Field(default_factory=dict)


class RelationshipResponse(BaseModel):
    id: str
    environment_id: str
    source_asset_id: str
    target_asset_id: str
    relation_type: RelationType
    confidence: float
    metadata: dict[str, Any]
    created_at: str

    @classmethod
    def from_record(cls, row: Any) -> "RelationshipResponse":
        return cls(
            id=row.id,
            environment_id=row.environment_id,
            source_asset_id=row.source_asset_id,
            target_asset_id=row.target_asset_id,
            relation_type=RelationType(row.relation_type),
            confidence=row.confidence,
            metadata=json.loads(row.metadata_json or "{}"),
            created_at=row.created_at,
        )


class GraphNode(BaseModel):
    id: str
    name: str
    asset_type: str
    identifier: str
    exposure: str
    criticality: str


class GraphEdge(BaseModel):
    source: str
    target: str
    relation_type: str
    confidence: float


class AssetGraphResponse(BaseModel):
    root_asset_id: str
    nodes: list[GraphNode]
    edges: list[GraphEdge]


class AttackPathResponse(BaseModel):
    entry_asset_id: str
    target_asset_id: str
    node_ids: list[str]
    relations: list[str]
