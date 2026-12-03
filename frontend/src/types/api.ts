export type UserRole = "admin" | "standard";

export const LIFECYCLE_STATES = [
  "open",
  "under review",
  "confirmed",
  "false positive",
  "resolved",
  "accepted risk",
] as const;

export type FindingLifecycleState = (typeof LIFECYCLE_STATES)[number];

export type Severity = "critical" | "high" | "medium" | "low" | "informational";

export type ConfidenceTier =
  | "confirmed"
  | "scanner_reported"
  | "inferred"
  | "requires_validation";

export type ScanMode = "passive" | "safe_active" | "intrusive_approved";

export type ScanStatus =
  | "queued"
  | "running"
  | "completed"
  | "completed_with_warnings"
  | "failed"
  | "cancelled";

export type AssetType =
  | "host"
  | "service"
  | "repository"
  | "application"
  | "api_endpoint"
  | "container_image"
  | "firmware_image"
  | "network_zone";

export type AssetExposure = "external" | "dmz" | "internal" | "isolated";

export type AssetCriticality = "critical" | "high" | "medium" | "low";

export type RelationType =
  | "runs_on"
  | "exposes"
  | "serves"
  | "builds_into"
  | "depends_on"
  | "communicates_with"
  | "targets_device"
  | "contained_in_zone";

export type ScopeTargetType =
  | "cidr"
  | "ip"
  | "hostname"
  | "url"
  | "repo_path"
  | "container_ref"
  | "firmware_hash"
  | "nic_interface";

export interface BootstrapStatusResponse {
  bootstrap_required: boolean;
}

export interface TokenResponse {
  access_token: string;
  token_type: "bearer";
  expires_in: number;
  role: UserRole;
  username: string;
}

export interface UserResponse {
  id: string;
  username: string;
  role: UserRole;
  is_active: boolean;
  created_at: string;
  last_login_at: string | null;
}

export interface AuditLogResponse {
  id: number;
  user_id: string | null;
  username: string;
  action: string;
  resource_type: string;
  resource_id: string | null;
  outcome: string;
  details: Record<string, unknown>;
  created_at: string;
}

export interface EnvironmentResponse {
  id: string;
  name: string;
  description: string | null;
  os_platform: "linux" | "windows" | "mixed";
  created_at: string;
  updated_at: string;
}

export interface ScopeRuleResponse {
  id: string;
  environment_id: string;
  target_type: ScopeTargetType;
  target_value: string;
  allow_active: boolean;
  allow_intrusive: boolean;
  notes: string | null;
  created_by: string;
  created_at: string;
}

export interface ScopeCheckResponse {
  authorised: boolean;
  matched_rule_id: string | null;
  reason: string;
}

export interface AssetResponse {
  id: string;
  environment_id: string;
  asset_type: AssetType;
  name: string;
  identifier: string;
  os_name: string | null;
  os_version: string | null;
  exposure: AssetExposure;
  criticality: AssetCriticality;
  metadata: Record<string, unknown>;
  first_seen_at: string;
  last_seen_at: string;
}

export interface RelationshipResponse {
  id: string;
  environment_id: string;
  source_asset_id: string;
  target_asset_id: string;
  relation_type: RelationType;
  confidence: number;
  metadata: Record<string, unknown>;
  created_at: string;
}

export interface GraphNode {
  id: string;
  name: string;
  asset_type: string;
  identifier: string;
  exposure: string;
  criticality: string;
}

export interface GraphEdge {
  source: string;
  target: string;
  relation_type: string;
  confidence: number;
}

export interface AssetGraphResponse {
  root_asset_id: string;
  nodes: GraphNode[];
  edges: GraphEdge[];
}

export interface AttackPathResponse {
  entry_asset_id: string;
  target_asset_id: string;
  node_ids: string[];
}

export interface ToolHealthStatus {
  tool_name: string;
  available: boolean;
  version: string | null;
  execution_mode: string;
  details: string;
  licence_note: string;
}

export interface ScanTaskResponse {
  id: string;
  scan_id: string;
  tool_name: string;
  tool_version: string | null;
  asset_id: string | null;
  execution_host: string;
  status: string;
  exit_code: number | null;
  error_message: string | null;
  started_at: string | null;
  completed_at: string | null;
}

export interface ScanResponse {
  id: string;
  environment_id: string;
  initiated_by: string;
  scan_mode: ScanMode;
  scan_category: string;
  target_summary: string;
  status: ScanStatus;
  coverage_notes: string[];
  started_at: string | null;
  completed_at: string | null;
  created_at: string;
  tasks: ScanTaskResponse[];
}

export interface FindingLocation {
  type: string;
  repository?: string | null;
  file_path?: string | null;
  line_start?: number | null;
  line_end?: number | null;
  host?: string | null;
  port?: number | null;
  protocol?: string | null;
  endpoint?: string | null;
  http_method?: string | null;
  param_name?: string | null;
  component_name?: string | null;
  component_version?: string | null;
  purl?: string | null;
  config_type?: string | null;
  setting_key?: string | null;
  src_ip?: string | null;
  dst_ip?: string | null;
  dst_port?: number | null;
  extra: Record<string, unknown>;
}

export interface FindingEvidenceItem {
  id?: string | null;
  source_scanner: string;
  evidence_type: string;
  summary: string;
  payload: Record<string, unknown>;
  observed_at: string;
}

export interface RiskExplanation {
  base_severity: number;
  confidence_factor: number;
  exposure_multiplier: number;
  criticality_multiplier: number;
  exploit_bonus: number;
  mitigation_deduction: number;
  final_score: number;
  summary: string;
}

export interface UnifiedFindingResponse {
  id: string;
  environment_id: string;
  primary_asset_id: string;
  scan_task_id: string | null;
  dedup_fingerprint: string;
  title: string;
  category: string;
  severity: Severity;
  confidence_tier: ConfidenceTier;
  confidence_score: number;
  source_scanner: string;
  vuln_identifiers: string[];
  location: FindingLocation;
  evidence: FindingEvidenceItem[];
  description: string;
  remediation: string;
  status: FindingLifecycleState;
  risk_score: number;
  risk_explanation: RiskExplanation;
  first_detected_at: string;
  last_detected_at: string;
  resolved_at: string | null;
}

export interface RemediationRecordResponse {
  id: string;
  finding_id: string;
  actor_user_id: string;
  previous_status: FindingLifecycleState;
  new_status: FindingLifecycleState;
  action_note: string;
  verification_scan_id: string | null;
  verification_result: string | null;
  created_at: string;
}

export interface CorrelationGroupResponse {
  id: string;
  environment_id: string;
  correlation_type: string;
  title: string;
  rationale: string;
  composite_risk: number;
  finding_ids: string[];
  created_at: string;
  updated_at: string;
}

export interface AssetPriorityResponse {
  asset_id: string;
  asset_name: string;
  asset_type: string;
  exposure: string;
  criticality: string;
  open_findings_count: number;
  highest_finding_risk: number;
  correlation_bonus: number;
  priority_score: number;
  rationale: string;
}

export interface VerifyFixResponse {
  finding_id: string;
  verification_scan_id: string;
  verification_result: string;
  updated_status: FindingLifecycleState;
  summary: string;
}

export interface DependencyResponse {
  id: string;
  asset_id: string;
  purl: string | null;
  name: string;
  version: string;
  ecosystem: string;
  is_direct: boolean;
  license: string | null;
  last_scanned_at: string;
}

export interface ReportResponse {
  id: string;
  environment_id: string;
  filename: string;
  report_format: string;
  sha256: string;
  size_bytes: number;
  created_at: string;
}

export interface FirmwareUploadResponse {
  artefact_id: string;
  asset: AssetResponse;
  sha256: string;
  size_bytes: number;
  stored_path: string;
}

export interface BaselineResponse {
  id: string;
  asset_id: string;
  config_type: string;
  baseline_hash: string;
  baseline: Record<string, unknown>;
  approved_by: string;
  approved_at: string;
  last_checked_at: string | null;
  drift_detected: boolean;
}

export interface HostAuditResponse {
  asset_id: string;
  snapshot: Record<string, unknown>;
  software_recorded: number;
  findings_created_or_updated: number;
  drift_detected: boolean;
}

export interface ParsedPcapResponse {
  findings: Array<Record<string, unknown>>;
  discovered_assets: Array<Record<string, unknown>>;
  discovered_dependencies: Array<Record<string, unknown>>;
  coverage_notes: string[];
  raw_output_path: string | null;
}

export interface PrerequisiteStatusResponse {
  os_family: string;
  packaging_profile: string;
  sast_profile: string;
  capture_prerequisites: Record<string, unknown>;
  tools: Array<ToolHealthStatus>;
  linux_worker_configured: boolean;
  linux_worker_url: string | null;
}

export interface IntelBundleImportResponse {
  files_imported: string[];
  manifest_verified: boolean;
  intel_dir: string;
}

export interface ProjectProfile {
  project_name: string;
  resolved_path: string;
  files_scanned: number;
  skipped_files: number;
  audited_files: string[];
  languages: Record<string, number>;
  frameworks: string[];
  manifests: string[];
  dependencies_discovered: number;
  has_iac: boolean;
  has_dockerfile: boolean;
  summary_text: string;
}

export interface ProjectAuditResponse {
  environment_id: string;
  asset_id: string;
  profile: ProjectProfile;
  scans: ScanResponse[];
  scanners_used: string[];
  tool_statuses: ToolHealthStatus[];
  coverage_notes: string[];
  alert_counts: Record<string, number>;
  alerts: UnifiedFindingResponse[];
}
