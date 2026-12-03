import type {
  AssetCriticality,
  AssetExposure,
  AssetGraphResponse,
  AssetPriorityResponse,
  AssetResponse,
  AssetType,
  AttackPathResponse,
  AuditLogResponse,
  BaselineResponse,
  BootstrapStatusResponse,
  CorrelationGroupResponse,
  DependencyResponse,
  EnvironmentResponse,
  FindingLifecycleState,
  FirmwareUploadResponse,
  HostAuditResponse,
  IntelBundleImportResponse,
  ParsedPcapResponse,
  PrerequisiteStatusResponse,
  ProjectAuditResponse,
  RelationType,
  RelationshipResponse,
  RemediationRecordResponse,
  ReportResponse,
  ScanMode,
  ScanResponse,
  ScopeCheckResponse,
  ScopeRuleResponse,
  ScopeTargetType,
  Severity,
  TokenResponse,
  ToolHealthStatus,
  UnifiedFindingResponse,
  UserResponse,
  UserRole,
  VerifyFixResponse,
} from "../types/api";
import type { HealthPayload } from "./health";

export class ApiError extends Error {
  readonly status: number;
  readonly code?: string;

  constructor(message: string, status: number, code?: string) {
    super(message);
    this.name = "ApiError";
    this.status = status;
    this.code = code;
  }
}

interface RequestOptions {
  method?: string;
  token?: string | null;
  body?: unknown;
  formData?: FormData;
}

async function parseErrorMessage(response: Response): Promise<{ message: string; code?: string }> {
  try {
    const data = (await response.json()) as {
      detail?: string | { message?: string };
      error?: { message?: string; code?: string };
      message?: string;
      code?: string;
    };
    if (data.error?.message) {
      return { message: data.error.message, code: data.error.code };
    }
    if (typeof data.detail === "string") {
      return { message: data.detail };
    }
    if (typeof data.detail === "object" && data.detail?.message) {
      return { message: data.detail.message };
    }
    if (data.message) {
      return { message: data.message, code: data.code };
    }
  } catch {
    // Fall back to HTTP status text when body is not JSON
  }
  return { message: `Request failed with HTTP ${response.status}` };
}

export async function apiRequest<T>(path: string, opts: RequestOptions = {}): Promise<T> {
  const headers: Record<string, string> = {};
  if (opts.token) {
    headers["Authorization"] = `Bearer ${opts.token}`;
  }
  let requestBody: BodyInit | undefined;
  if (opts.formData) {
    requestBody = opts.formData;
  } else if (opts.body !== undefined) {
    headers["Content-Type"] = "application/json";
    requestBody = JSON.stringify(opts.body);
  }

  const response = await fetch(`/api/v1${path}`, {
    method: opts.method ?? "GET",
    headers,
    body: requestBody,
  });

  if (!response.ok) {
    const err = await parseErrorMessage(response);
    throw new ApiError(err.message, response.status, err.code);
  }

  if (response.status === 204) {
    return undefined as T;
  }
  return (await response.json()) as T;
}

export const api = {
  health: () => apiRequest<HealthPayload>("/health"),

  auth: {
    bootstrapStatus: () => apiRequest<BootstrapStatusResponse>("/auth/bootstrap-status"),
    bootstrap: (username: string, password: string) =>
      apiRequest<UserResponse>("/auth/bootstrap", {
        method: "POST",
        body: { username, password },
      }),
    login: (username: string, password: string) =>
      apiRequest<TokenResponse>("/auth/login", {
        method: "POST",
        body: { username, password },
      }),
    me: (token: string) => apiRequest<UserResponse>("/auth/me", { token }),
    listUsers: (token: string) => apiRequest<UserResponse[]>("/auth/users", { token }),
    createUser: (token: string, username: string, password: string, role: UserRole) =>
      apiRequest<UserResponse>("/auth/users", {
        method: "POST",
        token,
        body: { username, password, role },
      }),
    updateUser: (
      token: string,
      userId: string,
      patch: { role?: UserRole; is_active?: boolean },
    ) =>
      apiRequest<UserResponse>(`/auth/users/${userId}`, {
        method: "PATCH",
        token,
        body: patch,
      }),
    auditLogs: (token: string, limit = 100) =>
      apiRequest<AuditLogResponse[]>(`/audit-logs?limit=${limit}`, { token }),
  },

  environments: {
    list: (token: string) => apiRequest<EnvironmentResponse[]>("/environments", { token }),
    create: (
      token: string,
      payload: { name: string; description?: string; os_platform: "linux" | "windows" | "mixed" },
    ) =>
      apiRequest<EnvironmentResponse>("/environments", {
        method: "POST",
        token,
        body: payload,
      }),
    delete: (token: string, envId: string) =>
      apiRequest<void>(`/environments/${envId}`, {
        method: "DELETE",
        token,
      }),
    listScopes: (token: string, envId: string) =>
      apiRequest<ScopeRuleResponse[]>(`/environments/${envId}/scopes`, { token }),
    addScope: (
      token: string,
      envId: string,
      payload: {
        target_type: ScopeTargetType;
        target_value: string;
        allow_active: boolean;
        allow_intrusive: boolean;
        notes?: string;
      },
    ) =>
      apiRequest<ScopeRuleResponse>(`/environments/${envId}/scopes`, {
        method: "POST",
        token,
        body: payload,
      }),
    deleteScope: (token: string, envId: string, ruleId: string) =>
      apiRequest<void>(`/environments/${envId}/scopes/${ruleId}`, {
        method: "DELETE",
        token,
      }),
    validateScope: (
      token: string,
      envId: string,
      payload: { target_type: ScopeTargetType; target_value: string; scan_mode: ScanMode },
    ) =>
      apiRequest<ScopeCheckResponse>(`/environments/${envId}/scopes/validate`, {
        method: "POST",
        token,
        body: payload,
      }),
  },

  assets: {
    list: (token: string, envId: string, assetType?: AssetType) => {
      const qs = assetType ? `?asset_type=${encodeURIComponent(assetType)}` : "";
      return apiRequest<AssetResponse[]>(`/environments/${envId}/assets${qs}`, { token });
    },
    create: (
      token: string,
      envId: string,
      payload: {
        asset_type: AssetType;
        name: string;
        identifier: string;
        os_name?: string;
        os_version?: string;
        exposure: AssetExposure;
        criticality: AssetCriticality;
      },
    ) =>
      apiRequest<AssetResponse>(`/environments/${envId}/assets`, {
        method: "POST",
        token,
        body: payload,
      }),
    createRelationship: (
      token: string,
      envId: string,
      payload: {
        source_asset_id: string;
        target_asset_id: string;
        relation_type: RelationType;
      },
    ) =>
      apiRequest<RelationshipResponse>(`/environments/${envId}/relationships`, {
        method: "POST",
        token,
        body: payload,
      }),
    delete: (token: string, assetId: string) =>
      apiRequest<void>(`/assets/${assetId}`, {
        method: "DELETE",
        token,
      }),
    graph: (token: string, assetId: string, depth = 2) =>
      apiRequest<AssetGraphResponse>(`/assets/${assetId}/graph?depth=${depth}`, { token }),
    attackPaths: (token: string, envId: string) =>
      apiRequest<AttackPathResponse[]>(`/environments/${envId}/attack-paths`, { token }),
  },

  scans: {
    tools: (token: string) => apiRequest<ToolHealthStatus[]>("/tools", { token }),
    list: (token: string, envId?: string) => {
      const qs = envId ? `?environment_id=${encodeURIComponent(envId)}` : "";
      return apiRequest<ScanResponse[]>(`/scans${qs}`, { token });
    },
    create: (
      token: string,
      payload: {
        environment_id: string;
        asset_id: string;
        scan_category: string;
        target_type: ScopeTargetType;
        target_value: string;
        scan_mode: ScanMode;
        tools?: string[];
        wait_for_completion?: boolean;
      },
    ) =>
      apiRequest<ScanResponse>("/scans", {
        method: "POST",
        token,
        body: payload,
      }),
    cancel: (token: string, scanId: string) =>
      apiRequest<ScanResponse>(`/scans/${scanId}/cancel`, {
        method: "POST",
        token,
      }),
    auditDirectory: (
      token: string,
      payload: {
        directory_path: string;
        environment_id?: string;
        authorise_scope?: boolean;
        include_tests?: boolean;
      },
    ) =>
      apiRequest<ProjectAuditResponse>("/project-audit", {
        method: "POST",
        token,
        body: payload,
      }),
  },

  findings: {
    list: (
      token: string,
      filters: {
        environment_id?: string;
        asset_id?: string;
        severity?: Severity;
        status?: FindingLifecycleState;
        category?: string;
        source_scanner?: string;
        search?: string;
        sort?: string;
        limit?: number;
      } = {},
    ) => {
      const params = new URLSearchParams();
      if (filters.environment_id) params.set("environment_id", filters.environment_id);
      if (filters.asset_id) params.set("asset_id", filters.asset_id);
      if (filters.severity) params.set("severity", filters.severity);
      if (filters.status) params.set("status", filters.status);
      if (filters.category) params.set("category", filters.category);
      if (filters.source_scanner) params.set("source_scanner", filters.source_scanner);
      if (filters.search) params.set("search", filters.search);
      if (filters.sort) params.set("sort", filters.sort);
      if (filters.limit) params.set("limit", String(filters.limit));
      const qs = params.toString();
      return apiRequest<UnifiedFindingResponse[]>(`/findings${qs ? `?${qs}` : ""}`, { token });
    },
    updateStatus: (
      token: string,
      findingId: string,
      status: FindingLifecycleState,
      note: string,
    ) =>
      apiRequest<UnifiedFindingResponse>(`/findings/${findingId}/status`, {
        method: "PATCH",
        token,
        body: { status, note },
      }),
    remediations: (token: string, findingId: string) =>
      apiRequest<RemediationRecordResponse[]>(`/findings/${findingId}/remediations`, { token }),
    explain: (token: string, findingId: string, useAi = false) =>
      apiRequest<Record<string, string>>(
        `/findings/${findingId}/explain?use_ai=${useAi ? "true" : "false"}`,
        { token },
      ),
    verify: (token: string, findingId: string, note: string) =>
      apiRequest<VerifyFixResponse>(`/findings/${findingId}/verify`, {
        method: "POST",
        token,
        body: { note, options: {} },
      }),
  },

  correlation: {
    run: (token: string, envId: string) =>
      apiRequest<CorrelationGroupResponse[]>(`/environments/${envId}/correlate`, {
        method: "POST",
        token,
      }),
    list: (token: string, envId: string) =>
      apiRequest<CorrelationGroupResponse[]>(`/environments/${envId}/correlations`, { token }),
    relatedForFinding: (token: string, findingId: string) =>
      apiRequest<CorrelationGroupResponse[]>(`/findings/${findingId}/related`, { token }),
    priorities: (token: string, envId: string) =>
      apiRequest<AssetPriorityResponse[]>(`/environments/${envId}/priorities`, { token }),
  },

  reports: {
    list: (token: string, envId: string) =>
      apiRequest<ReportResponse[]>(`/environments/${envId}/reports`, { token }),
    create: (
      token: string,
      envId: string,
      payload: { report_format: "pdf" | "json"; include_resolved: boolean; title_note: string },
    ) =>
      apiRequest<ReportResponse>(`/environments/${envId}/reports`, {
        method: "POST",
        token,
        body: payload,
      }),
    downloadBlob: async (token: string, reportId: string, filename: string): Promise<void> => {
      const response = await fetch(`/api/v1/reports/${reportId}/download`, {
        headers: { Authorization: `Bearer ${token}` },
      });
      if (!response.ok) {
        const err = await parseErrorMessage(response);
        throw new ApiError(err.message, response.status, err.code);
      }
      const blob = await response.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement("a");
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    },
    dependencies: (token: string, envId: string) =>
      apiRequest<DependencyResponse[]>(`/environments/${envId}/dependencies`, { token }),
    uploadFirmware: (token: string, envId: string, file: File) => {
      const formData = new FormData();
      formData.append("file", file);
      return apiRequest<FirmwareUploadResponse>(`/environments/${envId}/firmware/upload`, {
        method: "POST",
        token,
        formData,
      });
    },
  },

  platformOps: {
    listConfigs: (token: string, envId: string) =>
      apiRequest<BaselineResponse[]>(`/environments/${envId}/configs`, { token }),
    approveBaseline: (token: string, assetId: string) =>
      apiRequest<BaselineResponse>(`/assets/${assetId}/baselines`, {
        method: "POST",
        token,
      }),
    runHostAudit: (token: string, assetId: string) =>
      apiRequest<HostAuditResponse>(`/assets/${assetId}/host-audit`, {
        method: "POST",
        token,
      }),
    analyzePcap: (
      token: string,
      envId: string,
      assetId: string,
      nicInterface: string,
      file: File,
    ) => {
      const formData = new FormData();
      formData.append("asset_id", assetId);
      formData.append("nic_interface", nicInterface);
      formData.append("file", file);
      return apiRequest<ParsedPcapResponse>(`/environments/${envId}/traffic/analyze-pcap`, {
        method: "POST",
        token,
        formData,
      });
    },
    prerequisites: (token: string) =>
      apiRequest<PrerequisiteStatusResponse>("/settings/prerequisites", { token }),
    importIntelBundle: (token: string, file: File) => {
      const formData = new FormData();
      formData.append("file", file);
      return apiRequest<IntelBundleImportResponse>("/settings/intel-bundle", {
        method: "POST",
        token,
        formData,
      });
    },
  },
};
