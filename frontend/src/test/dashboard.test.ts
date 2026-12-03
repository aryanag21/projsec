import { act, createElement } from "react";
import { createRoot } from "react-dom/client";
import { describe, expect, it, vi } from "vitest";
import { AssetGraphCanvas } from "../components/AssetGraphCanvas";
import { QuickScanForm } from "../components/QuickScanForm";
import { App } from "../App";
import { AuthProvider } from "../features/auth/AuthContext";
import { Layout } from "../components/Layout";
import { ProjectAuditPage } from "../pages/ProjectAuditPage";
import { api, ApiError } from "../services/api";
import { LIFECYCLE_STATES } from "../types/api";

(globalThis as { IS_REACT_ACT_ENVIRONMENT?: boolean }).IS_REACT_ACT_ENVIRONMENT = true;

describe("Security Platform Dashboard & API Client", () => {
  it("enforces exact 6 frozen finding lifecycle states", () => {
    expect(LIFECYCLE_STATES).toEqual([
      "open",
      "under review",
      "confirmed",
      "false positive",
      "resolved",
      "accepted risk",
    ]);
  });

  it("injects Bearer token and surfaces standardised ErrorEnvelope messages", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(
        JSON.stringify({
          error: {
            code: "scope_violation",
            message: "Target is outside authorised CIDR scope",
          },
        }),
        { status: 403, headers: { "Content-Type": "application/json" } },
      ),
    );

    await expect(
      api.scans.list("jwt-token-123", "env-1"),
    ).rejects.toMatchObject({
      name: "ApiError",
      status: 403,
      code: "scope_violation",
      message: "Target is outside authorised CIDR scope",
    } satisfies Partial<ApiError>);

    expect(fetchSpy).toHaveBeenCalledWith(
      "/api/v1/scans?environment_id=env-1",
      expect.objectContaining({
        headers: expect.objectContaining({
          Authorization: "Bearer jwt-token-123",
        }),
      }),
    );
    fetchSpy.mockRestore();
  });

  it("renders bootstrap-admin login view when unauthenticated", async () => {
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(JSON.stringify({ bootstrap_required: true }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );

    const container = document.createElement("div");
    document.body.appendChild(container);
    const root = createRoot(container);

    await act(async () => {
      root.render(createElement(AuthProvider, null, createElement(App)));
    });

    expect(container.textContent).toContain("Local-first security auditing platform");
    expect(container.textContent).toContain("Create administrator & sign in");

    await act(async () => {
      root.unmount();
    });
    container.remove();
    fetchSpy.mockRestore();
  });

  it("renders SVG nodes and edges for AssetGraphCanvas", async () => {
    const container = document.createElement("div");
    const root = createRoot(container);
    await act(async () => {
      root.render(
        createElement(AssetGraphCanvas, {
          graph: {
            root_asset_id: "a1",
            nodes: [
              {
                id: "a1",
                name: "gateway",
                asset_type: "host",
                identifier: "10.0.0.1",
                exposure: "external",
                criticality: "critical",
              },
              {
                id: "a2",
                name: "api-svc",
                asset_type: "api_endpoint",
                identifier: "https://10.0.0.1/api",
                exposure: "dmz",
                criticality: "high",
              },
            ],
            edges: [
              {
                source: "a1",
                target: "a2",
                relation_type: "serves",
                confidence: 1.0,
              },
            ],
          },
        }),
      );
    });

    const svg = container.querySelector("svg");
    expect(svg).not.toBeNull();
    expect(container.textContent).toContain("gateway (host)");
    expect(container.textContent).toContain("serves");

    await act(async () => {
      root.unmount();
    });
  });

  it("populates 64-hex SHA-256 metadata for firmware_hash QuickScanForm", async () => {
    const sha = "a".repeat(64);
    const container = document.createElement("div");
    const root = createRoot(container);
    await act(async () => {
      root.render(
        createElement(QuickScanForm, {
          token: "tok",
          envId: "env-1",
          assets: [
            {
              id: "fw-1",
              environment_id: "env-1",
              asset_type: "firmware_image",
              name: "router.bin",
              identifier: "C:\\artefacts\\firmware\\router.bin",
              os_name: null,
              os_version: null,
              exposure: "internal",
              criticality: "high",
              metadata: { sha256: sha },
              first_seen_at: "2026-12-02T00:00:00Z",
              last_seen_at: "2026-12-02T00:00:00Z",
            },
          ],
          defaultCategory: "firmware",
          defaultTargetType: "firmware_hash",
          defaultMode: "passive",
        }),
      );
    });

    const input = container.querySelector<HTMLInputElement>("#qs-tv-firmware");
    expect(input?.value).toBe(sha);

    await act(async () => {
      root.unmount();
    });
  });

  it("submits directory path to /api/v1/project-audit and displays understanding & alerts", async () => {
    const mockAudit = {
      environment_id: "env-auto",
      asset_id: "asset-repo",
      profile: {
        project_name: "sample-api",
        resolved_path: "C:\\repos\\sample-api",
        files_scanned: 14,
        skipped_files: 1,
        audited_files: ["README.md", "app.py"],
        languages: { Python: 10, TypeScript: 4 },
        frameworks: ["FastAPI", "Docker"],
        manifests: ["requirements.txt", "Dockerfile"],
        dependencies_discovered: 3,
        has_iac: false,
        has_dockerfile: true,
        summary_text: "Inspected 14 files in 'sample-api' (Python (10), TypeScript (4)).",
      },
      scans: [],
      scanners_used: ["builtin_project_audit"],
      tool_statuses: [
        {
          tool_name: "gitleaks",
          available: false,
          version: null,
          execution_mode: "passive",
          details: "Binary not installed",
          licence_note: "MIT",
        },
      ],
      coverage_notes: ["Built-in checks executed cleanly."],
      alert_counts: { critical: 0, high: 1, medium: 0, low: 0, informational: 0, total: 1 },
      alerts: [
        {
          id: "f-1",
          environment_id: "env-auto",
          primary_asset_id: "asset-repo",
          scan_task_id: null,
          dedup_fingerprint: "abc",
          title: "Command Execution via subprocess shell=True (app.py:4)",
          category: "sast_weakness",
          severity: "high",
          confidence_tier: "scanner_reported",
          confidence_score: 0.8,
          source_scanner: "builtin_project_audit",
          vuln_identifiers: ["CWE-78"],
          location: { type: "file_line", file_path: "app.py", line_start: 4, extra: {} },
          evidence: [],
          description: "shell=True exposes shell injection.",
          remediation: "Pass an argument list with shell=False.",
          status: "open",
          risk_score: 70.0,
          risk_explanation: {
            base_severity: 60,
            confidence_factor: 0.9,
            exposure_multiplier: 1.0,
            criticality_multiplier: 1.1,
            exploit_bonus: 5,
            mitigation_deduction: 0,
            final_score: 70,
            summary: "High risk.",
          },
          first_detected_at: "2026-12-02T00:00:00Z",
          last_detected_at: "2026-12-02T00:00:00Z",
          resolved_at: null,
        },
      ],
    };

    const fetchSpy = vi.spyOn(globalThis, "fetch").mockImplementation(async (input) => {
      const url = typeof input === "string" ? input : input.toString();
      if (url.includes("/auth/bootstrap-status")) {
        return new Response(JSON.stringify({ bootstrap_required: false }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(JSON.stringify(mockAudit), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    });

    const container = document.createElement("div");
    const root = createRoot(container);
    const onAuditCompleted = vi.fn(async () => {});

    await act(async () => {
      root.render(
        createElement(
          AuthProvider,
          null,
          createElement(ProjectAuditPage, {
            token: "tok-1",
            envId: "",
            initialDirectory: "C:\\repos\\sample-api",
            onAuditCompleted,
            onNavigate: () => {},
          }),
        ),
      );
    });

    expect(fetchSpy).toHaveBeenCalledWith(
      "/api/v1/project-audit",
      expect.objectContaining({ method: "POST" }),
    );
    expect(container.textContent).toContain("1 alert in 14 files");
    expect(container.textContent).toContain("Project Understanding: sample-api");
    expect(container.textContent).toContain("FastAPI");
    expect(container.textContent).toContain("Command Execution via subprocess shell=True");
    expect(onAuditCompleted).toHaveBeenCalledWith("env-auto");

    const cleanCell = container.querySelector<HTMLButtonElement>(
      'button.cell[title*="README.md"]',
    );
    expect(cleanCell).not.toBeNull();
    await act(async () => {
      cleanCell?.click();
    });
    expect(container.textContent).toContain("No alerts matched the active file/severity filter.");

    const clearBtn = Array.from(container.querySelectorAll("button")).find(
      (b) => b.textContent?.trim() === "Clear filter",
    );
    expect(clearBtn).not.toBeUndefined();
    await act(async () => {
      clearBtn?.click();
    });
    expect(container.textContent).toContain("Command Execution via subprocess shell=True");

    await act(async () => {
      root.unmount();
    });
    fetchSpy.mockRestore();
  });

  it("toggles light/dark theme attribute from sidebar/topbar #theme control", async () => {
    localStorage.setItem("secplatform_theme", "light");
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValue(
      new Response(JSON.stringify({ bootstrap_required: false }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );

    const container = document.createElement("div");
    const root = createRoot(container);

    await act(async () => {
      root.render(
        createElement(
          AuthProvider,
          null,
          createElement(
            Layout,
            {
              activePage: "project-audit",
              onNavigate: () => {},
              environments: [],
              selectedEnvId: "",
              onSelectEnv: () => {},
              children: createElement("div", null, "Body content"),
            },
            createElement("div", null, "Body content"),
          ),
        ),
      );
    });

    expect(document.documentElement.getAttribute("data-theme")).toBe("light");
    const themeBtn = container.querySelector<HTMLButtonElement>("#theme");
    expect(themeBtn).not.toBeNull();

    await act(async () => {
      themeBtn?.click();
    });

    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
    expect(localStorage.getItem("secplatform_theme")).toBe("dark");

    await act(async () => {
      root.unmount();
    });
    fetchSpy.mockRestore();
  });
});
