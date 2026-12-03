import { describe, expect, it, vi } from "vitest";
import { fetchHealth } from "../services/health";

describe("fetchHealth", () => {
  it("parses backend health JSON payload", async () => {
    const mockPayload = {
      status: "ok",
      app_name: "Local-First Security Auditing Platform",
      version: "0.1.0",
      environment: "test",
      os_family: "windows",
      packaging_profile: "wizard_default",
      sast_profile: "semgrep_open_rules",
      ai_enabled: false,
    };
    const fetchSpy = vi.spyOn(globalThis, "fetch").mockResolvedValueOnce(
      new Response(JSON.stringify(mockPayload), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      }),
    );

    const result = await fetchHealth("http://127.0.0.1:8443");
    expect(fetchSpy).toHaveBeenCalledWith("http://127.0.0.1:8443/api/v1/health");
    expect(result.status).toBe("ok");
    expect(result.ai_enabled).toBe(false);
    fetchSpy.mockRestore();
  });

  it("throws on non-200 status", async () => {
    const fetchSpy = vi
      .spyOn(globalThis, "fetch")
      .mockResolvedValueOnce(new Response("error", { status: 503 }));
    await expect(fetchHealth()).rejects.toThrow("HTTP 503");
    fetchSpy.mockRestore();
  });
});
