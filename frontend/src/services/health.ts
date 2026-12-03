export interface HealthPayload {
  status: string;
  app_name: string;
  version: string;
  environment: string;
  os_family: string;
  packaging_profile: string;
  sast_profile: string;
  ai_enabled: boolean;
}

export async function fetchHealth(baseUrl = ""): Promise<HealthPayload> {
  const response = await fetch(`${baseUrl}/api/v1/health`);
  if (!response.ok) {
    throw new Error(`Health check failed with HTTP ${response.status}`);
  }
  return (await response.json()) as HealthPayload;
}
