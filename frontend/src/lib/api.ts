import { z } from "zod";

export const HealthResponseSchema = z.object({
  status: z.enum(["ok", "degraded"]),
  version: z.string(),
  profile: z.enum(["lean", "standard"]),
  database_ready: z.boolean(),
  offline_mode: z.boolean(),
});

export type HealthResponse = z.infer<typeof HealthResponseSchema>;

export async function fetchHealth(): Promise<HealthResponse> {
  const response = await fetch("/api/v1/health", {
    headers: { Accept: "application/json" },
  });
  if (!response.ok) {
    throw new Error(`Health check failed (HTTP ${response.status})`);
  }
  const data: unknown = await response.json();
  return HealthResponseSchema.parse(data);
}
