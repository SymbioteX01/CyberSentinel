import { z } from "zod";

export const HealthResponseSchema = z.object({
  status: z.enum(["ok", "degraded"]),
  version: z.string(),
  profile: z.enum(["lean", "standard"]),
  database_ready: z.boolean(),
  offline_mode: z.boolean(),
});

export type HealthResponse = z.infer<typeof HealthResponseSchema>;

export const JobStatusSchema = z.enum([
  "QUARANTINED",
  "QUEUED",
  "VALIDATING",
  "PROCESSING",
  "COMPLETED",
  "REJECTED",
  "FAILED",
]);

export type JobStatus = z.infer<typeof JobStatusSchema>;

export const IngestionJobSchema = z.object({
  id: z.string(),
  uploaded_by: z.string(),
  original_filename_sanitized: z.string(),
  source_format: z.string(),
  extractor_tool: z.string().nullable(),
  file_sha256: z.string(),
  file_size_bytes: z.number(),
  storage_uri: z.string(),
  dataset_ready: z.boolean(),
  parquet_sha256: z.string().nullable(),
  feature_profile: z.string().nullable(),
  capture_format: z.string().nullable().optional(),
  processing_engine: z.string().nullable().optional(),
  engine_version: z.string().nullable().optional(),
  sandbox_exit_code: z.number().nullable().optional(),
  sandbox_failure_reason: z.string().nullable().optional(),
  output_manifest_sha256: z.string().nullable().optional(),
  zeek_output_sha256: z.string().nullable().optional(),
  suricata_output_sha256: z.string().nullable().optional(),
  status: JobStatusSchema,
  attempt_count: z.number(),
  max_attempts: z.number(),
  last_error: z.string().nullable(),
  total_records: z.number(),
  parsed_records: z.number(),
  malformed_records: z.number(),
  error_summary: z.record(z.unknown()),
  started_at: z.string().nullable(),
  completed_at: z.string().nullable(),
  created_at: z.string(),
  duplicate: z.boolean().optional(),
});

export type IngestionJob = z.infer<typeof IngestionJobSchema>;

export const FlowSummarySchema = z.object({
  provenance: z.record(z.unknown()),
  data: z.object({
    total_flows: z.number(),
    eligible_flows: z.number(),
    ineligible_flows: z.number(),
    total_fwd_bytes: z.number(),
    total_fwd_pkts: z.number(),
    total_bwd_bytes: z.number().nullable(),
    total_bwd_pkts: z.number().nullable(),
    missing_bwd_bytes_count: z.number().nullable(),
  }),
});

export const ProtocolDistSchema = z.object({
  provenance: z.record(z.unknown()),
  data: z.array(
    z.object({
      protocol: z.string(),
      flow_count: z.number(),
      fwd_bytes: z.number(),
    })
  ),
});

export const TopEndpointsSchema = z.object({
  provenance: z.record(z.unknown()),
  data: z.array(
    z.object({
      endpoint_ip: z.string(),
      flow_count: z.number(),
      fwd_bytes: z.number(),
    })
  ),
});

export type FlowSummary = z.infer<typeof FlowSummarySchema>;
export type ProtocolDist = z.infer<typeof ProtocolDistSchema>;
export type TopEndpoints = z.infer<typeof TopEndpointsSchema>;

async function fetchJson(url: string): Promise<unknown> {
  const response = await fetch(url, {
    headers: { Accept: "application/json" },
    credentials: "include",
  });
  if (!response.ok) {
    throw new Error(`HTTP ${response.status}`);
  }
  return response.json();
}

export async function fetchHealth(): Promise<HealthResponse> {
  return HealthResponseSchema.parse(await fetchJson("/api/v1/health"));
}

export async function fetchIngestionJobs(limit = 50): Promise<IngestionJob[]> {
  return z.array(IngestionJobSchema).parse(
    await fetchJson(`/api/v1/ingestion/uploads?limit=${encodeURIComponent(String(limit))}`)
  );
}

export async function fetchFlowSummary(jobId: string): Promise<FlowSummary> {
  return FlowSummarySchema.parse(
    await fetchJson(`/api/v1/analytics/${encodeURIComponent(jobId)}/summary`)
  );
}

export async function fetchProtocolDistribution(jobId: string): Promise<ProtocolDist> {
  return ProtocolDistSchema.parse(
    await fetchJson(`/api/v1/analytics/${encodeURIComponent(jobId)}/protocols?limit=10`)
  );
}

export async function fetchTopEndpoints(
  jobId: string,
  direction: "src" | "dst" = "src"
): Promise<TopEndpoints> {
  return TopEndpointsSchema.parse(
    await fetchJson(
      `/api/v1/analytics/${encodeURIComponent(jobId)}/endpoints?direction=${direction}&limit=10`
    )
  );
}

export const ForecastReadinessSchema = z.object({
  schema_version: z.string(),
  status: z.string(),
  production_approval_allowed: z.boolean(),
  required_embargo_minutes: z.number(),
  counts: z.object({
    episodes_total: z.number(),
    entity_window_states_total: z.number(),
    annotations_total: z.number(),
    distinct_labeled_episodes: z.number(),
    observed_escalation: z.number(),
    no_observed_escalation: z.number(),
    unknown_insufficient_evidence: z.number(),
    distinct_annotated_entities: z.number(),
    approved_escalation_models: z.number(),
  }),
  thresholds: z.object({
    min_total_episodes: z.number(),
    min_positive_episodes: z.number(),
    min_negative_episodes: z.number(),
    min_distinct_entities: z.number(),
    min_observation_coverage_minutes: z.number(),
    min_embargo_minutes: z.number(),
  }),
  blockers: z.array(z.string()),
});

export type ForecastReadiness = z.infer<typeof ForecastReadinessSchema>;

export const EscalationForecastItemSchema = z.object({
  id: z.string(),
  episode_id: z.string(),
  model_version: z.string().nullable(),
  feature_schema_version: z.string(),
  observation_cutoff_utc: z.string(),
  status: z.string(),
  p_15m: z.number().nullable(),
  p_30m: z.number().nullable(),
  p_60m: z.number().nullable(),
  ood_status: z.string(),
  ood_score: z.number().nullable(),
  data_completeness: z.number(),
  created_at: z.string(),
});

export const ForecastListSchema = z.object({
  items: z.array(EscalationForecastItemSchema),
  limit: z.number(),
  offset: z.number(),
});

export type EscalationForecastItem = z.infer<typeof EscalationForecastItemSchema>;

export async function fetchForecastReadiness(): Promise<ForecastReadiness> {
  return ForecastReadinessSchema.parse(await fetchJson("/api/v1/forecasts/readiness"));
}

export async function fetchForecasts(limit = 20): Promise<{ items: EscalationForecastItem[] }> {
  return ForecastListSchema.parse(
    await fetchJson(`/api/v1/forecasts?limit=${encodeURIComponent(String(limit))}`)
  );
}

export const MonitoringOverviewSchema = z.object({
  overall_status: z.string(),
  calibration_status: z.string(),
  drift_status: z.string(),
  coverage_status: z.string(),
  performance_status: z.string(),
  calibration_sample_count: z.number(),
  last_monitoring_run_at: z.string().nullable(),
  note: z.string(),
});

export type MonitoringOverview = z.infer<typeof MonitoringOverviewSchema>;

export async function fetchMonitoringOverview(): Promise<MonitoringOverview> {
  return MonitoringOverviewSchema.parse(
    await fetchJson("/api/v1/forecasts/monitoring/overview")
  );
}

export const DetectionItemSchema = z.object({
  id: z.string(),
  event_id: z.string(),
  evidence_tier: z.string(),
  predicted_label: z.string(),
  calibrated_confidence: z.number().nullable().optional(),
  raw_score: z.number().nullable().optional(),
  model_version: z.string().nullable().optional(),
  feature_profile: z.string().nullable().optional(),
  created_at: z.string().optional(),
});

export type DetectionItem = z.infer<typeof DetectionItemSchema>;

export const EpisodeItemSchema = z.object({
  id: z.string(),
  entity_ip: z.string(),
  attack_family: z.string(),
  evidence_tier: z.string(),
  status: z.string(),
  severity: z.string(),
  flow_count: z.number(),
  detection_count: z.number(),
  reopen_count: z.number().optional(),
  window_start_utc: z.string(),
  window_end_utc: z.string(),
});

export type EpisodeItem = z.infer<typeof EpisodeItemSchema>;

export const IncidentItemSchema = z.object({
  id: z.string(),
  case_number: z.string(),
  title: z.string(),
  severity: z.string(),
  status: z.string(),
  confidence: z.number().nullable().optional(),
  created_at: z.string(),
});

export type IncidentItem = z.infer<typeof IncidentItemSchema>;

export const ModelRegistryItemSchema = z.object({
  id: z.string(),
  name: z.string(),
  version: z.string(),
  task_type: z.string(),
  algorithm: z.string(),
  feature_profile: z.string(),
  feature_schema_version: z.string().optional(),
  approval_status: z.string(),
  is_active: z.boolean(),
  artifact_sha256: z.string(),
  created_at: z.string().nullable().optional(),
});

export type ModelRegistryItem = z.infer<typeof ModelRegistryItemSchema>;

const ItemsEnvelopeSchema = <T extends z.ZodTypeAny>(item: T) =>
  z.object({ items: z.array(item) });

export async function fetchDetections(limit = 50): Promise<DetectionItem[]> {
  const raw = await fetchJson(`/api/v1/detections?limit=${encodeURIComponent(String(limit))}`);
  if (Array.isArray(raw)) {
    return z.array(DetectionItemSchema).parse(raw);
  }
  return ItemsEnvelopeSchema(DetectionItemSchema).parse(raw).items;
}

export async function fetchEpisodes(limit = 50): Promise<EpisodeItem[]> {
  const raw = await fetchJson(`/api/v1/episodes?limit=${encodeURIComponent(String(limit))}`);
  if (Array.isArray(raw)) {
    return z.array(EpisodeItemSchema).parse(raw);
  }
  return ItemsEnvelopeSchema(EpisodeItemSchema).parse(raw).items;
}

export async function fetchIncidents(limit = 50): Promise<IncidentItem[]> {
  const raw = await fetchJson(`/api/v1/incidents?limit=${encodeURIComponent(String(limit))}`);
  if (Array.isArray(raw)) {
    return z.array(IncidentItemSchema).parse(raw);
  }
  return ItemsEnvelopeSchema(IncidentItemSchema).parse(raw).items;
}

export async function fetchModels(): Promise<ModelRegistryItem[]> {
  const raw = await fetchJson("/api/v1/models");
  if (Array.isArray(raw)) {
    return z.array(ModelRegistryItemSchema).parse(raw);
  }
  return ItemsEnvelopeSchema(ModelRegistryItemSchema).parse(raw).items;
}
