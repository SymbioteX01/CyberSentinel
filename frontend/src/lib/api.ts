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

const API_BASE = (
  (import.meta.env.VITE_API_BASE_URL as string | undefined) ?? ""
).replace(/\/$/, "");
const ACCESS_TOKEN_KEY = "cs_access_token";
const USER_KEY = "cs_user_summary";

export interface AuthUserSummary {
  id: string;
  username: string;
  email: string;
  role: string;
}

function apiUrl(url: string): string {
  return url.startsWith("/") ? `${API_BASE}${url}` : url;
}

function authHeaders(): Record<string, string> {
  const token =
    typeof window !== "undefined" ? window.sessionStorage.getItem(ACCESS_TOKEN_KEY) : null;
  return token ? { Authorization: `Bearer ${token}` } : {};
}

export function getStoredUser(): AuthUserSummary | null {
  if (typeof window === "undefined") return null;
  const raw = window.sessionStorage.getItem(USER_KEY);
  if (!raw) return null;
  try {
    return JSON.parse(raw) as AuthUserSummary;
  } catch {
    return null;
  }
}

export async function loginWithPassword(
  username: string,
  password: string
): Promise<AuthUserSummary> {
  const res = await fetch(apiUrl("/api/v1/auth/login"), {
    method: "POST",
    headers: { Accept: "application/json", "Content-Type": "application/json" },
    credentials: "include",
    body: JSON.stringify({ username, password }),
  });
  if (!res.ok) {
    let msg = `Sign-in failed (HTTP ${res.status})`;
    try {
      const body = (await res.json()) as { detail?: string };
      if (typeof body?.detail === "string" && body.detail.trim()) msg = body.detail;
    } catch {
      // keep fallback
    }
    throw new Error(msg);
  }
  const data = (await res.json()) as { access_token: string; user: AuthUserSummary };
  window.sessionStorage.setItem(ACCESS_TOKEN_KEY, data.access_token);
  window.sessionStorage.setItem(USER_KEY, JSON.stringify(data.user));
  return data.user;
}

export function logoutSession(): void {
  if (typeof window !== "undefined") {
    window.sessionStorage.removeItem(ACCESS_TOKEN_KEY);
    window.sessionStorage.removeItem(USER_KEY);
  }
}

async function fetchJson(url: string): Promise<unknown> {
  const response = await fetch(apiUrl(url), {
    headers: { Accept: "application/json", ...authHeaders() },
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

export async function uploadTelemetryFile(file: File): Promise<IngestionJob> {
  const form = new FormData();
  form.append("file", file);
  const response = await fetch(apiUrl("/api/v1/ingestion/uploads"), {
    method: "POST",
    headers: { Accept: "application/json", ...authHeaders() },
    credentials: "include",
    body: form,
  });
  if (!response.ok) {
    let detail = `Upload failed (HTTP ${response.status})`;
    try {
      const errBody = (await response.json()) as { detail?: string };
      if (typeof errBody?.detail === "string" && errBody.detail.trim()) {
        detail = errBody.detail;
      }
    } catch {
      // keep fallback
    }
    throw new Error(detail);
  }
  return IngestionJobSchema.parse(await response.json());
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

async function postJson(url: string, body: unknown): Promise<unknown> {
  const response = await fetch(apiUrl(url), {
    method: "POST",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/json",
      ...authHeaders(),
    },
    credentials: "include",
    body: JSON.stringify(body),
  });
  if (!response.ok) {
    let detail = `HTTP ${response.status}`;
    try {
      const errBody = (await response.json()) as { detail?: string };
      if (typeof errBody?.detail === "string" && errBody.detail.trim()) {
        detail = errBody.detail;
      }
    } catch {
      // keep HTTP status fallback
    }
    throw new Error(detail);
  }
  return response.json();
}

export const DetectionEvidenceSchema = z.object({
  detection_id: z.string(),
  evidence_tier: z.string(),
  predicted_label: z.string(),
  provenance: z.record(z.unknown()).optional(),
  flagged_event: z
    .object({
      id: z.string(),
      source_record_ref: z.string(),
      ts_start_utc: z.string().nullable(),
      src_ip: z.string().nullable(),
      dst_ip: z.string().nullable(),
      src_port: z.number().nullable(),
      dst_port: z.number().nullable(),
      protocol: z.string().nullable(),
      direction: z.string().nullable(),
      is_unidirectional: z.boolean().nullable(),
      feature_profile: z.string().nullable(),
      missing_features: z.array(z.string()).optional(),
      feature_summary: z.record(z.unknown()).optional(),
      protocol_meta: z.record(z.unknown()).optional(),
    })
    .nullable(),
  ingestion_provenance: z
    .object({
      ingestion_job_id: z.string(),
      source_format: z.string(),
      extractor_tool: z.string().nullable(),
      file_sha256: z.string(),
      parquet_sha256: z.string().nullable(),
      feature_profile: z.string().nullable(),
    })
    .nullable(),
  linked_incidents: z.array(
    z.object({
      id: z.string(),
      incident_id: z.string(),
      evidence_sha256: z.string(),
      description: z.string(),
      linked_at: z.string().nullable(),
    })
  ),
});

export type DetectionEvidence = z.infer<typeof DetectionEvidenceSchema>;

export const IncidentNoteSchema = z.object({
  id: z.string(),
  incident_id: z.string(),
  author_id: z.string(),
  note_markdown: z.string(),
  created_at: z.string(),
});

export type IncidentNote = z.infer<typeof IncidentNoteSchema>;

export const RecommendationSchema = z.object({
  id: z.string(),
  incident_id: z.string(),
  action_type: z.string(),
  target_ref: z.string(),
  rationale: z.string(),
  status: z.string(),
  created_by: z.string().nullable().optional(),
  created_at: z.string().nullable().optional(),
  expires_at: z.string().nullable().optional(),
  approved_by: z.string().nullable().optional(),
  approved_at: z.string().nullable().optional(),
  approval_comment: z.string().nullable().optional(),
});

export type Recommendation = z.infer<typeof RecommendationSchema>;

export const TimelineEventSchema = z.object({
  type: z.string(),
  timestamp: z.string(),
  actor_id: z.string().nullable().optional(),
  summary: z.string(),
  ref_id: z.string().optional(),
});

export type TimelineEvent = z.infer<typeof TimelineEventSchema>;

export const IncidentAuditResponseSchema = z.object({
  incident_id: z.string(),
  chain_valid: z.boolean(),
  total_chain_entries: z.number(),
  first_broken_id: z.number().nullable(),
  items: z.array(
    z.object({
      id: z.number(),
      actor_user_id: z.string().nullable(),
      action: z.string(),
      outcome: z.string(),
      details_json: z.record(z.unknown()).optional(),
      prev_hash: z.string(),
      entry_hash: z.string(),
      created_at: z.string(),
    })
  ),
});

export type IncidentAuditResponse = z.infer<typeof IncidentAuditResponseSchema>;

export async function fetchDetectionEvidence(detectionId: string): Promise<DetectionEvidence> {
  return DetectionEvidenceSchema.parse(
    await fetchJson(`/api/v1/detections/${encodeURIComponent(detectionId)}/evidence`)
  );
}

export async function fetchIncidentNotes(incidentId: string): Promise<IncidentNote[]> {
  return ItemsEnvelopeSchema(IncidentNoteSchema).parse(
    await fetchJson(`/api/v1/incidents/${encodeURIComponent(incidentId)}/notes`)
  ).items;
}

export async function addIncidentNote(
  incidentId: string,
  noteMarkdown: string
): Promise<IncidentNote> {
  return IncidentNoteSchema.parse(
    await postJson(`/api/v1/incidents/${encodeURIComponent(incidentId)}/notes`, {
      note_markdown: noteMarkdown,
    })
  );
}

export async function updateIncidentStatus(
  incidentId: string,
  status: string,
  reason: string
): Promise<IncidentItem> {
  return IncidentItemSchema.parse(
    await postJson(`/api/v1/incidents/${encodeURIComponent(incidentId)}/status`, {
      status,
      reason,
    })
  );
}

export async function fetchIncidentRecommendations(
  incidentId: string
): Promise<Recommendation[]> {
  return ItemsEnvelopeSchema(RecommendationSchema).parse(
    await fetchJson(`/api/v1/incidents/${encodeURIComponent(incidentId)}/recommendations`)
  ).items;
}

export async function decideIncidentRecommendation(
  incidentId: string,
  recId: string,
  decision: "approve" | "reject" | "cancel",
  comment: string
): Promise<Recommendation> {
  return RecommendationSchema.parse(
    await postJson(
      `/api/v1/incidents/${encodeURIComponent(incidentId)}/recommendations/${encodeURIComponent(recId)}/decision`,
      { decision, comment }
    )
  );
}

export async function fetchIncidentTimeline(incidentId: string): Promise<TimelineEvent[]> {
  return z
    .object({ incident_id: z.string(), events: z.array(TimelineEventSchema) })
    .parse(await fetchJson(`/api/v1/incidents/${encodeURIComponent(incidentId)}/timeline`)).events;
}

export async function fetchIncidentAudit(incidentId: string): Promise<IncidentAuditResponse> {
  return IncidentAuditResponseSchema.parse(
    await fetchJson(`/api/v1/incidents/${encodeURIComponent(incidentId)}/audit`)
  );
}

export const ThreatIntelPackageSchema = z.object({
  id: z.string(),
  package_id: z.string(),
  schema_version: z.string(),
  source_name: z.string(),
  source_release: z.string(),
  content_sha256: z.string(),
  object_count: z.number(),
  status: z.string(),
  integrity_status: z.string(),
  imported_at: z.string(),
});

export type ThreatIntelPackage = z.infer<typeof ThreatIntelPackageSchema>;

export const DetectionEnrichmentSchema = z.object({
  detection_id: z.string(),
  status: z.string(),
  match_count: z.number().optional(),
  matches: z.array(
    z.object({
      indicator_id: z.string(),
      external_id: z.string(),
      ioc_type: z.string(),
      indicator_value: z.string(),
      source_attribution: z.string(),
      corroboration_status: z.string(),
      match_basis: z.string(),
      expired: z.boolean(),
      attack_technique_ids: z.array(z.string()),
    })
  ),
  note: z.string(),
});

export type DetectionEnrichment = z.infer<typeof DetectionEnrichmentSchema>;

export async function fetchThreatIntelPackages(): Promise<ThreatIntelPackage[]> {
  return ItemsEnvelopeSchema(ThreatIntelPackageSchema).parse(
    await fetchJson("/api/v1/threat-intel/packages")
  ).items;
}

export async function fetchDetectionEnrichment(
  detectionId: string
): Promise<DetectionEnrichment> {
  return DetectionEnrichmentSchema.parse(
    await fetchJson(`/api/v1/threat-intel/detections/${encodeURIComponent(detectionId)}/enrichment`)
  );
}

export async function runDetectionEnrichment(
  detectionId: string
): Promise<DetectionEnrichment> {
  return DetectionEnrichmentSchema.parse(
    await postJson(`/api/v1/threat-intel/detections/${encodeURIComponent(detectionId)}/enrich`, {})
  );
}
