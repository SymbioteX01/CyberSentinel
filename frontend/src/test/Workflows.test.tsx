import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { afterEach, describe, expect, it, vi } from "vitest";
import { ConfirmationDialog } from "../components/ConfirmationDialog";
import { DetectionDetailDrawer } from "../components/DetectionDetailDrawer";
import { IncidentDetailDrawer } from "../components/IncidentDetailDrawer";

function withQuery(ui: React.ReactElement) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={qc}>{ui}</QueryClientProvider>);
}

afterEach(() => {
  vi.restoreAllMocks();
});

describe("Milestone E.1 operational workflows", () => {
  it("renders accessible ConfirmationDialog and invokes confirm/cancel", () => {
    const onConfirm = vi.fn();
    const onCancel = vi.fn();
    render(
      <ConfirmationDialog
        open
        title="Approve Action"
        description="Decision record only."
        confirmLabel="Confirm Approval"
        confirmTone="emerald"
        onConfirm={onConfirm}
        onCancel={onCancel}
      />
    );
    expect(screen.getByRole("dialog")).toBeInTheDocument();
    fireEvent.click(screen.getByText("Confirm Approval"));
    expect(onConfirm).toHaveBeenCalledTimes(1);
    fireEvent.click(screen.getByText("Cancel"));
    expect(onCancel).toHaveBeenCalledTimes(1);
  });

  it("loads detection evidence drawer with immutable provenance notice", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: true,
        json: async () => ({
          detection_id: "det-1",
          evidence_tier: "ML_SUSPICIOUS_CLASSIFICATION",
          predicted_label: "DOS_DDOS",
          flagged_event: {
            id: "fe-1",
            source_record_ref: "line:4",
            ts_start_utc: "2026-07-01T10:00:00+00:00",
            src_ip: "10.0.0.5",
            dst_ip: "10.0.0.9",
            src_port: 50000,
            dst_port: 443,
            protocol: "tcp",
            direction: "bidirectional",
            is_unidirectional: false,
            feature_profile: "cnes_v1_minimal",
            missing_features: ["bwd_bytes"],
          },
          ingestion_provenance: {
            ingestion_job_id: "job-1",
            source_format: "zeek_json",
            extractor_tool: "zeek",
            file_sha256: "a".repeat(64),
            parquet_sha256: "b".repeat(64),
            feature_profile: "cnes_v1_minimal",
          },
          linked_incidents: [],
        }),
      })
    );

    withQuery(
      <DetectionDetailDrawer
        detection={{
          id: "det-1",
          event_id: "fe-1",
          evidence_tier: "ML_SUSPICIOUS_CLASSIFICATION",
          predicted_label: "DOS_DDOS",
          calibrated_confidence: 0.91,
          model_version: "1.0.0",
        }}
        onClose={() => {}}
      />
    );

    expect(await screen.findByText(/line:4/)).toBeInTheDocument();
    expect(screen.getByText(/Immutable Evidence:/)).toBeInTheDocument();
    expect(screen.getByText(/bwd_bytes/)).toBeInTheDocument();
  });

  it("displays incident notes, recommendations, confirmation gate, and real audit verification", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async (url: string) => {
        if (url.endsWith("/notes")) {
          return {
            ok: true,
            json: async () => ({
              items: [
                {
                  id: "n-1",
                  incident_id: "inc-1",
                  author_id: "user-12345678",
                  note_markdown: "Confirmed suspicious egress burst.",
                  created_at: "2026-07-01T10:05:00+00:00",
                },
              ],
            }),
          };
        }
        if (url.endsWith("/recommendations")) {
          return {
            ok: true,
            json: async () => ({
              items: [
                {
                  id: "r-1",
                  incident_id: "inc-1",
                  action_type: "host_isolation_advisory",
                  target_ref: "10.0.0.5",
                  rationale: "Investigate outbound volume spike.",
                  status: "proposed",
                },
              ],
            }),
          };
        }
        if (url.endsWith("/timeline")) {
          return {
            ok: true,
            json: async () => ({ incident_id: "inc-1", events: [] }),
          };
        }
        if (url.endsWith("/audit")) {
          return {
            ok: true,
            json: async () => ({
              incident_id: "inc-1",
              chain_valid: true,
              total_chain_entries: 7,
              first_broken_id: null,
              items: [],
            }),
          };
        }
        return { ok: false, status: 404, json: async () => ({}) };
      })
    );

    withQuery(
      <IncidentDetailDrawer
        incident={{
          id: "inc-1",
          case_number: "CS-2026-0001",
          title: "Suspicious Egress",
          severity: "high",
          status: "investigating",
          created_at: "2026-07-01T10:00:00+00:00",
        }}
        onClose={() => {}}
      />
    );

    expect(await screen.findByText(/Confirmed suspicious egress burst/)).toBeInTheDocument();
    expect(await screen.findByText(/VERIFIED \(7 entries\)/)).toBeInTheDocument();

    fireEvent.click(await screen.findByText("Approve"));
    await waitFor(() => {
      expect(screen.getByText(/Approve Response Recommendation/)).toBeInTheDocument();
      expect(screen.getByText(/does NOT automatically block hosts/)).toBeInTheDocument();
    });
  });
});
