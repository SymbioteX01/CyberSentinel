import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { render, screen, waitFor } from "@testing-library/react";
import { MemoryRouter } from "react-router-dom";
import { afterEach, describe, expect, it, vi } from "vitest";
import { App } from "../App";

function renderRoute(route: string) {
  const qc = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(
    <QueryClientProvider client={qc}>
      <MemoryRouter initialEntries={[route]}>
        <App />
      </MemoryRouter>
    </QueryClientProvider>
  );
}

const SAMPLE_JOBS = [
  {
    id: "11111111-1111-1111-1111-111111111111",
    uploaded_by: "u-1",
    original_filename_sanitized: "conn.log",
    source_format: "zeek_json",
    extractor_tool: "zeek",
    file_sha256: "a".repeat(64),
    file_size_bytes: 1024,
    storage_uri: "quarantine/x.bin",
    dataset_ready: true,
    parquet_sha256: "b".repeat(64),
    feature_profile: "cnes_v1_minimal",
    status: "COMPLETED",
    attempt_count: 1,
    max_attempts: 3,
    last_error: null,
    total_records: 2,
    parsed_records: 2,
    malformed_records: 0,
    error_summary: {},
    started_at: "2026-12-25T00:00:00Z",
    completed_at: "2026-12-25T00:00:01Z",
    created_at: "2026-12-25T00:00:00Z",
  },
];

describe("CyberSentinel Edge 5-screen MVP integration", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("renders live healthy status and completed ingestion job on Overview", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async (url: string) => {
        if (url === "/api/v1/health") {
          return {
            ok: true,
            json: async () => ({
              status: "ok",
              version: "2.0.0-alpha",
              profile: "lean",
              database_ready: true,
              offline_mode: true,
            }),
          };
        }
        if (url.startsWith("/api/v1/ingestion/uploads")) {
          return { ok: true, json: async () => SAMPLE_JOBS };
        }
        return { ok: false, status: 404 };
      })
    );

    renderRoute("/");
    await waitFor(() => {
      expect(screen.getByText("Healthy")).toBeInTheDocument();
      expect(screen.getByText("conn.log")).toBeInTheDocument();
    });
    expect(screen.getByText("COMPLETED")).toBeInTheDocument();
  });

  it("renders honest offline state when API is unreachable", async () => {
    vi.stubGlobal("fetch", vi.fn().mockRejectedValue(new Error("ECONNREFUSED")));

    renderRoute("/");
    await waitFor(
      () => {
        expect(screen.getByText("Offline / Unreachable")).toBeInTheDocument();
      },
      { timeout: 3500 }
    );
  });

  it("renders DuckDB analytics summaries on Traffic & Escalation", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async (url: string) => {
        if (url.startsWith("/api/v1/ingestion/uploads")) {
          return { ok: true, json: async () => SAMPLE_JOBS };
        }
        if (url.includes("/summary")) {
          return {
            ok: true,
            json: async () => ({
              provenance: { sha256: "b".repeat(64) },
              data: {
                total_flows: 2,
                eligible_flows: 2,
                ineligible_flows: 0,
                total_fwd_bytes: 2500,
                total_fwd_pkts: 25,
                total_bwd_bytes: 1500,
                total_bwd_pkts: 15,
                missing_bwd_bytes_count: 0,
              },
            }),
          };
        }
        if (url.includes("/protocols")) {
          return {
            ok: true,
            json: async () => ({
              provenance: {},
              data: [{ protocol: "tcp", flow_count: 2, fwd_bytes: 2500 }],
            }),
          };
        }
        if (url.includes("/endpoints")) {
          return {
            ok: true,
            json: async () => ({
              provenance: {},
              data: [{ endpoint_ip: "10.0.0.10", flow_count: 2, fwd_bytes: 2500 }],
            }),
          };
        }
        return { ok: false, status: 404 };
      })
    );

    renderRoute("/escalation");
    await waitFor(() => {
      expect(screen.getByText("2500")).toBeInTheDocument();
      expect(screen.getByText("10.0.0.10")).toBeInTheDocument();
    });
  });

  it("rejects invalid API payload via Zod on Overview", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockImplementation(async () => ({
        ok: true,
        json: async () => ({ bad: "payload" }),
      }))
    );

    renderRoute("/");
    await waitFor(
      () => {
        expect(screen.getByText("Offline / Unreachable")).toBeInTheDocument();
      },
      { timeout: 3500 }
    );
  });

  it("renders epistemic tiers on Triage, human policy on Incidents, and CNES profiles on Models", async () => {
    vi.stubGlobal("fetch", vi.fn().mockResolvedValue({ ok: true, json: async () => [] }));

    const r1 = renderRoute("/triage");
    expect(await screen.findByText("CONFIRMED_RULE_MATCH")).toBeInTheDocument();
    expect(await screen.findByText("OUT_OF_DISTRIBUTION")).toBeInTheDocument();
    r1.unmount();

    const r2 = renderRoute("/incidents");
    expect(await screen.findByText(/never executes autonomous blocking/i)).toBeInTheDocument();
    r2.unmount();

    renderRoute("/models");
    expect(await screen.findByText("cnes_v1_minimal")).toBeInTheDocument();
    expect(await screen.findByText("cnes_v1_unidir")).toBeInTheDocument();
    expect(await screen.findByText("cnes_v1_rich_pcap")).toBeInTheDocument();
  });
});
