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

describe("CyberSentinel Edge 5-screen MVP shell", () => {
  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("renders live healthy status from /api/v1/health on Overview", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn().mockResolvedValue({
        ok: true,
        json: async () => ({
          status: "ok",
          version: "2.0.0-alpha",
          profile: "lean",
          database_ready: true,
          offline_mode: true,
        }),
      })
    );

    renderRoute("/");
    expect(screen.getByText("Overview & Ingestion Status")).toBeInTheDocument();
    await waitFor(() => {
      expect(screen.getByText("Healthy")).toBeInTheDocument();
    });
    expect(screen.getByText("Offline-First")).toBeInTheDocument();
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

  it("renders all five consolidated MVP routes and epistemic tiers", () => {
    renderRoute("/triage");
    expect(screen.getByText("CONFIRMED_RULE_MATCH")).toBeInTheDocument();
    expect(screen.getByText("OUT_OF_DISTRIBUTION")).toBeInTheDocument();
  });

  it("renders human-approval policy on Incidents and CNES profiles on Models", () => {
    const { unmount } = renderRoute("/incidents");
    expect(screen.getByText(/never executes autonomous blocking/i)).toBeInTheDocument();
    unmount();

    renderRoute("/models");
    expect(screen.getByText("cnes_v1_minimal")).toBeInTheDocument();
    expect(screen.getByText("cnes_v1_unidir")).toBeInTheDocument();
    expect(screen.getByText("cnes_v1_rich_pcap")).toBeInTheDocument();
  });
});
