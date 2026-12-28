import { fireEvent, render, screen } from "@testing-library/react";
import { describe, expect, it, vi } from "vitest";
import { MetricCard } from "../components/MetricCard";
import { SearchBar } from "../components/SearchBar";
import { StatusBadge, toneForStatus } from "../components/StatusBadge";

describe("Milestone E reusable SOC components", () => {
  it("maps statuses to honest epistemic tones", () => {
    expect(toneForStatus("HEALTHY")).toBe("success");
    expect(toneForStatus("COMPLETED")).toBe("success");
    expect(toneForStatus("INSUFFICIENT_EVIDENCE")).toBe("warning");
    expect(toneForStatus("INSUFFICIENT_TRAINING_DATA")).toBe("warning");
    expect(toneForStatus("CRITICAL")).toBe("danger");
    expect(toneForStatus("DEGRADED")).toBe("danger");
    expect(toneForStatus("QUEUED")).toBe("info");
  });

  it("renders StatusBadge and MetricCard cleanly", () => {
    render(
      <div>
        <StatusBadge label="INSUFFICIENT_EVIDENCE" />
        <MetricCard label="Open Cases" value={4} hint="Live API count" />
      </div>
    );
    expect(screen.getByText("INSUFFICIENT_EVIDENCE")).toBeInTheDocument();
    expect(screen.getByText("Open Cases")).toBeInTheDocument();
    expect(screen.getByText("4")).toBeInTheDocument();
  });

  it("forwards search input changes accessibly", () => {
    const onChange = vi.fn();
    render(<SearchBar value="" onChange={onChange} ariaLabel="Filter jobs" />);
    fireEvent.change(screen.getByLabelText("Filter jobs"), { target: { value: "zeek" } });
    expect(onChange).toHaveBeenCalledWith("zeek");
  });
});
