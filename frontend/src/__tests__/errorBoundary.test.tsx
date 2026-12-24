import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen } from "@testing-library/react";
import ErrorBoundary from "@/components/ErrorBoundary";

function Boom({ shouldThrow }: { shouldThrow: boolean }) {
  if (shouldThrow) {
    throw new Error("Simulated lens render fault");
  }
  return <div data-testid="healthy">Lens rendered cleanly</div>;
}

describe("ErrorBoundary offline isolation & recovery", () => {
  beforeEach(() => {
    vi.spyOn(console, "error").mockImplementation(() => {});
  });

  afterEach(() => {
    vi.restoreAllMocks();
  });

  it("catches child render errors, shows offline recovery controls, and resets via button or resetKeys", () => {
    const onReset = vi.fn();
    const { rerender } = render(
      <ErrorBoundary name="SemanticMap" resetKeys={["lens-a"]} onReset={onReset}>
        <Boom shouldThrow={true} />
      </ErrorBoundary>,
    );

    expect(screen.getByRole("alert")).toBeInTheDocument();
    expect(screen.getByText(/Simulated lens render fault/)).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Reset View" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Reload" })).toBeInTheDocument();
    expect(screen.getByRole("button", { name: "Copy Offline Diagnostics" })).toBeInTheDocument();

    // Auto-recover when resetKeys changes and child stops throwing
    rerender(
      <ErrorBoundary name="SemanticMap" resetKeys={["lens-b"]} onReset={onReset}>
        <Boom shouldThrow={false} />
      </ErrorBoundary>,
    );
    expect(screen.getByTestId("healthy")).toHaveTextContent("Lens rendered cleanly");

    // Re-trigger fault and click Reset View
    rerender(
      <ErrorBoundary name="SemanticMap" resetKeys={["lens-b"]} onReset={onReset}>
        <Boom shouldThrow={true} />
      </ErrorBoundary>,
    );
    expect(screen.getByRole("alert")).toBeInTheDocument();
    fireEvent.click(screen.getByRole("button", { name: "Reset View" }));
    expect(onReset).toHaveBeenCalledTimes(1);
  });
});
