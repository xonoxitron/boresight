import { afterEach, beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { useRef, useState } from "react";
import { MemoryRouter, Route, Routes } from "react-router-dom";
import { useFocusTrap } from "@/lib/useFocusTrap";
import { SystemProvider, useSystemHealth } from "@/lib/SystemContext";
import { clearApiToken, getGraph, invalidateClientCache } from "@/lib/api";

function ModalWithInlineOnEscape({ onClose }: { onClose: () => void }) {
  const boxRef = useRef<HTMLDivElement>(null);
  useFocusTrap(boxRef, true, onClose);
  return (
    <div role="dialog" aria-modal="true" ref={boxRef} tabIndex={-1}>
      <button type="button" onClick={onClose}>
        Close
      </button>
      <input data-autofocus="" aria-label="Modal search input" />
    </div>
  );
}

function FocusRestoreHarness() {
  const [open, setOpen] = useState(false);
  const [ticks, setTicks] = useState(0);
  return (
    <div>
      <input
        aria-label="Search reports"
        onKeyDown={(e) => {
          if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === "k") {
            e.preventDefault();
            setOpen(true);
          }
        }}
      />
      <button type="button" onClick={() => setTicks((t) => t + 1)}>
        Bump ({ticks})
      </button>
      {open && <ModalWithInlineOnEscape onClose={() => setOpen(false)} />}
    </div>
  );
}

function ProtectedRouteMock() {
  const { authVersion } = useSystemHealth();
  const [status, setStatus] = useState("loading");
  const [count, setCount] = useState(0);

  // Trigger a protected fetch on mount (simulating AtlasPage mounting under authVersion key)
  if (status === "loading" && count === 0) {
    setCount(1);
    getGraph()
      .then((g) => setStatus(`ready:${g.total}`))
      .catch(() => setStatus("error:401"));
  }

  return <div data-testid="route-state">{`${status}|v${authVersion}`}</div>;
}

function AuthAppHarness() {
  const { authVersion } = useSystemHealth();
  return (
    <div key={authVersion}>
      <Routes>
        <Route path="/" element={<ProtectedRouteMock />} />
      </Routes>
    </div>
  );
}

describe("Wave 2 Playwright QA regression tests", () => {
  const fetchMock = vi.fn<typeof fetch>();

  beforeEach(() => {
    clearApiToken();
    invalidateClientCache();
    fetchMock.mockReset();
  });

  afterEach(() => {
    vi.unstubAllGlobals();
    clearApiToken();
  });

  it("restores trigger focus on Escape even after parent re-renders with inline onClose", () => {
    render(<FocusRestoreHarness />);
    const trigger = screen.getByLabelText("Search reports");
    trigger.focus();
    expect(document.activeElement).toBe(trigger);

    // Open modal via Ctrl+K
    fireEvent.keyDown(trigger, { key: "k", ctrlKey: true });
    const modalInput = screen.getByLabelText("Modal search input");
    expect(document.activeElement).toBe(modalInput);

    // Force parent re-render (creates fresh inline onClose closure, like Sheet.openFind() resolving getGraph)
    fireEvent.click(screen.getByRole("button", { name: /Bump/ }));
    // Move focus back into modal input and press Escape
    modalInput.focus();
    fireEvent.keyDown(document, { key: "Escape" });

    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
    expect(document.activeElement).toBe(trigger);
  });

  it("remounts & re-hydrates protected routes cleanly after TokenModal unlock", async () => {
    vi.stubGlobal("fetch", fetchMock);
    fetchMock.mockImplementation(async (input, init) => {
      const url = typeof input === "string" ? input : input.toString();
      const auth = new Headers(init?.headers).get("Authorization");
      if (auth !== "Bearer test-secret-token") {
        return new Response(JSON.stringify({ detail: "Invalid bearer token" }), {
          status: 401,
          headers: { "Content-Type": "application/json" },
        });
      }
      if (url.includes("/api/v1/system/health")) {
        return new Response(JSON.stringify({ status: "ok", version: "0.3.0" }), {
          status: 200,
          headers: { "Content-Type": "application/json" },
        });
      }
      return new Response(
        JSON.stringify({ total: 42, classes: [], links: [], topPrograms: [] }),
        { status: 200, headers: { "Content-Type": "application/json" } },
      );
    });

    render(
      <SystemProvider>
        <MemoryRouter initialEntries={["/"]}>
          <AuthAppHarness />
        </MemoryRouter>
      </SystemProvider>,
    );

    // 401 triggers TokenModal and route hits error:401
    const tokenInput = await screen.findByLabelText("Bearer Token");
    await waitFor(() => {
      expect(screen.getByTestId("route-state")).toHaveTextContent("error:401|v0");
    });

    // Enter token and unlock -> authVersion bumps, route remounts and loads 200 OK
    fireEvent.change(tokenInput, { target: { value: "test-secret-token" } });
    fireEvent.click(screen.getByRole("button", { name: "Unlock Local Session" }));

    await waitFor(() => {
      expect(screen.getByTestId("route-state")).toHaveTextContent("ready:42|v1");
    });
    expect(screen.queryByRole("dialog")).not.toBeInTheDocument();
  });
});
