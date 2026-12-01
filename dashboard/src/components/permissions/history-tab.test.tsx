import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

import type { GrantNode, SimulateAccessResponse } from "@/types/permissions";
import { HistoryTab } from "./HistoryTab";

type Route = { match: string; method?: string; body: unknown };

function mockFetch(routes: Route[]) {
  const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input.toString();
    const method = (init?.method ?? "GET").toUpperCase();
    // Match more specific routes first (routes are checked in order).
    const route = routes.find(
      (r) => url.includes(r.match) && (!r.method || r.method === method),
    );
    return {
      ok: true,
      json: async () => (route ? route.body : []),
    };
  });
  vi.stubGlobal("fetch", fn);
  return fn;
}

function wrap(ui: React.ReactElement) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false, gcTime: 0 } },
  });
  return render(
    <QueryClientProvider client={client}>{ui}</QueryClientProvider>,
  );
}

const APPROVED_GRANT: GrantNode = {
  grant_id: "grant-002",
  iri: "urn:agent-rac:grant:grant-002",
  subject: "agent:billing",
  action: "read",
  resource: "dataset:invoices",
  status: "approved",
  effective_from: "2026-06-01T00:00:00Z",
  effective_until: null,
  proposed_by: "agent:billing",
  proposed_at: "2026-05-31T23:00:00Z",
  approved_by: "admin:alice",
  approved_at: "2026-06-01T00:00:00Z",
  revoked_by: null,
  revoked_at: null,
  rejected_by: null,
  rejected_at: null,
  rejection_reason: null,
  supersedes: "grant-001",
  superseded_by: null,
  risk_level: "medium",
  evidence: "ticket-123",
  reasoning: "Narrowed from write to read",
  sensitivity: "internal",
};

const REVOKED_GRANT: GrantNode = {
  grant_id: "grant-001",
  iri: "urn:agent-rac:grant:grant-001",
  subject: "agent:billing",
  action: "write",
  resource: "dataset:invoices",
  status: "revoked",
  effective_from: "2026-05-01T00:00:00Z",
  effective_until: "2026-06-01T00:00:00Z",
  proposed_by: "agent:billing",
  proposed_at: "2026-04-30T12:00:00Z",
  approved_by: "admin:bob",
  approved_at: "2026-05-01T00:00:00Z",
  revoked_by: "admin:carol",
  revoked_at: "2026-06-01T00:00:00Z",
  rejected_by: null,
  rejected_at: null,
  rejection_reason: null,
  supersedes: null,
  superseded_by: "grant-002",
  risk_level: "high",
  evidence: null,
  reasoning: "Initial broad grant",
  sensitivity: "confidential",
};

beforeEach(() => vi.clearAllMocks());

describe("HistoryTab", () => {
  it("renders temporal ledger rows with effective window, status, approver, and revoker", async () => {
    mockFetch([
      {
        match: "/api/permissions/grants",
        method: "GET",
        body: [APPROVED_GRANT, REVOKED_GRANT],
      },
    ]);

    wrap(<HistoryTab />);

    await waitFor(() =>
      expect(screen.getAllByText("agent:billing").length).toBe(2),
    );

    expect(screen.getAllByText("2026-06-01T00:00:00Z")).toHaveLength(2);
    expect(screen.getByText("Indefinite")).toBeInTheDocument();
    expect(screen.getByText("2026-05-01T00:00:00Z")).toBeInTheDocument();
    expect(screen.getByText("approved")).toBeInTheDocument();
    expect(screen.getByText("revoked")).toBeInTheDocument();
    expect(screen.getByText("admin:alice")).toBeInTheDocument();
    expect(screen.getByText("admin:bob")).toBeInTheDocument();
    expect(screen.getByText("admin:carol")).toBeInTheDocument();

    // Only the approved grant should have a Revoke button.
    expect(screen.getAllByRole("button", { name: "Revoke" })).toHaveLength(1);
  });

  it("filters grants by status, subject, and as_of timestamp", async () => {
    const fetchMock = mockFetch([
      {
        match: "/api/permissions/grants",
        method: "GET",
        body: [APPROVED_GRANT],
      },
    ]);

    wrap(<HistoryTab />);
    await waitFor(() =>
      expect(screen.getByText("admin:alice")).toBeInTheDocument(),
    );

    fireEvent.change(screen.getByLabelText("Status"), {
      target: { value: "approved" },
    });
    fireEvent.change(screen.getByLabelText("Subject"), {
      target: { value: "agent:billing" },
    });
    fireEvent.change(screen.getByLabelText("As of (Time-Travel ISO-8601)"), {
      target: { value: "2026-06-15T12:00:00Z" },
    });

    await waitFor(() => {
      const matchingCall = fetchMock.mock.calls.find(([url]) => {
        const s = String(url);
        return (
          s.includes("status=approved") &&
          s.includes("subject=agent%3Abilling") &&
          s.includes("as_of=2026-06-15T12%3A00%3A00Z")
        );
      });
      expect(matchingCall).toBeDefined();
    });
  });

  it("expands a grant supersedes chain via GET /api/permissions/grants/{id}/history", async () => {
    const fetchMock = mockFetch([
      {
        match: "/api/permissions/grants/grant-002/history",
        method: "GET",
        body: [REVOKED_GRANT, APPROVED_GRANT],
      },
      {
        match: "/api/permissions/grants",
        method: "GET",
        body: [APPROVED_GRANT],
      },
    ]);

    wrap(<HistoryTab />);
    await waitFor(() =>
      expect(screen.getByText("admin:alice")).toBeInTheDocument(),
    );

    fireEvent.click(
      screen.getByRole("button", { name: "View chain for grant-002" }),
    );

    await waitFor(() =>
      expect(
        screen.getByText("Supersedes Lineage (Oldest → Newest)"),
      ).toBeInTheDocument(),
    );

    expect(fetchMock).toHaveBeenCalledWith(
      expect.stringContaining("/api/permissions/grants/grant-002/history"),
      expect.anything(),
    );

    // Ordered oldest (#1 grant-001) -> newest (#2 grant-002)
    await waitFor(() =>
      expect(screen.getByText("grant-001")).toBeInTheDocument(),
    );
    expect(screen.getByText("grant-002")).toBeInTheDocument();
    expect(screen.getByText("#1")).toBeInTheDocument();
    expect(screen.getByText("#2")).toBeInTheDocument();
    expect(screen.getByText("admin:bob")).toBeInTheDocument();
    const listItems = screen.getAllByRole("listitem");
    expect(listItems).toHaveLength(2);
    expect(listItems[0]).toHaveTextContent("grant-001");
    expect(listItems[0]).toHaveTextContent("write");
    expect(listItems[1]).toHaveTextContent("grant-002");
    expect(listItems[1]).toHaveTextContent("read");
    expect(screen.getByText("Selected")).toBeInTheDocument();
  });

  it("revokes an active approved grant via POST /api/permissions/grants/{id}/revoke", async () => {
    const fetchMock = mockFetch([
      {
        match: "/api/permissions/grants/grant-002/revoke",
        method: "POST",
        body: { ...APPROVED_GRANT, status: "revoked", revoked_by: "admin:me" },
      },
      {
        match: "/api/permissions/grants",
        method: "GET",
        body: [APPROVED_GRANT],
      },
    ]);

    wrap(<HistoryTab />);
    await waitFor(() =>
      expect(screen.getByText("admin:alice")).toBeInTheDocument(),
    );

    fireEvent.click(screen.getByRole("button", { name: "Revoke" }));
    fireEvent.change(await screen.findByLabelText("Reason (optional)"), {
      target: { value: "Incident containment" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Confirm revoke" }));

    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        expect.stringContaining("/api/permissions/grants/grant-002/revoke"),
        expect.objectContaining({ method: "POST" }),
      ),
    );
    const call = fetchMock.mock.calls.find((c) =>
      String(c[0]).includes("/api/permissions/grants/grant-002/revoke"),
    );
    expect(JSON.parse((call![1] as RequestInit).body as string)).toEqual({
      reason: "Incident containment",
    });
  });

  it("runs the Point-in-Time Simulator and renders an ALLOWED result with matching grants", async () => {
    const allowedResponse: SimulateAccessResponse = {
      allowed: true,
      agent: "agent:billing",
      action: "read",
      resource: "dataset:invoices",
      on_behalf_of: "user:alice",
      at: "2026-06-15T12:00:00Z",
      matching_grants: [APPROVED_GRANT],
    };

    const fetchMock = mockFetch([
      {
        match: "/api/permissions/simulate",
        method: "POST",
        body: allowedResponse,
      },
      {
        match: "/api/permissions/grants",
        method: "GET",
        body: [],
      },
    ]);

    wrap(<HistoryTab />);
    await waitFor(() =>
      expect(
        screen.getByText("No grants match the current filters."),
      ).toBeInTheDocument(),
    );

    fireEvent.change(screen.getByLabelText("Agent"), {
      target: { value: "agent:billing" },
    });
    fireEvent.change(screen.getByLabelText("Action"), {
      target: { value: "read" },
    });
    fireEvent.change(screen.getByLabelText("Resource"), {
      target: { value: "dataset:invoices" },
    });
    fireEvent.change(screen.getByLabelText("On Behalf Of (optional)"), {
      target: { value: "user:alice" },
    });
    fireEvent.change(screen.getByLabelText("Timestamp (optional)"), {
      target: { value: "2026-06-15T12:00:00Z" },
    });

    fireEvent.click(screen.getByRole("button", { name: "Run Simulation" }));

    await waitFor(() =>
      expect(screen.getByText("ALLOWED")).toBeInTheDocument(),
    );
    expect(screen.getByText("2026-06-15T12:00:00Z")).toBeInTheDocument();
    expect(screen.getByText("grant-002")).toBeInTheDocument();
    expect(screen.getByText("Matching Grants (1)")).toBeInTheDocument();

    const call = fetchMock.mock.calls.find((c) =>
      String(c[0]).includes("/api/permissions/simulate"),
    );
    expect(call).toBeDefined();
    expect(JSON.parse((call![1] as RequestInit).body as string)).toEqual({
      agent: "agent:billing",
      action: "read",
      resource: "dataset:invoices",
      on_behalf_of: "user:alice",
      at: "2026-06-15T12:00:00Z",
    });
  });

  it("runs the Point-in-Time Simulator and renders a DENIED result when no grants match", async () => {
    const deniedResponse: SimulateAccessResponse = {
      allowed: false,
      agent: "agent:billing",
      action: "delete",
      resource: "dataset:invoices",
      on_behalf_of: null,
      at: "2026-06-15T12:00:00Z",
      matching_grants: [],
    };

    mockFetch([
      {
        match: "/api/permissions/simulate",
        method: "POST",
        body: deniedResponse,
      },
      {
        match: "/api/permissions/grants",
        method: "GET",
        body: [],
      },
    ]);

    wrap(<HistoryTab />);
    await waitFor(() =>
      expect(
        screen.getByText("No grants match the current filters."),
      ).toBeInTheDocument(),
    );

    fireEvent.change(screen.getByLabelText("Agent"), {
      target: { value: "agent:billing" },
    });
    fireEvent.change(screen.getByLabelText("Action"), {
      target: { value: "delete" },
    });
    fireEvent.change(screen.getByLabelText("Resource"), {
      target: { value: "dataset:invoices" },
    });

    fireEvent.click(screen.getByRole("button", { name: "Run Simulation" }));

    await waitFor(() =>
      expect(screen.getByText("DENIED")).toBeInTheDocument(),
    );
    expect(screen.getByText("Matching Grants (0)")).toBeInTheDocument();
    expect(
      screen.getByText("No matching active grants at this timestamp."),
    ).toBeInTheDocument();
  });
});
