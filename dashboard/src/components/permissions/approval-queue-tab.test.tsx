import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

import type { GrantNode } from "@/types/permissions";
import { ApprovalQueueTab } from "./ApprovalQueueTab";

type Route = {
  match: string;
  method?: string;
  status?: number;
  body: unknown;
};

function mockFetch(routes: Route[]) {
  const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input.toString();
    const method = (init?.method ?? "GET").toUpperCase();
    const route = routes.find(
      (r) => url.includes(r.match) && (!r.method || r.method === method),
    );
    const status = route?.status ?? 200;
    return {
      ok: status >= 200 && status < 300,
      status,
      json: async () => (route ? route.body : {}),
    };
  });
  vi.stubGlobal("fetch", fn);
  return fn;
}

function wrap(ui: React.ReactElement) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false, gcTime: 0 } },
  });
  return render(<QueryClientProvider client={client}>{ui}</QueryClientProvider>);
}

function makeGrant(overrides: Partial<GrantNode>): GrantNode {
  return {
    grant_id: "g-1",
    iri: "urn:grant:g-1",
    subject: "agent:billing",
    action: "write",
    resource: "table:billing.invoices",
    status: "proposed",
    effective_from: null,
    effective_until: null,
    proposed_by: "scanner:ci",
    proposed_at: "2026-12-01T10:00:00Z",
    approved_by: null,
    approved_at: null,
    revoked_by: null,
    revoked_at: null,
    rejected_by: null,
    rejected_at: null,
    rejection_reason: null,
    supersedes: null,
    superseded_by: null,
    risk_level: "high",
    evidence: "src/billing/sync.py:42",
    reasoning: "Writes invoice reconciliation rows",
    sensitivity: "financial",
    ...overrides,
  };
}

const SAMPLE_PROPOSALS: GrantNode[] = [
  makeGrant({
    grant_id: "g-low",
    subject: "agent:reporting",
    action: "read",
    resource: "api:metrics/summary",
    risk_level: "low",
    evidence: "src/reporting/job.py:12",
    reasoning: "Reads daily metrics summary",
    sensitivity: null,
  }),
  makeGrant({
    grant_id: "g-med",
    subject: "agent:billing",
    action: "read",
    resource: "table:billing.invoices",
    risk_level: "medium",
    evidence: "src/billing/read.py:18",
    reasoning: "Reads invoice records",
  }),
  makeGrant({
    grant_id: "g-crit",
    subject: "agent:billing",
    action: "admin",
    resource: "secret:stripe_live_key",
    risk_level: "critical",
    evidence: "src/billing/stripe.py:88",
    reasoning: "Rotates Stripe API credentials",
  }),
];

beforeEach(() => vi.clearAllMocks());

describe("ApprovalQueueTab", () => {
  it("renders proposals grouped by agent, sorted highest risk first, with badges, evidence, and reasoning", async () => {
    const fetchMock = mockFetch([
      { match: "/api/permissions/grants?status=proposed", method: "GET", body: SAMPLE_PROPOSALS },
    ]);

    wrap(<ApprovalQueueTab />);

    await waitFor(() => expect(screen.getByText("agent:billing")).toBeInTheDocument());
    expect(fetchMock).toHaveBeenCalledWith(
      expect.stringContaining("/api/permissions/grants?status=proposed"),
      expect.anything(),
    );

    // Agent groups are ordered by highest risk: agent:billing (critical) before agent:reporting (low)
    const sections = screen.getAllByRole("region");
    expect(sections).toHaveLength(2);
    expect(sections[0]).toHaveAttribute("aria-label", "Proposals for agent:billing");
    expect(sections[1]).toHaveAttribute("aria-label", "Proposals for agent:reporting");

    // Within agent:billing, critical proposal appears before medium proposal
    const billingCards = within(sections[0]).getAllByTestId(/^proposal-/);
    expect(billingCards.map((el) => el.getAttribute("data-testid"))).toEqual([
      "proposal-g-crit",
      "proposal-g-med",
    ]);

    // Verify category badge, resource key, action badge, risk badge, evidence, reasoning
    const critCard = billingCards[0];
    expect(within(critCard).getByText("Critical")).toBeInTheDocument();
    expect(within(critCard).getByText("secret")).toBeInTheDocument();
    expect(within(critCard).getByText("stripe_live_key")).toBeInTheDocument();
    expect(within(critCard).getByText("admin")).toBeInTheDocument();
    expect(within(critCard).getByText("src/billing/stripe.py:88")).toBeInTheDocument();
    expect(within(critCard).getByText("Rotates Stripe API credentials")).toBeInTheDocument();

    // Risk filter narrows displayed proposals
    const filterGroup = screen.getByRole("group", { name: "Filter by risk level" });
    fireEvent.click(within(filterGroup).getByRole("button", { name: "Low" }));
    expect(screen.queryByText("agent:billing")).not.toBeInTheDocument();
    expect(screen.getByText("agent:reporting")).toBeInTheDocument();
  });

  it("shows empty state when there are no pending proposals", async () => {
    mockFetch([{ match: "/api/permissions/grants?status=proposed", method: "GET", body: [] }]);

    wrap(<ApprovalQueueTab />);

    await waitFor(() =>
      expect(screen.getByText("No pending grant proposals")).toBeInTheDocument(),
    );
  });

  it("approves a grant indefinitely via POST /api/permissions/grants/{id}/approve", async () => {
    const grant = makeGrant({ grant_id: "g-approve-1" });
    const fetchMock = mockFetch([
      { match: "/api/permissions/grants?status=proposed", method: "GET", body: [grant] },
      {
        match: "/api/permissions/grants/g-approve-1/approve",
        method: "POST",
        body: { ...grant, status: "approved" },
      },
    ]);

    wrap(<ApprovalQueueTab />);
    await waitFor(() => expect(screen.getByTestId("proposal-g-approve-1")).toBeInTheDocument());

    fireEvent.click(screen.getByRole("button", { name: "Approve" }));
    fireEvent.click(await screen.findByRole("button", { name: "Confirm approve" }));

    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        expect.stringContaining("/api/permissions/grants/g-approve-1/approve"),
        expect.objectContaining({ method: "POST" }),
      ),
    );
    const call = fetchMock.mock.calls.find((c) =>
      String(c[0]).includes("/api/permissions/grants/g-approve-1/approve"),
    );
    expect(JSON.parse((call![1] as RequestInit).body as string)).toEqual({});
  });

  it("approves a grant with a TTL preset (1h -> ttl_seconds: 3600)", async () => {
    const grant = makeGrant({ grant_id: "g-ttl-1" });
    const fetchMock = mockFetch([
      { match: "/api/permissions/grants?status=proposed", method: "GET", body: [grant] },
      {
        match: "/api/permissions/grants/g-ttl-1/approve",
        method: "POST",
        body: { ...grant, status: "approved" },
      },
    ]);

    wrap(<ApprovalQueueTab />);
    await waitFor(() => expect(screen.getByTestId("proposal-g-ttl-1")).toBeInTheDocument());

    fireEvent.click(screen.getByRole("button", { name: "Approve" }));
    fireEvent.click(await screen.findByRole("button", { name: "1h" }));
    fireEvent.click(screen.getByRole("button", { name: "Confirm approve" }));

    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        expect.stringContaining("/api/permissions/grants/g-ttl-1/approve"),
        expect.objectContaining({ method: "POST" }),
      ),
    );
    const call = fetchMock.mock.calls.find((c) =>
      String(c[0]).includes("/api/permissions/grants/g-ttl-1/approve"),
    );
    expect(JSON.parse((call![1] as RequestInit).body as string)).toEqual({
      ttl_seconds: 3600,
    });
  });

  it("approves a grant with a custom end-date ISO timestamp", async () => {
    const grant = makeGrant({ grant_id: "g-custom-1" });
    const fetchMock = mockFetch([
      { match: "/api/permissions/grants?status=proposed", method: "GET", body: [grant] },
      {
        match: "/api/permissions/grants/g-custom-1/approve",
        method: "POST",
        body: { ...grant, status: "approved" },
      },
    ]);

    wrap(<ApprovalQueueTab />);
    await waitFor(() => expect(screen.getByTestId("proposal-g-custom-1")).toBeInTheDocument());

    fireEvent.click(screen.getByRole("button", { name: "Approve" }));
    fireEvent.click(await screen.findByRole("button", { name: "Custom" }));
    const customInput = await screen.findByLabelText("Expires at");
    fireEvent.change(customInput, { target: { value: "2026-12-31T23:59" } });
    fireEvent.click(screen.getByRole("button", { name: "Confirm approve" }));

    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        expect.stringContaining("/api/permissions/grants/g-custom-1/approve"),
        expect.objectContaining({ method: "POST" }),
      ),
    );
    const call = fetchMock.mock.calls.find((c) =>
      String(c[0]).includes("/api/permissions/grants/g-custom-1/approve"),
    );
    const payload = JSON.parse((call![1] as RequestInit).body as string);
    expect(payload.effective_until).toBe(new Date("2026-12-31T23:59").toISOString());
    expect(payload.ttl_seconds).toBeUndefined();
  });

  it("edits and approves a narrowed grant via POST /api/permissions/grants/{id}/edit-approve", async () => {
    const grant = makeGrant({
      grant_id: "g-edit-1",
      action: "write",
      resource: "table:billing.*",
    });
    const fetchMock = mockFetch([
      { match: "/api/permissions/grants?status=proposed", method: "GET", body: [grant] },
      {
        match: "/api/permissions/grants/g-edit-1/edit-approve",
        method: "POST",
        body: { ...grant, action: "read", resource: "table:billing.invoices", status: "approved" },
      },
    ]);

    wrap(<ApprovalQueueTab />);
    await waitFor(() => expect(screen.getByTestId("proposal-g-edit-1")).toBeInTheDocument());

    fireEvent.click(screen.getByRole("button", { name: "Edit & Approve" }));
    fireEvent.change(await screen.findByLabelText("Action"), { target: { value: "read" } });
    fireEvent.change(screen.getByLabelText("Resource"), {
      target: { value: "table:billing.invoices" },
    });
    fireEvent.change(screen.getByLabelText("Reasoning (optional)"), {
      target: { value: "Narrowed to read-only invoices" },
    });
    fireEvent.click(screen.getByRole("button", { name: "24h" }));
    fireEvent.click(screen.getByRole("button", { name: "Save & Approve" }));

    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        expect.stringContaining("/api/permissions/grants/g-edit-1/edit-approve"),
        expect.objectContaining({ method: "POST" }),
      ),
    );
    const call = fetchMock.mock.calls.find((c) =>
      String(c[0]).includes("/api/permissions/grants/g-edit-1/edit-approve"),
    );
    expect(JSON.parse((call![1] as RequestInit).body as string)).toEqual({
      action: "read",
      resource: "table:billing.invoices",
      ttl_seconds: 86400,
      reasoning: "Narrowed to read-only invoices",
    });
  });

  it("rejects a grant with reason via POST /api/permissions/grants/{id}/reject", async () => {
    const grant = makeGrant({ grant_id: "g-reject-1" });
    const fetchMock = mockFetch([
      { match: "/api/permissions/grants?status=proposed", method: "GET", body: [grant] },
      {
        match: "/api/permissions/grants/g-reject-1/reject",
        method: "POST",
        body: { ...grant, status: "rejected", rejection_reason: "Over-privileged" },
      },
    ]);

    wrap(<ApprovalQueueTab />);
    await waitFor(() => expect(screen.getByTestId("proposal-g-reject-1")).toBeInTheDocument());

    fireEvent.click(screen.getByRole("button", { name: "Reject" }));
    fireEvent.change(await screen.findByLabelText("Rejection reason"), {
      target: { value: "Over-privileged" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Confirm reject" }));

    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        expect.stringContaining("/api/permissions/grants/g-reject-1/reject"),
        expect.objectContaining({ method: "POST" }),
      ),
    );
    const call = fetchMock.mock.calls.find((c) =>
      String(c[0]).includes("/api/permissions/grants/g-reject-1/reject"),
    );
    expect(JSON.parse((call![1] as RequestInit).body as string)).toEqual({
      reason: "Over-privileged",
    });
  });

  it("surfaces 422 invariant violation detail on edit-approve failure", async () => {
    const grant = makeGrant({ grant_id: "g-422" });
    mockFetch([
      { match: "/api/permissions/grants?status=proposed", method: "GET", body: [grant] },
      {
        match: "/api/permissions/grants/g-422/edit-approve",
        method: "POST",
        status: 422,
        body: { detail: "Cannot widen action from read to admin" },
      },
    ]);

    wrap(<ApprovalQueueTab />);
    await waitFor(() => expect(screen.getByTestId("proposal-g-422")).toBeInTheDocument());

    fireEvent.click(screen.getByRole("button", { name: "Edit & Approve" }));
    fireEvent.change(await screen.findByLabelText("Action"), { target: { value: "admin" } });
    fireEvent.click(screen.getByRole("button", { name: "Save & Approve" }));

    const alerts = await screen.findAllByRole("alert");
    expect(
      alerts.some((el) => el.textContent?.includes("Cannot widen action from read to admin")),
    ).toBe(true);
  });
});
