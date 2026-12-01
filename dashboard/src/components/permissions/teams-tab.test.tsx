import type { ReactNode } from "react";
import { beforeEach, describe, expect, it, vi } from "vitest";
import { fireEvent, render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

import { TeamsTab } from "./TeamsTab";

// ── Fetch mock — routed by URL substring + method, not one blanket response.
// A single `mockResolvedValue` would hand `/api/ops/team/list`'s shape to
// `/api/users` too (both hooks share one global `fetch`), so create/delete
// assertions need each endpoint to answer with its own contract shape.
type Route = { match: string; method?: string; body: unknown };

function mockFetch(routes: Route[]) {
  const fn = vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = typeof input === "string" ? input : input.toString();
    const method = (init?.method ?? "GET").toUpperCase();
    const route = routes.find(
      (r) => url.includes(r.match) && (!r.method || r.method === method),
    );
    return {
      ok: true,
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

const TEAMS_LIST = { teams: [{ team_id: "research", name: "Research", member_count: 2 }] };

beforeEach(() => vi.clearAllMocks());

describe("TeamsTab", () => {
  it("lists teams from the shared operation endpoint", async () => {
    const fetchMock = mockFetch([
      { match: "/api/ops/team/list", method: "GET", body: TEAMS_LIST },
      { match: "/api/users", body: [] },
    ]);

    wrap(<TeamsTab />);

    await waitFor(() => expect(screen.getByText("Research")).toBeInTheDocument());
    expect(fetchMock).toHaveBeenCalledWith(
      expect.stringContaining("/api/ops/team/list"),
      expect.anything(),
    );
  });

  it("states that a team id is permanent while the display name can change", async () => {
    mockFetch([
      { match: "/api/ops/team/list", method: "GET", body: { teams: [] } },
      { match: "/api/users", body: [] },
    ]);

    wrap(<TeamsTab />);

    await waitFor(() => expect(screen.getByText("No teams yet.")).toBeInTheDocument());
    expect(
      screen.getByText(/A team id is permanent.*every access record points at it/),
    ).toBeInTheDocument();
    expect(screen.getByText(/rename the display name at any time/)).toBeInTheDocument();
  });

  it("creates a team through the shared team.create operation", async () => {
    const fetchMock = mockFetch([
      { match: "/api/ops/team/list", method: "GET", body: { teams: [] } },
      { match: "/api/users", body: [] },
      {
        match: "/api/ops/team/create",
        method: "POST",
        body: { team_id: "research", name: "Research", created: true },
      },
    ]);

    wrap(<TeamsTab />);
    await waitFor(() => expect(screen.getByText("No teams yet.")).toBeInTheDocument());

    fireEvent.click(screen.getByRole("button", { name: "New team" }));
    fireEvent.change(screen.getByLabelText("Team id"), { target: { value: "research" } });
    fireEvent.change(screen.getByLabelText("Display name"), {
      target: { value: "Research" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create" }));

    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        expect.stringContaining("/api/ops/team/create"),
        expect.objectContaining({ method: "POST" }),
      ),
    );
    const call = fetchMock.mock.calls.find((c) => String(c[0]).includes("/api/ops/team/create"));
    expect(call).toBeDefined();
    const init = call![1] as RequestInit;
    expect(JSON.parse(init.body as string)).toEqual({
      team_id: "research",
      name: "Research",
    });
  });

  it("refuses a reserved team id client-side, without calling create", async () => {
    const fetchMock = mockFetch([
      { match: "/api/ops/team/list", method: "GET", body: { teams: [] } },
      { match: "/api/users", body: [] },
    ]);

    wrap(<TeamsTab />);
    await waitFor(() => expect(screen.getByText("No teams yet.")).toBeInTheDocument());

    fireEvent.click(screen.getByRole("button", { name: "New team" }));
    fireEvent.change(screen.getByLabelText("Team id"), { target: { value: "admins" } });
    fireEvent.change(screen.getByLabelText("Display name"), {
      target: { value: "Administrators" },
    });
    fireEvent.click(screen.getByRole("button", { name: "Create" }));

    expect(await screen.findByText(/"admins" is reserved/)).toBeInTheDocument();
    expect(fetchMock).not.toHaveBeenCalledWith(
      expect.stringContaining("/api/ops/team/create"),
      expect.anything(),
    );
  });

  it("gates team deletion on typing the exact team id", async () => {
    const fetchMock = mockFetch([
      { match: "/api/ops/team/list", method: "GET", body: TEAMS_LIST },
      { match: "/api/users", body: [] },
      {
        match: "/api/ops/team/delete",
        method: "POST",
        body: { team_id: "research", counts: {} },
      },
    ]);

    wrap(<TeamsTab />);
    await waitFor(() => expect(screen.getByText("Research")).toBeInTheDocument());

    fireEvent.click(screen.getByRole("button", { name: "Delete" }));
    const confirmInput = await screen.findByPlaceholderText("research");
    const deleteButton = screen.getByRole("button", { name: "Delete team and all its data" });
    expect(deleteButton).toBeDisabled();

    fireEvent.change(confirmInput, { target: { value: "wrong" } });
    expect(deleteButton).toBeDisabled();

    fireEvent.change(confirmInput, { target: { value: "research" } });
    expect(deleteButton).not.toBeDisabled();

    fireEvent.click(deleteButton);
    await waitFor(() =>
      expect(fetchMock).toHaveBeenCalledWith(
        expect.stringContaining("/api/ops/team/delete"),
        expect.objectContaining({ method: "POST" }),
      ),
    );
  });
});
