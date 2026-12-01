import { beforeEach, describe, expect, it, vi } from "vitest";
import type { ReactNode } from "react";
import { render, screen, waitFor } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";

import type { PermissionFeature } from "@/types/permissions";

// ── Mocks ────────────────────────────────────────────────────────────────────

// Each tab is stubbed to a marker: this suite asserts *which tabs mount*, not
// what they render. Stubbing also keeps their data hooks out of the picture.
vi.mock("./UserTypesTab", () => ({
  UserTypesTab: () => <div data-testid="tab-body-user-types" />,
}));
vi.mock("./ResourceGroupsTab", () => ({
  ResourceGroupsTab: () => <div data-testid="tab-body-resource-groups" />,
}));
vi.mock("./AgentAccessTab", () => ({
  AgentAccessTab: () => <div data-testid="tab-body-agent-access" />,
}));
vi.mock("./UsersTab", () => ({
  UsersTab: () => <div data-testid="tab-body-users" />,
}));
vi.mock("./TeamsTab", () => ({
  TeamsTab: () => <div data-testid="tab-body-teams" />,
}));
vi.mock("./ApprovalQueueTab", () => ({
  ApprovalQueueTab: () => <div data-testid="tab-body-approval-queue" />,
}));
vi.mock("./HistoryTab", () => ({
  HistoryTab: () => <div data-testid="tab-body-history" />,
}));

import { PermissionsClient } from "./PermissionsClient";

// ── Helpers ──────────────────────────────────────────────────────────────────

const feature = (name: string): PermissionFeature => ({
  name,
  label: name,
  group: "admin",
  available_actions: ["view"],
});

function mockHeldFeatures(names: string[]) {
  vi.stubGlobal(
    "fetch",
    vi.fn(async () => ({
      ok: true,
      json: async () => names.map(feature),
    })),
  );
}

function wrapper({ children }: { children: ReactNode }) {
  const client = new QueryClient({
    defaultOptions: { queries: { retry: false, gcTime: 0 } },
  });
  return <QueryClientProvider client={client}>{children}</QueryClientProvider>;
}

/** Renders the shell and waits for the feature query to settle. */
async function renderShell(held: string[]) {
  mockHeldFeatures(held);
  render(<PermissionsClient />, { wrapper });
  // The shell renders nothing but the heading while features load; every
  // assertion below must wait, or "tab absent" passes vacuously on the
  // loading tick regardless of what the hide condition says.
  await waitFor(() =>
    expect(screen.queryByRole("tablist")).not.toBeNull(),
  );
}

// vi.clearAllMocks(), NOT per-mock mockReset() — under vitest 4.1.10 a per-mock
// reset makes a caught error fail the test, which silently breaks exactly these
// hide-by-default assertions.
beforeEach(() => vi.clearAllMocks());

// ── Per-tab hiding ───────────────────────────────────────────────────────────

describe("per-tab feature gating", () => {
  it("shows every tab when the user holds all three flags", async () => {
    await renderShell(["user_types", "resource_groups", "user_management"]);
    expect(screen.getByRole("tab", { name: "User Types" })).toBeTruthy();
    expect(screen.getByRole("tab", { name: "Resource Groups" })).toBeTruthy();
    expect(screen.getByRole("tab", { name: "Agent Access" })).toBeTruthy();
    expect(screen.getByRole("tab", { name: "Users" })).toBeTruthy();
    expect(screen.getByRole("tab", { name: "Teams" })).toBeTruthy();
  });

  it("hides User Types when 'user_types' is absent", async () => {
    await renderShell(["resource_groups", "user_management"]);
    expect(screen.queryByRole("tab", { name: "User Types" })).toBeNull();
    expect(screen.queryByTestId("tab-body-user-types")).toBeNull();
    // The other tabs are unaffected — this is per-tab, not all-or-nothing.
    expect(screen.getByRole("tab", { name: "Resource Groups" })).toBeTruthy();
  });

  it("hides Resource Groups AND Agent Access when 'resource_groups' is absent", async () => {
    // Both map to the same backend guard (_require_resource_group_access), so
    // they must hide together — Agent Access surviving would offer a tab whose
    // every request 403s.
    await renderShell(["user_types", "user_management"]);
    expect(screen.queryByRole("tab", { name: "Resource Groups" })).toBeNull();
    expect(screen.queryByRole("tab", { name: "Agent Access" })).toBeNull();
    expect(screen.queryByTestId("tab-body-resource-groups")).toBeNull();
    expect(screen.queryByTestId("tab-body-agent-access")).toBeNull();
  });

  it("hides Users when 'user_management' is absent", async () => {
    await renderShell(["user_types", "resource_groups"]);
    expect(screen.queryByRole("tab", { name: "Users" })).toBeNull();
    expect(screen.queryByTestId("tab-body-users")).toBeNull();
  });

  it("hides Teams when 'user_management' is absent", async () => {
    // Teams shares the Users flag — every write in src/operations/team.py is
    // feature="user_management", so a separate flag here would drift from
    // what the shared /api/ops/team/* operations actually enforce.
    await renderShell(["user_types", "resource_groups"]);
    expect(screen.queryByRole("tab", { name: "Teams" })).toBeNull();
    expect(screen.queryByTestId("tab-body-teams")).toBeNull();
  });

  it("hides a tab whose feature is present but not held with 'view'", async () => {
    vi.stubGlobal(
      "fetch",
      vi.fn(async () => ({
        ok: true,
        json: async () => [
          { name: "user_types", label: "u", group: "admin", available_actions: [] },
          feature("resource_groups"),
        ],
      })),
    );
    render(<PermissionsClient />, { wrapper });
    await waitFor(() => expect(screen.queryByRole("tablist")).not.toBeNull());
    expect(screen.queryByRole("tab", { name: "User Types" })).toBeNull();
  });

  it("shows no tabs at all when the feature lookup fails", async () => {
    // Fail closed: an unreachable permission service must not reveal tabs.
    vi.stubGlobal("fetch", vi.fn(async () => ({ ok: false, json: async () => ({}) })));
    render(<PermissionsClient />, { wrapper });
    await waitFor(() => expect(screen.queryByRole("tablist")).not.toBeNull());
    expect(screen.queryAllByRole("tab")).toHaveLength(0);
  });
});

// ── The removed admin-id concept ─────────────────────────────────────────────

describe("admin identity", () => {
  it("never touches localStorage for an admin id", async () => {
    const getItem = vi.spyOn(Storage.prototype, "getItem");
    await renderShell(["user_types"]);
    expect(getItem).not.toHaveBeenCalled();
  });
});
