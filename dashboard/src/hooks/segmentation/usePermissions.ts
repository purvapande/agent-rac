"use client";

import { useMutation, useQuery, useQueryClient } from "@tanstack/react-query";

import { staticRef, userPrefs } from "@/lib/query/freshness";
import type {
  AgentGroupPermission,
  PermissionGraphRow,
  RegisteredUser,
  ResourceGroup,
  UserType,
} from "@/lib/segmentation/types";
import type {
  GrantNode,
  GrantsFilter,
  PermissionFeature,
  RiskLevel,
  SimulateAccessRequest,
  SimulateAccessResponse,
} from "@/types/permissions";

/**
 * Permission-admin data layer, rewritten against the same-origin BFF routes
 * under `/api/permissions/**` (D-107: no browser-side backend calls, no API
 * key in the browser).
 *
 * The `X-Admin-ID` header the old `frontend` client sent is GONE (spec §3).
 * Caller identity is the NextAuth session id, injected as `X-User-ID` by each
 * BFF route handler — nothing here reads, sends or stores an admin id.
 *
 * Every query picks a named profile from `@/lib/query/freshness` rather than a
 * bare `staleTime`.
 */

// ── Transport helpers ────────────────────────────────────────────────────────

async function getJson<T>(url: string, signal?: AbortSignal): Promise<T> {
  const res = await fetch(url, { signal });
  if (!res.ok) throw new Error(await errorMessage(res));
  return res.json() as Promise<T>;
}

async function sendJson<T>(
  url: string,
  method: "POST" | "PUT" | "DELETE",
  body?: unknown,
): Promise<T> {
  const res = await fetch(url, {
    method,
    ...(body === undefined
      ? {}
      : {
          headers: { "Content-Type": "application/json" },
          body: JSON.stringify(body),
        }),
  });
  if (!res.ok) throw new Error(await errorMessage(res));
  return res.json() as Promise<T>;
}

async function errorMessage(res: Response): Promise<string> {
  try {
    const data = (await res.json()) as { error?: string; detail?: string };
    return data.error ?? data.detail ?? `Request failed (${res.status})`;
  } catch {
    return `Request failed (${res.status})`;
  }
}

const seg = (v: string) => encodeURIComponent(v);

// ── Permission graph ─────────────────────────────────────────────────────────

export function usePermissionGraph() {
  return useQuery<PermissionGraphRow[]>({
    queryKey: ["permissions", "graph"],
    queryFn: ({ signal }) => getJson("/api/permissions/graph", signal),
    ...staticRef,
  });
}

// ── User types ───────────────────────────────────────────────────────────────

export function useUserTypes() {
  return useQuery<UserType[]>({
    queryKey: ["permissions", "user-types"],
    queryFn: ({ signal }) => getJson("/api/permissions/user-types", signal),
    ...userPrefs,
  });
}

export function useCreateUserType() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: {
      name: string;
      label: string;
      feature_actions: Record<string, string[]>;
    }) => sendJson("/api/permissions/user-types", "POST", body),
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["permissions", "user-types"] }),
  });
}

export function useUpdateUserType() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({
      name,
      new_name,
      label,
      feature_actions,
    }: {
      name: string;
      new_name?: string;
      label?: string;
      feature_actions: Record<string, string[]>;
    }) =>
      sendJson(`/api/permissions/user-types/${seg(name)}`, "PUT", {
        name: new_name,
        label,
        feature_actions,
      }),
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["permissions", "user-types"] }),
  });
}

export function useDeleteUserType() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (name: string) =>
      sendJson(`/api/permissions/user-types/${seg(name)}`, "DELETE"),
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["permissions", "user-types"] }),
  });
}

export function useResetUserType() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (name: string) =>
      sendJson(
        `/api/permissions/user-types/${seg(name)}/reset-to-default`,
        "POST",
        {},
      ),
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["permissions", "user-types"] }),
  });
}

// ── Resource groups ──────────────────────────────────────────────────────────

export function useResourceGroups() {
  return useQuery<ResourceGroup[]>({
    queryKey: ["permissions", "resource-groups"],
    queryFn: ({ signal }) => getJson("/api/permissions/resource-groups", signal),
    ...userPrefs,
  });
}

export function useAvailableResources(enabled: boolean = true) {
  return useQuery<Record<string, string[]>>({
    queryKey: ["permissions", "available-resources"],
    queryFn: ({ signal }) =>
      getJson("/api/permissions/available-resources", signal),
    enabled,
    ...staticRef,
  });
}

export function useResourceMemberTypes() {
  return useQuery({
    queryKey: ["permissions", "resource-member-types"],
    queryFn: ({ signal }) =>
      getJson("/api/permissions/resource-member-types", signal),
    ...staticRef,
  });
}

export function useCreateResourceGroup() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: { name: string; label: string; members: string[] }) =>
      sendJson("/api/permissions/resource-groups", "POST", body),
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["permissions", "resource-groups"] }),
  });
}

export function useUpdateGroupMembers() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ name, members }: { name: string; members: string[] }) =>
      sendJson(`/api/permissions/resource-groups/${seg(name)}/members`, "PUT", {
        members,
      }),
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["permissions", "resource-groups"] }),
  });
}

export function useUpdateGroupAgents() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({
      name,
      agentPermissions,
    }: {
      name: string;
      agentPermissions: Array<{ agent: string; actions: string[] }>;
    }) =>
      sendJson(`/api/permissions/resource-groups/${seg(name)}/agents`, "PUT", {
        agent_permissions: agentPermissions,
      }),
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["permissions", "resource-groups"] }),
  });
}

export function useDeleteResourceGroup() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (name: string) =>
      sendJson(`/api/permissions/resource-groups/${seg(name)}`, "DELETE"),
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["permissions", "resource-groups"] }),
  });
}

// ── Agent access ─────────────────────────────────────────────────────────────

export function useAgents() {
  return useQuery<string[]>({
    queryKey: ["permissions", "agents"],
    queryFn: ({ signal }) => getJson("/api/permissions/agents", signal),
    ...userPrefs,
  });
}

export function useAgentGroupPermissions(agentId: string | null) {
  return useQuery<AgentGroupPermission[]>({
    queryKey: ["permissions", "agents", agentId, "groups"],
    queryFn: ({ signal }) =>
      getJson(`/api/permissions/agents/${seg(agentId!)}/groups`, signal),
    enabled: agentId !== null,
    ...userPrefs,
  });
}

export function useUpdateAgentGroupPermissions() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({
      agentId,
      groupPermissions,
    }: {
      agentId: string;
      groupPermissions: Array<{ group: string; actions: string[] }>;
    }) =>
      sendJson(`/api/permissions/agents/${seg(agentId)}/groups`, "PUT", {
        group_permissions: groupPermissions,
      }),
    onSuccess: (_data, variables) => {
      qc.invalidateQueries({
        queryKey: ["permissions", "agents", variables.agentId],
      });
      qc.invalidateQueries({ queryKey: ["permissions", "resource-groups"] });
    },
  });
}

// ── Features ─────────────────────────────────────────────────────────────────

/**
 * One row of the code-defined feature catalogue (`GET
 * /api/permissions/features`, no `user_id`). NOT a third `PermissionFeature`:
 * that name is owned by `@/types/permissions` and describes the *resolved*
 * shape (`available_actions`). The catalogue instead carries
 * `allowed_actions` — which actions the feature permits at all — which is what
 * the user-type editor's matrix renders.
 */
export interface FeatureCatalogueEntry {
  name: string;
  label: string;
  actions: string[];
  allowed_actions: string[];
  group: string;
}

/** Resolved features for *another* user (admin view). */
export function useFeatures(userId?: string) {
  return useQuery<PermissionFeature[]>({
    queryKey: ["permissions", "features", userId ?? "self"],
    queryFn: ({ signal }) =>
      getJson(
        userId ? `/api/features?userId=${seg(userId)}` : "/api/features",
        signal,
      ),
    ...userPrefs,
  });
}

/** The full code-defined catalogue — reference data, never per-user. */
export function useAllFeatures() {
  return useQuery<FeatureCatalogueEntry[]>({
    queryKey: ["permissions", "features", "all"],
    queryFn: ({ signal }) => getJson("/api/permissions/features", signal),
    ...staticRef,
  });
}

// ── Revoke / user-type assignment ────────────────────────────────────────────

export function useRevokeTriple() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: {
      subject: string;
      predicate: string;
      object: string;
    }) => sendJson("/api/permissions/triple/revoke", "POST", body),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["permissions"] }),
  });
}

export function useAssignUserType() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: { user_id: string; user_type: string }) =>
      sendJson("/api/permissions/users/assign-type", "POST", body),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["permissions"] }),
  });
}

export function useRevokeUserType() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ userId, userType }: { userId: string; userType: string }) =>
      sendJson(
        `/api/permissions/users/${seg(userId)}/type/${seg(userType)}`,
        "DELETE",
      ),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["permissions"] }),
  });
}

// ── Registered users ─────────────────────────────────────────────────────────

export function useRegisteredUsers() {
  return useQuery<RegisteredUser[]>({
    queryKey: ["permissions", "registered-users"],
    queryFn: ({ signal }) => getJson("/api/users", signal),
    ...userPrefs,
  });
}

// ── Teams ────────────────────────────────────────────────────────────────────

/**
 * These hooks call `/api/ops/team/*` — the BFF pass-through for the
 * `team.*` operations (`src/operations/team.py`). Same operations the
 * public customer API serves off `/api/public/v1/team/*`; the admin panel
 * and the customer API cannot diverge on what a team is.
 */

export interface Team {
  team_id: string;
  name: string;
  member_count: number;
}

export interface TeamMember {
  user_id: string;
}

export function useTeams() {
  return useQuery<Team[]>({
    queryKey: ["permissions", "teams"],
    queryFn: async ({ signal }) => {
      const data = await getJson<{ teams: Team[] }>("/api/ops/team/list", signal);
      return data.teams;
    },
    ...userPrefs,
  });
}

export function useCreateTeam() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: { team_id: string; name: string }) =>
      sendJson<{ team_id: string; name: string; created: boolean }>(
        "/api/ops/team/create",
        "POST",
        body,
      ),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["permissions", "teams"] }),
  });
}

export function useTeamMembers(teamId: string | null) {
  return useQuery<TeamMember[]>({
    queryKey: ["permissions", "teams", teamId, "members"],
    queryFn: async ({ signal }) => {
      const data = await getJson<{ team_id: string; members: TeamMember[] }>(
        `/api/ops/team/list_members?team_id=${seg(teamId!)}`,
        signal,
      );
      return data.members;
    },
    enabled: teamId !== null,
    ...userPrefs,
  });
}

export function useAssignTeamMember() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: { team_id: string; user_id: string }) =>
      sendJson<{ team_id: string; user_id: string; added: boolean }>(
        "/api/ops/team/assign_member",
        "POST",
        body,
      ),
    onSuccess: (_data, variables) => {
      qc.invalidateQueries({
        queryKey: ["permissions", "teams", variables.team_id, "members"],
      });
      qc.invalidateQueries({ queryKey: ["permissions", "teams"] });
    },
  });
}

export function useRemoveTeamMember() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: { team_id: string; user_id: string }) =>
      sendJson<{ team_id: string; user_id: string; removed: boolean }>(
        "/api/ops/team/remove_member",
        "POST",
        body,
      ),
    onSuccess: (_data, variables) => {
      qc.invalidateQueries({
        queryKey: ["permissions", "teams", variables.team_id, "members"],
      });
      qc.invalidateQueries({ queryKey: ["permissions", "teams"] });
    },
  });
}

export function useDeleteTeam() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: (body: { team_id: string }) =>
      sendJson<{ team_id: string; counts: Record<string, number> }>(
        "/api/ops/team/delete",
        "POST",
        body,
      ),
    onSuccess: () => qc.invalidateQueries({ queryKey: ["permissions", "teams"] }),
  });
}

// ── Reified Temporal Grants & Simulator (v0.2) ───────────────────────────────

export function useGrants(filters: GrantsFilter = {}) {
  const params = new URLSearchParams();
  if (filters.status) params.set("status", filters.status);
  if (filters.subject) params.set("subject", filters.subject);
  if (filters.risk_level) params.set("risk_level", filters.risk_level);
  if (filters.as_of) params.set("as_of", filters.as_of);
  const qs = params.toString();
  const url = qs ? `/api/permissions/grants?${qs}` : "/api/permissions/grants";

  return useQuery<GrantNode[]>({
    queryKey: ["permissions", "grants", filters],
    queryFn: ({ signal }) => getJson<GrantNode[]>(url, signal),
    ...userPrefs,
  });
}

export function useGrantHistory(grantId: string | null) {
  return useQuery<GrantNode[]>({
    queryKey: ["permissions", "grants", grantId, "history"],
    queryFn: ({ signal }) =>
      getJson<GrantNode[]>(
        `/api/permissions/grants/${seg(grantId!)}/history`,
        signal,
      ),
    enabled: grantId !== null,
    ...userPrefs,
  });
}

export function useApproveGrant() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({
      grantId,
      effective_from,
      effective_until,
      ttl_seconds,
    }: {
      grantId: string;
      effective_from?: string | null;
      effective_until?: string | null;
      ttl_seconds?: number | null;
    }) =>
      sendJson<GrantNode>(
        `/api/permissions/grants/${seg(grantId)}/approve`,
        "POST",
        { effective_from, effective_until, ttl_seconds },
      ),
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["permissions", "grants"] }),
  });
}

export function useEditApproveGrant() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({
      grantId,
      action,
      resource,
      effective_from,
      effective_until,
      ttl_seconds,
      risk_level,
      reasoning,
      sensitivity,
    }: {
      grantId: string;
      action?: string;
      resource?: string;
      effective_from?: string | null;
      effective_until?: string | null;
      ttl_seconds?: number | null;
      risk_level?: RiskLevel;
      reasoning?: string;
      sensitivity?: string;
    }) =>
      sendJson<GrantNode>(
        `/api/permissions/grants/${seg(grantId)}/edit-approve`,
        "POST",
        {
          action,
          resource,
          effective_from,
          effective_until,
          ttl_seconds,
          risk_level,
          reasoning,
          sensitivity,
        },
      ),
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["permissions", "grants"] }),
  });
}

export function useRejectGrant() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ grantId, reason }: { grantId: string; reason?: string }) =>
      sendJson<GrantNode>(
        `/api/permissions/grants/${seg(grantId)}/reject`,
        "POST",
        { reason: reason ?? "" },
      ),
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["permissions", "grants"] }),
  });
}

export function useRevokeGrant() {
  const qc = useQueryClient();
  return useMutation({
    mutationFn: ({ grantId, reason }: { grantId: string; reason?: string }) =>
      sendJson<GrantNode>(
        `/api/permissions/grants/${seg(grantId)}/revoke`,
        "POST",
        { reason: reason ?? "" },
      ),
    onSuccess: () =>
      qc.invalidateQueries({ queryKey: ["permissions", "grants"] }),
  });
}

export function useSimulateAccess() {
  return useMutation({
    mutationFn: (body: SimulateAccessRequest) =>
      sendJson<SimulateAccessResponse>(
        "/api/permissions/simulate",
        "POST",
        body,
      ),
  });
}

