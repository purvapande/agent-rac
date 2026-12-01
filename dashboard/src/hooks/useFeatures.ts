"use client";

import { useQuery } from "@tanstack/react-query";
import type { PermissionFeature } from "@/types/permissions";

export type { PermissionFeature } from "@/types/permissions";

async function fetchUserFeatures(): Promise<PermissionFeature[]> {
  const res = await fetch("/api/features", { cache: "no-store" });
  if (!res.ok) {
    // Non-fatal: treat permission failures as empty feature set.
    return [];
  }
  return res.json() as Promise<PermissionFeature[]>;
}

/**
 * Returns the current user's available feature flags resolved by the
 * permission graph. Components should hide (not disable) anything whose
 * feature is absent from the returned list.
 */
export function useUserFeatures() {
  return useQuery<PermissionFeature[]>({
    queryKey: ["user-features"],
    queryFn: fetchUserFeatures,
    staleTime: 0,
    refetchOnMount: "always",
    refetchOnWindowFocus: true,
  });
}

/**
 * Convenience helper — returns true if *featureName* is in the resolved list.
 * Falls back to false while loading or on error.
 */
export function useHasFeature(featureName: string): boolean {
  const { data } = useUserFeatures();
  return (data ?? []).some(
    (f) => f.name === featureName && (f.available_actions ?? []).includes("view"),
  );
}

/**
 * True when the user holds any feature in the admin group. Derived from the
 * backend's FEATURE_GROUP — the client counterpart of `hasAdminAccess` in
 * `@/lib/auth/requireFeatures`. Never a local list of feature names.
 */
export function useHasAdminAccess(): boolean {
  const { data } = useUserFeatures();
  return (data ?? []).some(
    (f) => f.group === "admin" && (f.available_actions ?? []).includes("view"),
  );
}
