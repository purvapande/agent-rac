/**
 * The shape of one row from `GET /api/v1/permissions/features`.
 *
 * ONE definition, imported by every consumer — the server-side gate
 * (`@/lib/auth/requireFeatures`), the client hook (`@/hooks/useFeatures`) and
 * the BFF route (`@/app/api/features/route`).
 *
 * This file exists because there were previously three independent copies, and
 * they disagreed: two declared `group` while the endpoint's user-resolved
 * branch did not return it. The admin gate derives access from
 * `group === "admin"`, so every user resolved to non-admin and the entire admin
 * surface was unreachable — with a fully green test suite, because each
 * frontend test mocked the payload it expected rather than the payload the API
 * sent. Backend guardrail: `test_user_resolved_features_expose_group`.
 */
export interface PermissionFeature {
  name: string;
  label: string;
  /**
   * UI grouping from the backend's `FEATURE_GROUP`. `"admin"` marks a feature
   * that reveals the admin view. Returned by BOTH branches of the endpoint —
   * the base listing and the `?user_id=` resolution.
   */
  group: string;
  /** Actions this user actually holds. Empty means the feature is not granted. */
  available_actions: string[];
}

export type GrantStatus = "proposed" | "approved" | "rejected" | "revoked";
export type RiskLevel = "low" | "medium" | "high" | "critical";

export interface GrantNode {
  grant_id: string;
  iri: string;
  subject: string;
  action: string;
  resource: string;
  status: GrantStatus;
  effective_from: string | null;
  effective_until: string | null;
  proposed_by: string;
  proposed_at: string;
  approved_by: string | null;
  approved_at: string | null;
  revoked_by: string | null;
  revoked_at: string | null;
  rejected_by: string | null;
  rejected_at: string | null;
  rejection_reason: string | null;
  supersedes: string | null;
  superseded_by: string | null;
  risk_level: RiskLevel;
  evidence: string | null;
  reasoning: string | null;
  sensitivity: string | null;
}

export interface GrantsFilter {
  status?: GrantStatus | "";
  subject?: string;
  risk_level?: RiskLevel | "";
  as_of?: string;
}

export interface SimulateAccessRequest {
  agent: string;
  action: string;
  resource: string;
  on_behalf_of?: string | null;
  at?: string | null;
}

export interface SimulateAccessResponse {
  allowed: boolean;
  agent: string;
  action: string;
  resource: string;
  on_behalf_of: string | null;
  at: string;
  matching_grants: GrantNode[];
}

