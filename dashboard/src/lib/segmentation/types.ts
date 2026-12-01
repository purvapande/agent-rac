export interface PermissionGraphRow {
  agent?: string;
  resource?: string;
  action?: string;
  subject?: string;
  predicate?: string;
  object?: string;
  [key: string]: unknown;
}

export interface UserTypeFeatureActions {
  name: string;
  label: string;
  actions: string[];
}

export interface UserType {
  name: string;
  label: string;
  features: Record<string, UserTypeFeatureActions>;
  managed_by?: "seed" | "admin" | null;
  is_default?: boolean;
}

export interface ResourceGroupAgent {
  agent: string;
  actions: string[];
}

export interface ResourceMember {
  /** Typed category: "table" | "database" | "code_path" | "script" | "tool" */
  type: string;
  /** Human-readable name portion, e.g. "agent_attempts" */
  name: string;
  /** Key string sent back on write, e.g. "table/agent_attempts" */
  key: string;
}

export interface ResourceMemberTypeDefinition {
  label: string;
  prefix: string;
  available: boolean;
}

export interface ResourceGroup {
  name: string;
  label: string;
  members: ResourceMember[];
  agents: ResourceGroupAgent[];
}

export interface SubjectInfo {
  type: "agent" | "user" | "role";
  name: string;
  iri?: string;
}

export interface AgentGroupPermission {
  group: string;
  label: string;
  actions: string[];
}

export interface RegisteredUser {
  id: string;
  name: string | null;
  email: string | null;
  created_at: string;
  assigned_roles: string[];
}
