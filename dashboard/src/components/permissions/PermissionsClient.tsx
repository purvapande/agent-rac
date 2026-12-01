"use client";

import { Tabs, TabsContent, TabsList, TabsTrigger } from "@/components/ui/tabs";
import { useHasFeature, useUserFeatures } from "@/hooks/useFeatures";

import { AgentAccessTab } from "./AgentAccessTab";
import { ApprovalQueueTab } from "./ApprovalQueueTab";
import { HistoryTab } from "./HistoryTab";
import { ResourceGroupsTab } from "./ResourceGroupsTab";
import { TeamsTab } from "./TeamsTab";
import { UserTypesTab } from "./UserTypesTab";
import { UsersTab } from "./UsersTab";

/**
 * Access Control shell — owns tab state and per-tab gating only. Each tab is a
 * separate client component (the source page was 1,211 LOC in one file).
 *
 * Per-tab flags mirror the backend's own guards:
 *
 *   | Tab                 | Flag                          |
 *   |---------------------|-------------------------------|
 *   | Approval Queue      | `resource_groups`             |
 *   | History & Simulator | `resource_groups`/`audit_view`|
 *   | User Types          | `user_types`                  |
 *   | Resource Groups     | `resource_groups`             |
 *   | Agent Access        | `resource_groups`             |
 *   | Users               | `user_management`             |
 *   | Teams               | `user_management`             |
 */
export function PermissionsClient() {
  const features = useUserFeatures();
  const canManageUserTypes = useHasFeature("user_types");
  const canManageGroups = useHasFeature("resource_groups");
  const canManageUsers = useHasFeature("user_management");
  const canViewAudit = useHasFeature("audit_view");
  const canViewHistory = canManageGroups || canViewAudit;

  const defaultTab = canManageUserTypes
    ? "user-types"
    : canManageGroups
      ? "approval-queue"
      : canManageUsers
        ? "users"
        : canViewHistory
          ? "history"
          : "";

  return (
    <div className="p-6 text-foreground">
      <h1 className="text-2xl font-semibold mb-6">Access Control</h1>

      {features.isLoading ? null : (
        <Tabs defaultValue={defaultTab}>
          <TabsList className="mb-6">
            {canManageGroups && (
              <TabsTrigger value="approval-queue">Approval Queue</TabsTrigger>
            )}
            {canViewHistory && (
              <TabsTrigger value="history">History &amp; Simulator</TabsTrigger>
            )}
            {canManageUserTypes && <TabsTrigger value="user-types">User Types</TabsTrigger>}
            {canManageGroups && (
              <TabsTrigger value="resource-groups">Resource Groups</TabsTrigger>
            )}
            {canManageGroups && <TabsTrigger value="agent-access">Agent Access</TabsTrigger>}
            {canManageUsers && <TabsTrigger value="users">Users</TabsTrigger>}
            {canManageUsers && <TabsTrigger value="teams">Teams</TabsTrigger>}
          </TabsList>

          {canManageGroups && (
            <TabsContent value="approval-queue">
              <ApprovalQueueTab />
            </TabsContent>
          )}

          {canViewHistory && (
            <TabsContent value="history">
              <HistoryTab />
            </TabsContent>
          )}

          {canManageUserTypes && (
            <TabsContent value="user-types">
              <UserTypesTab />
            </TabsContent>
          )}

          {canManageGroups && (
            <TabsContent value="resource-groups">
              <ResourceGroupsTab />
            </TabsContent>
          )}

          {canManageGroups && (
            <TabsContent value="agent-access">
              <AgentAccessTab />
            </TabsContent>
          )}

          {canManageUsers && (
            <TabsContent value="users">
              <UsersTab />
            </TabsContent>
          )}

          {canManageUsers && (
            <TabsContent value="teams">
              <TeamsTab />
            </TabsContent>
          )}
        </Tabs>
      )}
    </div>
  );
}
