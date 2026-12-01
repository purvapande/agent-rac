"use client";

import { useEffect, useState } from "react";

import { Button } from "@/components/ui/button";
import { Skeleton } from "@/components/ui/skeleton";
import {
  Table,
  TableBody,
  TableCell,
  TableHead,
  TableHeader,
  TableRow,
} from "@/components/ui/table";
import { useToast } from "@/hooks/use-toast";
import {
  useAgentGroupPermissions,
  useAgents,
  useResourceGroups,
  useUpdateAgentGroupPermissions,
} from "@/hooks/segmentation/usePermissions";
import type { AgentGroupPermission } from "@/lib/segmentation/types";
import { cn } from "@/lib/utils";

const AGENT_OPERATIONS = ["read", "write", "call"] as const;
type AgentOp = (typeof AGENT_OPERATIONS)[number];

type PendingGroupRow = {
  group: string;
  label: string;
  actions: string[];
};

export function AgentAccessTab() {
  const { toast } = useToast();
  const agents = useAgents();
  const allGroups = useResourceGroups();
  const updateMutation = useUpdateAgentGroupPermissions();

  const [selectedAgent, setSelectedAgent] = useState<string | null>(null);
  const [pendingRows, setPendingRows] = useState<PendingGroupRow[]>([]);
  const [dirty, setDirty] = useState(false);
  const [addGroupName, setAddGroupName] = useState<string>("");

  const agentPermsQuery = useAgentGroupPermissions(selectedAgent);

  // Sync query data → local edit buffer whenever the agent or its data changes,
  // but never over unsaved edits. The source page did this in a `useMemo`,
  // which calls setState during render; `useEffect` is the same behaviour
  // without the render-phase update.
  const agentPerms = agentPermsQuery.data;
  useEffect(() => {
    if (!dirty && agentPerms) {
      setPendingRows(
        agentPerms.map((r: AgentGroupPermission) => ({
          group: r.group,
          label: r.label,
          actions: [...r.actions],
        })),
      );
    }
  }, [agentPerms, dirty]);

  const selectAgent = (slug: string) => {
    if (dirty) {
      const confirmed = window.confirm("You have unsaved changes. Discard them?");
      if (!confirmed) return;
    }
    setSelectedAgent(slug);
    setDirty(false);
    setPendingRows([]);
  };

  const toggleOp = (group: string, op: AgentOp) => {
    setPendingRows((prev) =>
      prev.map((row) =>
        row.group === group
          ? {
              ...row,
              actions: row.actions.includes(op)
                ? row.actions.filter((a) => a !== op)
                : [...row.actions, op],
            }
          : row,
      ),
    );
    setDirty(true);
  };

  const removeRow = (group: string) => {
    setPendingRows((prev) => prev.filter((r) => r.group !== group));
    setDirty(true);
  };

  const addGroup = () => {
    if (!addGroupName) return;
    if (pendingRows.some((r) => r.group === addGroupName)) return;
    const grp = (allGroups.data ?? []).find((g) => g.name === addGroupName);
    if (!grp) return;
    setPendingRows((prev) => [...prev, { group: grp.name, label: grp.label, actions: [] }]);
    setAddGroupName("");
    setDirty(true);
  };

  const handleSave = () => {
    if (!selectedAgent) return;
    updateMutation.mutate(
      {
        agentId: selectedAgent,
        groupPermissions: pendingRows.map((r) => ({ group: r.group, actions: r.actions })),
      },
      {
        onSuccess: () => {
          toast({ title: "Saved", description: `Permissions updated for ${selectedAgent}.` });
          setDirty(false);
        },
        onError: (e: Error) =>
          toast({ title: "Error", description: e.message, variant: "destructive" }),
      },
    );
  };

  const unassignedGroups = (allGroups.data ?? []).filter(
    (g) => !pendingRows.some((r) => r.group === g.name),
  );

  const agentList = agents.data ?? [];

  return (
    <div className="space-y-4">
      {/* Agent selector pills */}
      {agents.isLoading ? (
        <div className="flex gap-2">
          {[1, 2].map((i) => (
            <Skeleton key={i} className="h-8 w-20 rounded-full" />
          ))}
        </div>
      ) : agentList.length === 0 ? (
        <p className="text-sm text-muted-foreground">
          No agents found in the permission graph. Agents appear here once they have at least
          one resource group permission assigned.
        </p>
      ) : (
        <div className="flex flex-wrap gap-2 mb-4">
          {agentList.map((slug) => (
            <button
              key={slug}
              type="button"
              onClick={() => selectAgent(slug)}
              className={cn(
                "px-4 py-1.5 rounded-full text-sm font-medium border transition-colors",
                selectedAgent === slug
                  ? "bg-primary text-primary-foreground border-primary"
                  : "bg-background text-foreground border-border hover:bg-muted",
              )}
            >
              {slug}
            </button>
          ))}
        </div>
      )}

      {/* Permission table for selected agent */}
      {selectedAgent && (
        <div className="space-y-4">
          <div className="flex items-center justify-between">
            <div>
              <h3 className="text-sm font-medium">
                Resource group access for <span className="font-mono">{selectedAgent}</span>
              </h3>
              <p className="text-xs text-muted-foreground">
                Only <code>read</code>, <code>write</code>, and <code>call</code> are available
                at the group level.
              </p>
            </div>
            <Button size="sm" onClick={handleSave} disabled={!dirty || updateMutation.isPending}>
              {updateMutation.isPending ? "Saving…" : "Save changes"}
            </Button>
          </div>

          {/* Add group row */}
          <div className="flex gap-2 items-center">
            <select
              value={addGroupName}
              onChange={(e) => setAddGroupName(e.target.value)}
              className="flex h-9 rounded-md border border-input bg-background px-3 py-1 text-sm shadow-sm"
            >
              <option value="">+ Add resource group…</option>
              {unassignedGroups.map((g) => (
                <option key={g.name} value={g.name}>
                  {g.label}
                </option>
              ))}
            </select>
            <Button size="sm" variant="outline" onClick={addGroup} disabled={!addGroupName}>
              Add
            </Button>
          </div>

          {agentPermsQuery.isLoading ? (
            <div className="space-y-2">
              {[1, 2].map((i) => (
                <Skeleton key={i} className="h-12 w-full" />
              ))}
            </div>
          ) : pendingRows.length === 0 ? (
            <p className="text-sm text-muted-foreground">
              No resource groups assigned. Add one above.
            </p>
          ) : (
            <div className="rounded-md border">
              <Table>
                <TableHeader>
                  <TableRow>
                    <TableHead>Group</TableHead>
                    {AGENT_OPERATIONS.map((op) => (
                      <TableHead key={op} className="text-center w-20">
                        {op}
                      </TableHead>
                    ))}
                    <TableHead className="w-12" />
                  </TableRow>
                </TableHeader>
                <TableBody>
                  {pendingRows.map((row) => (
                    <TableRow key={row.group}>
                      <TableCell>
                        <div className="font-medium text-sm">{row.label}</div>
                        <div className="text-xs text-muted-foreground font-mono">{row.group}</div>
                      </TableCell>
                      {AGENT_OPERATIONS.map((op) => (
                        <TableCell key={op} className="text-center">
                          <input
                            type="checkbox"
                            checked={row.actions.includes(op)}
                            onChange={() => toggleOp(row.group, op)}
                            className="cursor-pointer h-4 w-4"
                          />
                        </TableCell>
                      ))}
                      <TableCell className="text-right">
                        <button
                          type="button"
                          onClick={() => removeRow(row.group)}
                          className="text-muted-foreground hover:text-destructive transition-colors text-base leading-none"
                          aria-label={`Remove ${row.label}`}
                        >
                          ✕
                        </button>
                      </TableCell>
                    </TableRow>
                  ))}
                </TableBody>
              </Table>
            </div>
          )}
        </div>
      )}

      {!selectedAgent && agentList.length > 0 && (
        <p className="text-sm text-muted-foreground">
          Select an agent above to view and edit its resource group access.
        </p>
      )}
    </div>
  );
}
