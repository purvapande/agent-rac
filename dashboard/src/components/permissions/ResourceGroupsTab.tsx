"use client";

import { useState } from "react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import {
  Dialog,
  DialogContent,
  DialogFooter,
  DialogHeader,
  DialogTitle,
} from "@/components/ui/dialog";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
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
  useCreateResourceGroup,
  useDeleteResourceGroup,
  useResourceGroups,
  useUpdateGroupMembers,
} from "@/hooks/segmentation/usePermissions";
import type { ResourceGroup } from "@/lib/segmentation/types";

import { MEMBER_TYPE_LABELS, MemberPicker, type MemberRow } from "./MemberPicker";
import { toRoleSlug } from "./toRoleSlug";

export function ResourceGroupsTab() {
  const { toast } = useToast();
  const groups = useResourceGroups();
  const createMutation = useCreateResourceGroup();
  const updateMembersMutation = useUpdateGroupMembers();
  const deleteMutation = useDeleteResourceGroup();

  const [createOpen, setCreateOpen] = useState(false);
  const [editTarget, setEditTarget] = useState<ResourceGroup | null>(null);
  const [newLabel, setNewLabel] = useState("");
  const [members, setMembers] = useState<MemberRow[]>([]);

  const openCreate = () => {
    setNewLabel("");
    setMembers([]);
    setCreateOpen(true);
  };

  const openEdit = (g: ResourceGroup) => {
    setEditTarget(g);
    setMembers(
      g.members.map((m) =>
        typeof m === "string"
          ? { type: "unknown", name: m, key: m }
          : { type: m.type, name: m.name, key: m.key },
      ),
    );
  };

  const handleCreate = () => {
    const label = newLabel.trim();
    const name = toRoleSlug(label);
    if (!label || !name) {
      toast({ title: "Error", description: "Display label is required", variant: "destructive" });
      return;
    }
    createMutation.mutate(
      { name, label, members: members.map((m) => m.key) },
      {
        onSuccess: () => {
          toast({ title: "Created", description: `Group '${label}' created.` });
          setCreateOpen(false);
        },
        onError: (e: Error) =>
          toast({ title: "Error", description: e.message, variant: "destructive" }),
      },
    );
  };

  const handleSaveEdit = () => {
    if (!editTarget) return;
    updateMembersMutation.mutate(
      { name: editTarget.name, members: members.map((m) => m.key) },
      {
        onSuccess: () => {
          toast({ title: "Updated", description: `Group '${editTarget.label}' updated.` });
          setEditTarget(null);
        },
        onError: (e: Error) =>
          toast({ title: "Error", description: e.message, variant: "destructive" }),
      },
    );
  };

  const handleDelete = (g: ResourceGroup) => {
    deleteMutation.mutate(g.name, {
      onSuccess: () => toast({ title: "Deleted", description: `Group '${g.label}' deleted.` }),
      onError: (e: Error) =>
        toast({ title: "Cannot delete", description: e.message, variant: "destructive" }),
    });
  };

  if (groups.isLoading) {
    return (
      <div className="space-y-2">
        {[1, 2, 3].map((i) => (
          <Skeleton key={i} className="h-12 w-full" />
        ))}
      </div>
    );
  }

  return (
    <>
      <div className="flex justify-between items-center mb-4">
        <div>
          <h3 className="text-sm font-medium">Resource Scope Catalog</h3>
          <p className="text-sm text-muted-foreground">
            Define agent-access scope across source code, database resources, scripts, and tools.
          </p>
        </div>
        <Button size="sm" onClick={openCreate}>
          + New group
        </Button>
      </div>
      <div className="rounded-md border">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Group</TableHead>
              <TableHead>Members</TableHead>
              <TableHead>Agents</TableHead>
              <TableHead className="w-32" />
            </TableRow>
          </TableHeader>
          <TableBody>
            {(groups.data ?? []).map((g) => (
              <TableRow key={g.name}>
                <TableCell>
                  <div className="font-medium">{g.label}</div>
                  <div className="text-xs text-muted-foreground font-mono">{g.name}</div>
                </TableCell>
                <TableCell>
                  <div className="flex flex-wrap gap-1">
                    {g.members.length === 0 && (
                      <span className="text-xs text-muted-foreground">None</span>
                    )}
                    {g.members.map((m) => {
                      const member =
                        typeof m === "string" ? { type: "unknown", name: m, key: m } : m;
                      return (
                        <Badge key={member.key} variant="outline" className="text-xs gap-1">
                          <span className="opacity-60">
                            {MEMBER_TYPE_LABELS[member.type] ?? member.type}
                          </span>
                          <span className="font-mono">{member.name}</span>
                        </Badge>
                      );
                    })}
                  </div>
                </TableCell>
                <TableCell>
                  <div className="flex flex-wrap gap-1">
                    {g.agents.map((a) => (
                      <Badge key={a.agent} variant="outline" className="text-xs">
                        {a.agent}
                      </Badge>
                    ))}
                    {g.agents.length === 0 && (
                      <span className="text-xs text-muted-foreground">None</span>
                    )}
                  </div>
                </TableCell>
                <TableCell>
                  <div className="flex gap-2">
                    <Button variant="ghost" size="sm" onClick={() => openEdit(g)}>
                      Edit
                    </Button>
                    <Button
                      variant="ghost"
                      size="sm"
                      className="text-destructive hover:text-destructive"
                      onClick={() => handleDelete(g)}
                      disabled={g.agents.length > 0}
                    >
                      Delete
                    </Button>
                  </div>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>

      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent className="max-w-lg">
          <DialogHeader>
            <DialogTitle>New resource group</DialogTitle>
          </DialogHeader>
          <div className="space-y-4 py-2">
            <div>
              <Label>Display label</Label>
              <Input
                value={newLabel}
                onChange={(e) => setNewLabel(e.target.value)}
                placeholder="ML Pipeline"
                className="mt-1"
              />
              {newLabel.trim() && (
                <p className="text-xs text-muted-foreground mt-1">
                  Slug: <span className="font-mono">{toRoleSlug(newLabel)}</span>
                </p>
              )}
            </div>
            <MemberPicker members={members} onChange={setMembers} />
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setCreateOpen(false)}>
              Cancel
            </Button>
            <Button onClick={handleCreate} disabled={createMutation.isPending}>
              {createMutation.isPending ? "Creating…" : "Create"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      <Dialog
        open={!!editTarget}
        onOpenChange={(o) => {
          if (!o) setEditTarget(null);
        }}
      >
        <DialogContent className="max-w-2xl max-h-[80vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>Edit — {editTarget?.label}</DialogTitle>
          </DialogHeader>
          <div className="space-y-4 py-2">
            <MemberPicker members={members} onChange={setMembers} />
            <p className="text-xs text-muted-foreground">
              Agent permissions are managed from the{" "}
              <span className="font-medium">Agent Access</span> tab.
            </p>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setEditTarget(null)}>
              Cancel
            </Button>
            <Button onClick={handleSaveEdit} disabled={updateMembersMutation.isPending}>
              {updateMembersMutation.isPending ? "Saving…" : "Save changes"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
