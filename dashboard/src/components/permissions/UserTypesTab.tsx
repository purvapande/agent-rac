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
  useAllFeatures,
  useCreateUserType,
  useDeleteUserType,
  useResetUserType,
  useUpdateUserType,
  useUserTypes,
} from "@/hooks/segmentation/usePermissions";
import type { UserType } from "@/lib/segmentation/types";

import { toRoleSlug } from "./toRoleSlug";

const FEATURE_ACTIONS = ["view", "request", "add", "delete", "approve"] as const;

const ACTION_LABELS: Record<string, string> = {
  view: "Access",
  request: "Request",
  add: "Create",
  delete: "Delete",
  approve: "Approve",
};

// Access-control editor sections, in display order. Each feature's `group`
// (from the backend FEATURE_GROUP map) selects its section; features without a
// known group fall back to Administration.
const FEATURE_GROUPS: { key: string; title: string }[] = [
  { key: "documents", title: "Documents" },
  { key: "knowledge_graph", title: "Knowledge graph" },
  { key: "promotions", title: "Promotions" },
  { key: "admin", title: "Administration" },
  { key: "account", title: "Account" },
];

export function UserTypesTab() {
  const { toast } = useToast();
  const userTypes = useUserTypes();
  const features = useAllFeatures();
  const createMutation = useCreateUserType();
  const updateMutation = useUpdateUserType();
  const deleteMutation = useDeleteUserType();
  const resetMutation = useResetUserType();

  const [createOpen, setCreateOpen] = useState(false);
  const [editTarget, setEditTarget] = useState<UserType | null>(null);
  const [newLabel, setNewLabel] = useState("");
  const [editLabel, setEditLabel] = useState("");
  const [featureActions, setFeatureActions] = useState<Record<string, string[]>>({});

  const activeFeatures = features.data ?? [];
  const groupedFeatures = FEATURE_GROUPS.map((g) => ({
    ...g,
    features: activeFeatures.filter((f) => (f.group ?? "admin") === g.key),
  }));

  const toggleAction = (feat: string, action: string) => {
    setFeatureActions((prev) => {
      const current = prev[feat] ?? [];
      const next = current.includes(action)
        ? current.filter((a) => a !== action)
        : [...current, action];
      return { ...prev, [feat]: next };
    });
  };

  const openCreate = () => {
    setNewLabel("");
    setFeatureActions({});
    setCreateOpen(true);
  };

  const openEdit = (ut: UserType) => {
    setEditTarget(ut);
    setEditLabel(ut.label);
    const fa: Record<string, string[]> = {};
    for (const [feat, info] of Object.entries(ut.features)) {
      fa[feat] = info.actions;
    }
    setFeatureActions(fa);
  };

  const handleCreate = () => {
    const label = newLabel.trim();
    const name = toRoleSlug(label);
    if (!label || !name) {
      toast({ title: "Error", description: "Display label is required", variant: "destructive" });
      return;
    }
    createMutation.mutate(
      { name, label, feature_actions: featureActions },
      {
        onSuccess: () => {
          toast({ title: "Created", description: `User type '${label}' created.` });
          setCreateOpen(false);
        },
        onError: (e: Error) =>
          toast({ title: "Error", description: e.message, variant: "destructive" }),
      },
    );
  };

  const handleUpdate = () => {
    if (!editTarget) return;
    const label = editLabel.trim();
    const newName = toRoleSlug(label);
    if (!label || !newName) {
      toast({ title: "Error", description: "Display label is required", variant: "destructive" });
      return;
    }
    updateMutation.mutate(
      { name: editTarget.name, new_name: newName, label, feature_actions: featureActions },
      {
        onSuccess: () => {
          toast({ title: "Updated", description: `User type '${label}' updated.` });
          setEditTarget(null);
        },
        onError: (e: Error) =>
          toast({ title: "Error", description: e.message, variant: "destructive" }),
      },
    );
  };

  const handleDelete = (ut: UserType) => {
    deleteMutation.mutate(ut.name, {
      onSuccess: () =>
        toast({ title: "Deleted", description: `User type '${ut.label}' deleted.` }),
      onError: (e: Error) =>
        toast({ title: "Cannot delete", description: e.message, variant: "destructive" }),
    });
  };

  const handleReset = (ut: UserType) => {
    const confirmed = window.confirm(
      `Reset '${ut.label}' to its seed default? Any admin customizations will be discarded.`,
    );
    if (!confirmed) return;
    resetMutation.mutate(ut.name, {
      onSuccess: () =>
        toast({ title: "Reset", description: `User type '${ut.label}' reset to default.` }),
      onError: (e: Error) =>
        toast({ title: "Cannot reset", description: e.message, variant: "destructive" }),
    });
  };

  const FeatureMatrix = () => (
    <div className="space-y-4">
      {groupedFeatures.map((group) =>
        group.features.length > 0 ? (
          <div key={group.key} className="rounded border p-3">
            <p className="text-xs font-semibold uppercase tracking-wide text-muted-foreground mb-2">
              {group.title}
            </p>
            <div className="space-y-2">
              {group.features.map((feat) => (
                <div
                  key={feat.name}
                  className="flex items-center justify-between border-b last:border-0 py-1.5"
                >
                  <span className="text-sm text-muted-foreground">{feat.label}</span>
                  <div className="flex items-center gap-3">
                    {(feat.allowed_actions ?? FEATURE_ACTIONS).map((action) => (
                      <label key={action} className="text-xs inline-flex items-center gap-1.5">
                        <input
                          type="checkbox"
                          checked={(featureActions[feat.name] ?? []).includes(action)}
                          onChange={() => toggleAction(feat.name, action)}
                          className="cursor-pointer"
                        />
                        {ACTION_LABELS[action] ?? action}
                      </label>
                    ))}
                  </div>
                </div>
              ))}
            </div>
          </div>
        ) : null,
      )}
    </div>
  );

  if (userTypes.isLoading) {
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
        <p className="text-sm text-muted-foreground">
          User types define what actions each group of users can perform on features.
        </p>
        <Button size="sm" onClick={openCreate}>
          + New user type
        </Button>
      </div>
      <div className="rounded-md border">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Name</TableHead>
              <TableHead>Features</TableHead>
              <TableHead className="w-32" />
            </TableRow>
          </TableHeader>
          <TableBody>
            {(userTypes.data ?? []).map((ut) => (
              <TableRow key={ut.name}>
                <TableCell>
                  <div className="flex items-center gap-2">
                    <div className="font-medium">{ut.label}</div>
                    <Badge
                      variant={ut.managed_by === "admin" ? "secondary" : "outline"}
                      className="text-xs"
                    >
                      {ut.managed_by === "admin" ? "Customized" : "Seed"}
                    </Badge>
                  </div>
                  <div className="text-xs text-muted-foreground font-mono">{ut.name}</div>
                </TableCell>
                <TableCell>
                  <div className="flex flex-wrap gap-1">
                    {Object.keys(ut.features)
                      .slice(0, 4)
                      .map((f) => (
                        <Badge key={f} variant="secondary" className="text-xs">
                          {f.replace(/_/g, " ")}
                        </Badge>
                      ))}
                    {Object.keys(ut.features).length > 4 && (
                      <Badge variant="outline" className="text-xs">
                        +{Object.keys(ut.features).length - 4} more
                      </Badge>
                    )}
                  </div>
                </TableCell>
                <TableCell>
                  <div className="flex gap-2">
                    <Button variant="ghost" size="sm" onClick={() => openEdit(ut)}>
                      Edit
                    </Button>
                    {ut.is_default && ut.managed_by === "admin" && (
                      <Button variant="ghost" size="sm" onClick={() => handleReset(ut)}>
                        Reset to default
                      </Button>
                    )}
                    {!ut.is_default && (
                      <Button
                        variant="ghost"
                        size="sm"
                        className="text-destructive hover:text-destructive"
                        onClick={() => handleDelete(ut)}
                      >
                        Delete
                      </Button>
                    )}
                  </div>
                </TableCell>
              </TableRow>
            ))}
          </TableBody>
        </Table>
      </div>

      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent className="max-w-2xl max-h-[80vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>New user type</DialogTitle>
          </DialogHeader>
          <div className="space-y-4 py-2">
            <div>
              <Label>Display label</Label>
              <Input
                value={newLabel}
                onChange={(e) => setNewLabel(e.target.value)}
                placeholder="Tier 1 Support"
                className="mt-1"
              />
              <p className="text-xs text-muted-foreground mt-2">
                Role ID is generated automatically from the display label.
              </p>
            </div>
            <p className="text-xs text-muted-foreground">
              You can mix Product and Admin permissions in a single user type.
            </p>
            <div>
              <Label className="mb-2 block">Feature access matrix</Label>
              <FeatureMatrix />
            </div>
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
            <div>
              <Label>Display label</Label>
              <Input
                value={editLabel}
                onChange={(e) => setEditLabel(e.target.value)}
                className="mt-1"
              />
              <p className="text-xs text-muted-foreground mt-2">
                Role ID is generated automatically from the display label.
              </p>
            </div>
            <Label className="mb-2 block">Feature access matrix</Label>
            <FeatureMatrix />
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setEditTarget(null)}>
              Cancel
            </Button>
            <Button onClick={handleUpdate} disabled={updateMutation.isPending}>
              {updateMutation.isPending ? "Saving…" : "Save changes"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </>
  );
}
