"use client";

import { useMemo, useState } from "react";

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
  useAssignUserType,
  useRegisteredUsers,
  useRevokeUserType,
  useUserTypes,
} from "@/hooks/segmentation/usePermissions";

export function UsersTab() {
  const users = useRegisteredUsers();
  const userTypes = useUserTypes();
  const assignMutation = useAssignUserType();
  const revokeMutation = useRevokeUserType();
  const { toast } = useToast();
  const [search, setSearch] = useState("");
  const [assignTarget, setAssignTarget] = useState<string | null>(null);
  const [assignRole, setAssignRole] = useState("");

  const filtered = useMemo(() => {
    const q = search.toLowerCase();
    return (users.data ?? []).filter(
      (u) =>
        (u.name ?? "").toLowerCase().includes(q) ||
        (u.email ?? "").toLowerCase().includes(q),
    );
  }, [users.data, search]);

  async function handleAssign() {
    if (!assignTarget || !assignRole) return;
    try {
      await assignMutation.mutateAsync({ user_id: assignTarget, user_type: assignRole });
      toast({ title: "Role assigned" });
      setAssignTarget(null);
      setAssignRole("");
    } catch {
      toast({ title: "Failed to assign role", variant: "destructive" });
    }
  }

  async function handleRevoke(userId: string, role: string) {
    try {
      await revokeMutation.mutateAsync({ userId, userType: role });
      toast({ title: "Role removed" });
    } catch {
      toast({ title: "Failed to remove role", variant: "destructive" });
    }
  }

  const availableRoles = (userTypes.data ?? []).map((ut) => ut.name);

  if (users.isLoading) {
    return (
      <div className="space-y-2">
        {[1, 2, 3].map((i) => (
          <Skeleton key={i} className="h-10 w-full" />
        ))}
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <p className="text-sm text-muted-foreground">
        All registered GraphPulse users. Assign or revoke roles to control what each user can
        access.
      </p>

      <Input
        value={search}
        onChange={(e) => setSearch(e.target.value)}
        placeholder="Search by name or email…"
        className="max-w-sm"
      />

      <div className="rounded-md border overflow-hidden">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Name</TableHead>
              <TableHead>Email</TableHead>
              <TableHead>Joined</TableHead>
              <TableHead>Status</TableHead>
              <TableHead>Roles</TableHead>
              <TableHead className="text-right">Actions</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {filtered.length === 0 ? (
              <TableRow>
                <TableCell colSpan={6} className="text-center text-muted-foreground py-8">
                  No users found.
                </TableCell>
              </TableRow>
            ) : (
              filtered.map((user) => (
                <TableRow key={user.id}>
                  <TableCell className="font-medium">
                    {user.name ?? <span className="text-muted-foreground italic">No name</span>}
                  </TableCell>
                  <TableCell className="text-muted-foreground">{user.email ?? "—"}</TableCell>
                  <TableCell className="text-muted-foreground text-xs">
                    {new Date(user.created_at).toLocaleDateString()}
                  </TableCell>
                  <TableCell>
                    <Badge
                      variant="secondary"
                      className="bg-emerald-500/10 text-emerald-700 dark:text-emerald-300"
                    >
                      Active
                    </Badge>
                  </TableCell>
                  <TableCell>
                    <div className="flex flex-wrap gap-1">
                      {user.assigned_roles.length === 0 ? (
                        <Badge variant="outline" className="text-muted-foreground">
                          No role
                        </Badge>
                      ) : (
                        user.assigned_roles.map((role) => (
                          <Badge key={role} variant="secondary" className="gap-1">
                            {role}
                            <button
                              type="button"
                              className="ml-0.5 hover:text-destructive"
                              aria-label={`Remove role ${role}`}
                              onClick={() => handleRevoke(user.id, role)}
                            >
                              ×
                            </button>
                          </Badge>
                        ))
                      )}
                    </div>
                  </TableCell>
                  <TableCell className="text-right">
                    {user.assigned_roles.length === 0 ? (
                      <Button
                        size="sm"
                        variant="outline"
                        onClick={() => {
                          setAssignTarget(user.id);
                          setAssignRole("");
                        }}
                      >
                        Assign role
                      </Button>
                    ) : (
                      <span className="text-xs text-muted-foreground">—</span>
                    )}
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
      </div>

      {/* Assign role dialog */}
      <Dialog
        open={assignTarget !== null}
        onOpenChange={(open) => {
          if (!open) setAssignTarget(null);
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Assign role</DialogTitle>
          </DialogHeader>
          <div className="space-y-3 py-2">
            <Label>Select a role to assign</Label>
            <select
              value={assignRole}
              onChange={(e) => setAssignRole(e.target.value)}
              className="w-full rounded-md border border-input bg-background px-3 py-2 text-sm"
            >
              <option value="">— choose a role —</option>
              {availableRoles.map((r) => (
                <option key={r} value={r}>
                  {r}
                </option>
              ))}
            </select>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setAssignTarget(null)}>
              Cancel
            </Button>
            <Button onClick={handleAssign} disabled={!assignRole || assignMutation.isPending}>
              {assignMutation.isPending ? "Assigning…" : "Assign"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
