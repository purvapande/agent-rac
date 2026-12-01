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
  useAssignTeamMember,
  useCreateTeam,
  useDeleteTeam,
  useRegisteredUsers,
  useRemoveTeamMember,
  useTeamMembers,
  useTeams,
  type Team,
} from "@/hooks/segmentation/usePermissions";

import { MemberPicker, type MemberRow } from "./MemberPicker";

/**
 * Refused by the backend (`team_registry.RESERVED_SLUGS`) — `default` is the
 * organisation's implicit team and `admins` grants administrator reach, so
 * the picker never offers them rather than letting a create fail after the
 * fact.
 */
const RESERVED_TEAM_IDS = new Set(["default", "admins"]);

function userLabel(user: { id: string; name: string | null; email: string | null }): string {
  if (user.name) return `${user.name} (${user.email ?? "no email"})`;
  return user.email ?? user.id;
}

/**
 * Calls the same `/api/ops/team/*` operations the public customer API
 * serves — there is no admin-only team endpoint (see `usePermissions.ts`).
 */
export function TeamsTab() {
  const teams = useTeams();
  const registeredUsers = useRegisteredUsers();
  const createMutation = useCreateTeam();
  const assignMutation = useAssignTeamMember();
  const removeMutation = useRemoveTeamMember();
  const deleteMutation = useDeleteTeam();
  const { toast } = useToast();

  const [createOpen, setCreateOpen] = useState(false);
  const [newTeamId, setNewTeamId] = useState("");
  const [newTeamName, setNewTeamName] = useState("");
  const [createError, setCreateError] = useState<string | null>(null);

  const [membersTarget, setMembersTarget] = useState<Team | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<Team | null>(null);
  const [deleteConfirmInput, setDeleteConfirmInput] = useState("");

  const memberRows = useTeamMembers(membersTarget?.team_id ?? null);

  const userLabelById = useMemo(() => {
    const map = new Map<string, string>();
    for (const u of registeredUsers.data ?? []) map.set(u.id, userLabel(u));
    return map;
  }, [registeredUsers.data]);

  const committedMembers: MemberRow[] = useMemo(
    () =>
      (memberRows.data ?? []).map((m) => ({
        type: "user",
        name: userLabelById.get(m.user_id) ?? m.user_id,
        key: m.user_id,
      })),
    [memberRows.data, userLabelById],
  );

  const pickerSource = useMemo(
    () => ({
      isLoading: registeredUsers.isLoading,
      groups: [
        {
          type: "user",
          label: "Users",
          items: (registeredUsers.data ?? []).map((u) => ({
            id: u.id,
            label: userLabelById.get(u.id) ?? u.id,
          })),
        },
      ],
    }),
    [registeredUsers.data, registeredUsers.isLoading, userLabelById],
  );

  function openCreate() {
    setNewTeamId("");
    setNewTeamName("");
    setCreateError(null);
    setCreateOpen(true);
  }

  function handleCreate() {
    const teamId = newTeamId.trim();
    const name = newTeamName.trim();
    if (!teamId || !name) {
      setCreateError("Team id and display name are both required.");
      return;
    }
    if (RESERVED_TEAM_IDS.has(teamId)) {
      setCreateError(`"${teamId}" is reserved and cannot be used as a team id.`);
      return;
    }
    setCreateError(null);
    createMutation.mutate(
      { team_id: teamId, name },
      {
        onSuccess: (result) => {
          toast({
            title: result.created ? "Team created" : "Team already existed",
            description: `${result.name} (${result.team_id})`,
          });
          setCreateOpen(false);
        },
        onError: (e: Error) => setCreateError(e.message),
      },
    );
  }

  function handleAddMembers(rows: MemberRow[]) {
    if (!membersTarget) return;
    const committedKeys = new Set(committedMembers.map((c) => c.key));
    for (const row of rows) {
      if (committedKeys.has(row.key)) continue;
      assignMutation.mutate(
        { team_id: membersTarget.team_id, user_id: row.key },
        {
          onError: (e: Error) =>
            toast({
              title: "Failed to add member",
              description: e.message,
              variant: "destructive",
            }),
        },
      );
    }
  }

  function handleRemoveMember(userId: string) {
    if (!membersTarget) return;
    removeMutation.mutate(
      { team_id: membersTarget.team_id, user_id: userId },
      {
        onError: (e: Error) =>
          toast({
            title: "Failed to remove member",
            description: e.message,
            variant: "destructive",
          }),
      },
    );
  }

  function handleDelete() {
    if (!deleteTarget) return;
    const target = deleteTarget;
    deleteMutation.mutate(
      { team_id: target.team_id },
      {
        onSuccess: () => {
          toast({
            title: "Team deleted",
            description: `"${target.name}" and its data were erased.`,
          });
          setDeleteTarget(null);
          setDeleteConfirmInput("");
        },
        onError: (e: Error) =>
          toast({ title: "Failed to delete team", description: e.message, variant: "destructive" }),
      },
    );
  }

  const deleteEnabled = deleteTarget !== null && deleteConfirmInput === deleteTarget.team_id;

  if (teams.isLoading) {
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
      <div className="flex items-start justify-between gap-4">
        <p className="text-sm text-muted-foreground max-w-2xl">
          Teams group users for document and corpus access. A team id is
          permanent — every access record points at it. You can rename the
          display name at any time.
        </p>
        <Button size="sm" onClick={openCreate}>
          New team
        </Button>
      </div>

      <div className="rounded-md border overflow-hidden">
        <Table>
          <TableHeader>
            <TableRow>
              <TableHead>Team id</TableHead>
              <TableHead>Name</TableHead>
              <TableHead>Members</TableHead>
              <TableHead className="text-right">Actions</TableHead>
            </TableRow>
          </TableHeader>
          <TableBody>
            {(teams.data ?? []).length === 0 ? (
              <TableRow>
                <TableCell colSpan={4} className="text-center text-muted-foreground py-8">
                  No teams yet.
                </TableCell>
              </TableRow>
            ) : (
              (teams.data ?? []).map((team) => (
                <TableRow key={team.team_id}>
                  <TableCell className="font-mono text-xs">{team.team_id}</TableCell>
                  <TableCell className="font-medium">{team.name}</TableCell>
                  <TableCell>
                    <Badge variant="secondary">{team.member_count}</Badge>
                  </TableCell>
                  <TableCell className="text-right space-x-2">
                    <Button size="sm" variant="outline" onClick={() => setMembersTarget(team)}>
                      Manage members
                    </Button>
                    <Button
                      size="sm"
                      variant="outline"
                      className="text-destructive hover:text-destructive"
                      onClick={() => {
                        setDeleteTarget(team);
                        setDeleteConfirmInput("");
                      }}
                    >
                      Delete
                    </Button>
                  </TableCell>
                </TableRow>
              ))
            )}
          </TableBody>
        </Table>
      </div>

      {/* Create team dialog */}
      <Dialog open={createOpen} onOpenChange={setCreateOpen}>
        <DialogContent>
          <DialogHeader>
            <DialogTitle>New team</DialogTitle>
          </DialogHeader>
          <div className="space-y-3 py-2">
            <div>
              <Label htmlFor="team-id">Team id</Label>
              <Input
                id="team-id"
                value={newTeamId}
                onChange={(e) => setNewTeamId(e.target.value)}
                placeholder="research"
                className="mt-1 font-mono"
              />
              <p className="text-xs text-muted-foreground mt-1">
                Permanent — every access record points at it. Cannot be changed after creation.
              </p>
            </div>
            <div>
              <Label htmlFor="team-name">Display name</Label>
              <Input
                id="team-name"
                value={newTeamName}
                onChange={(e) => setNewTeamName(e.target.value)}
                placeholder="Research"
                className="mt-1"
              />
              <p className="text-xs text-muted-foreground mt-1">Can be renamed at any time.</p>
            </div>
            {createError && (
              <div className="rounded-md border border-destructive/40 bg-destructive/5 p-2 text-sm text-destructive">
                {createError}
              </div>
            )}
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

      {/* Manage members dialog */}
      <Dialog
        open={membersTarget !== null}
        onOpenChange={(open) => {
          if (!open) setMembersTarget(null);
        }}
      >
        <DialogContent className="max-w-2xl max-h-[80vh] overflow-y-auto">
          <DialogHeader>
            <DialogTitle>Members — {membersTarget?.name}</DialogTitle>
          </DialogHeader>
          <div className="py-2">
            {memberRows.isLoading ? (
              <Skeleton className="h-32 w-full" />
            ) : (
              <MemberPicker
                members={committedMembers}
                onChange={handleAddMembers}
                source={pickerSource}
                searchPlaceholder="Search users…"
              />
            )}
          </div>
          <DialogFooter>
            <Button onClick={() => setMembersTarget(null)}>Done</Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Delete team dialog */}
      <Dialog
        open={deleteTarget !== null}
        onOpenChange={(open) => {
          if (!open) {
            setDeleteTarget(null);
            setDeleteConfirmInput("");
          }
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle className="text-destructive">Delete team</DialogTitle>
          </DialogHeader>
          <div className="space-y-3 py-2">
            <div className="rounded-lg border border-destructive/40 bg-destructive/5 p-4 space-y-3">
              <p className="text-sm text-muted-foreground">
                Deleting <span className="font-medium">{deleteTarget?.name}</span> destroys its
                corpora, documents and graphs. Irreversible. Type{" "}
                <span className="font-mono font-medium">{deleteTarget?.team_id}</span> below to
                enable the button.
              </p>
              <Input
                value={deleteConfirmInput}
                onChange={(e) => setDeleteConfirmInput(e.target.value)}
                placeholder={deleteTarget?.team_id}
                className="font-mono"
              />
            </div>
          </div>
          <DialogFooter>
            <Button variant="outline" onClick={() => setDeleteTarget(null)}>
              Cancel
            </Button>
            <Button
              variant="destructive"
              disabled={!deleteEnabled || deleteMutation.isPending}
              onClick={handleDelete}
            >
              {deleteMutation.isPending ? "Deleting…" : "Delete team and all its data"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
