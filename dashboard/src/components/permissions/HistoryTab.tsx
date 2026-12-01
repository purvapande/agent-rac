"use client";

import { Fragment, useState, type FormEvent } from "react";
import {
  ChevronDown,
  ChevronRight,
  Clock,
  GitBranch,
  Play,
  ShieldAlert,
  ShieldCheck,
  ShieldX,
} from "lucide-react";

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
  useGrantHistory,
  useGrants,
  useRevokeGrant,
  useSimulateAccess,
} from "@/hooks/segmentation/usePermissions";
import type { GrantNode, GrantStatus, RiskLevel } from "@/types/permissions";

const STATUS_OPTIONS: Array<{ value: "all" | GrantStatus; label: string }> = [
  { value: "all", label: "All statuses" },
  { value: "proposed", label: "Proposed" },
  { value: "approved", label: "Approved" },
  { value: "rejected", label: "Rejected" },
  { value: "revoked", label: "Revoked" },
];

const SIMULATOR_ACTIONS = [
  "read",
  "propose",
  "execute",
  "write",
  "delete",
  "admin",
] as const;

function statusBadgeVariant(
  status: GrantStatus,
): "default" | "secondary" | "destructive" | "outline" {
  switch (status) {
    case "approved":
      return "default";
    case "proposed":
      return "secondary";
    case "rejected":
    case "revoked":
      return "destructive";
  }
}

function statusBadgeClass(status: GrantStatus): string {
  switch (status) {
    case "approved":
      return "bg-emerald-600 text-white hover:bg-emerald-600/90";
    case "proposed":
      return "bg-amber-100 text-amber-900 border-amber-300 hover:bg-amber-100";
    case "rejected":
      return "bg-rose-600 text-white hover:bg-rose-600/90";
    case "revoked":
      return "bg-slate-600 text-white hover:bg-slate-600/90";
  }
}

function riskBadgeClass(risk: RiskLevel): string {
  switch (risk) {
    case "low":
      return "border-emerald-300 bg-emerald-50 text-emerald-800";
    case "medium":
      return "border-amber-300 bg-amber-50 text-amber-800";
    case "high":
      return "border-orange-300 bg-orange-50 text-orange-800";
    case "critical":
      return "border-rose-300 bg-rose-50 text-rose-800";
  }
}

function formatEffectiveUntil(value: string | null): string {
  return value ?? "Indefinite";
}

function formatNullable(value: string | null): string {
  return value ?? "—";
}

interface GrantChainRowProps {
  grantId: string;
  colSpan: number;
}

function GrantChainRow({ grantId, colSpan }: GrantChainRowProps) {
  const history = useGrantHistory(grantId);

  return (
    <TableRow className="bg-muted/30 hover:bg-muted/30">
      <TableCell colSpan={colSpan} className="p-4">
        <div className="space-y-2">
          <div className="flex items-center gap-2 text-xs font-semibold uppercase tracking-wide text-muted-foreground">
            <GitBranch className="h-3.5 w-3.5" />
            <span>Supersedes Lineage (Oldest → Newest)</span>
          </div>

          {history.isLoading ? (
            <div className="space-y-2">
              <Skeleton className="h-8 w-full" />
              <Skeleton className="h-8 w-full" />
            </div>
          ) : history.isError ? (
            <div className="rounded-md border border-destructive/40 bg-destructive/5 p-2 text-xs text-destructive">
              Failed to load grant history:{" "}
              {history.error instanceof Error
                ? history.error.message
                : "Unknown error"}
            </div>
          ) : (history.data ?? []).length === 0 ? (
            <p className="text-xs text-muted-foreground">
              No history records found for this grant.
            </p>
          ) : (
            <ol className="space-y-2 border-l-2 border-border pl-4">
              {(history.data ?? []).map((item, idx) => {
                const isCurrent = item.grant_id === grantId;
                return (
                  <li
                    key={item.grant_id}
                    className="rounded-md border bg-background p-3 text-xs space-y-1"
                  >
                    <div className="flex flex-wrap items-center justify-between gap-2">
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono text-muted-foreground">
                          #{idx + 1}
                        </span>
                        <span className="font-mono font-medium">
                          {item.grant_id}
                        </span>
                        <Badge
                          variant={statusBadgeVariant(item.status)}
                          className={statusBadgeClass(item.status)}
                        >
                          {item.status}
                        </Badge>
                        {isCurrent && (
                          <Badge variant="outline">Selected</Badge>
                        )}
                      </div>
                      <span className="text-muted-foreground">
                        Approver:{" "}
                        <span className="font-mono text-foreground">
                          {formatNullable(item.approved_by)}
                        </span>
                      </span>
                    </div>
                    <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-muted-foreground">
                      <span>
                        Action:{" "}
                        <span className="font-mono text-foreground">
                          {item.action}
                        </span>
                      </span>
                      <span>
                        Resource:{" "}
                        <span className="font-mono text-foreground">
                          {item.resource}
                        </span>
                      </span>
                      <span>
                        Window:{" "}
                        <span className="font-mono text-foreground">
                          {formatNullable(item.effective_from)} →{" "}
                          {formatEffectiveUntil(item.effective_until)}
                        </span>
                      </span>
                    </div>
                  </li>
                );
              })}
            </ol>
          )}
        </div>
      </TableCell>
    </TableRow>
  );
}

/**
 * Temporal Grant History, Time-Travel Ledger, and Point-in-Time Access Simulator.
 */
export function HistoryTab() {
  const { toast } = useToast();

  // ── Ledger filter state ────────────────────────────────────────────────────
  const [statusFilter, setStatusFilter] = useState<"all" | GrantStatus>("all");
  const [subjectFilter, setSubjectFilter] = useState("");
  const [asOfFilter, setAsOfFilter] = useState("");
  const [expandedGrantIds, setExpandedGrantIds] = useState<Set<string>>(
    () => new Set(),
  );

  // ── Revoke dialog state ────────────────────────────────────────────────────
  const [revokeTarget, setRevokeTarget] = useState<GrantNode | null>(null);
  const [revokeReason, setRevokeReason] = useState("");

  // ── Simulator state ────────────────────────────────────────────────────────
  const [simAgent, setSimAgent] = useState("");
  const [simAction, setSimAction] = useState<string>("read");
  const [simResource, setSimResource] = useState("");
  const [simOnBehalfOf, setSimOnBehalfOf] = useState("");
  const [simAt, setSimAt] = useState("");
  const [simError, setSimError] = useState<string | null>(null);

  const grants = useGrants({
    status: statusFilter === "all" ? "" : statusFilter,
    subject: subjectFilter.trim() || undefined,
    as_of: asOfFilter.trim() || undefined,
  });

  const revokeMutation = useRevokeGrant();
  const simulateMutation = useSimulateAccess();

  const hasActiveFilters =
    statusFilter !== "all" ||
    subjectFilter.trim() !== "" ||
    asOfFilter.trim() !== "";

  function toggleExpanded(grantId: string) {
    setExpandedGrantIds((prev) => {
      const next = new Set(prev);
      if (next.has(grantId)) {
        next.delete(grantId);
      } else {
        next.add(grantId);
      }
      return next;
    });
  }

  function handleClearFilters() {
    setStatusFilter("all");
    setSubjectFilter("");
    setAsOfFilter("");
  }

  function handleConfirmRevoke() {
    if (!revokeTarget) return;
    const target = revokeTarget;
    revokeMutation.mutate(
      { grantId: target.grant_id, reason: revokeReason.trim() },
      {
        onSuccess: () => {
          toast({
            title: "Grant revoked",
            description: `${target.subject} (${target.action} on ${target.resource})`,
          });
          setRevokeTarget(null);
          setRevokeReason("");
        },
        onError: (e: Error) =>
          toast({
            title: "Failed to revoke grant",
            description: e.message,
            variant: "destructive",
          }),
      },
    );
  }

  function handleSimulate(e: FormEvent) {
    e.preventDefault();
    const agent = simAgent.trim();
    const resource = simResource.trim();
    if (!agent || !resource) {
      setSimError("Agent and resource are required to run a simulation.");
      return;
    }
    setSimError(null);
    simulateMutation.mutate(
      {
        agent,
        action: simAction,
        resource,
        on_behalf_of: simOnBehalfOf.trim() || null,
        at: simAt.trim() || null,
      },
      {
        onError: (err: Error) => setSimError(err.message),
      },
    );
  }

  const rows = grants.data ?? [];

  return (
    <div className="space-y-6">
      {/* ── Filterable Temporal Ledger ──────────────────────────────────── */}
      <section className="space-y-4">
        <div className="flex flex-wrap items-start justify-between gap-4">
          <div>
            <h2 className="text-base font-semibold">Temporal Grant Ledger</h2>
            <p className="text-sm text-muted-foreground max-w-2xl">
              Audit proposed, approved, rejected, and revoked permission grants.
              Supply an <span className="font-mono">as_of</span> timestamp to
              inspect the exact permission state at any point in time.
            </p>
          </div>
          {hasActiveFilters && (
            <Button variant="outline" size="sm" onClick={handleClearFilters}>
              Clear filters
            </Button>
          )}
        </div>

        <div className="grid grid-cols-1 gap-3 rounded-md border bg-muted/20 p-4 md:grid-cols-3">
          <div>
            <Label htmlFor="history-filter-status">Status</Label>
            <select
              id="history-filter-status"
              value={statusFilter}
              onChange={(e) =>
                setStatusFilter(e.target.value as "all" | GrantStatus)
              }
              className="mt-1 flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm shadow-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
            >
              {STATUS_OPTIONS.map((opt) => (
                <option key={opt.value} value={opt.value}>
                  {opt.label}
                </option>
              ))}
            </select>
          </div>

          <div>
            <Label htmlFor="history-filter-subject">Subject</Label>
            <Input
              id="history-filter-subject"
              value={subjectFilter}
              onChange={(e) => setSubjectFilter(e.target.value)}
              placeholder="agent:billing or user:alice"
              className="mt-1 font-mono text-sm"
            />
          </div>

          <div>
            <Label htmlFor="history-filter-as-of">
              As of (Time-Travel ISO-8601)
            </Label>
            <Input
              id="history-filter-as-of"
              value={asOfFilter}
              onChange={(e) => setAsOfFilter(e.target.value)}
              placeholder="2026-06-01T12:00:00Z"
              className="mt-1 font-mono text-sm"
            />
          </div>
        </div>

        {grants.isLoading ? (
          <div className="space-y-2">
            {[1, 2, 3].map((i) => (
              <Skeleton key={i} className="h-10 w-full" />
            ))}
          </div>
        ) : grants.isError ? (
          <div className="rounded-md border border-destructive/40 bg-destructive/5 p-3 text-sm text-destructive">
            Failed to load grants:{" "}
            {grants.error instanceof Error
              ? grants.error.message
              : "Unknown error"}
          </div>
        ) : (
          <div className="rounded-md border overflow-x-auto">
            <Table>
              <TableHeader>
                <TableRow>
                  <TableHead className="w-28">Chain</TableHead>
                  <TableHead>Subject</TableHead>
                  <TableHead>Action</TableHead>
                  <TableHead>Resource</TableHead>
                  <TableHead>Status</TableHead>
                  <TableHead>Risk</TableHead>
                  <TableHead>Effective From</TableHead>
                  <TableHead>Effective Until</TableHead>
                  <TableHead>Approved By</TableHead>
                  <TableHead>Revoked By</TableHead>
                  <TableHead className="text-right">Actions</TableHead>
                </TableRow>
              </TableHeader>
              <TableBody>
                {rows.length === 0 ? (
                  <TableRow>
                    <TableCell
                      colSpan={11}
                      className="py-8 text-center text-muted-foreground"
                    >
                      No grants match the current filters.
                    </TableCell>
                  </TableRow>
                ) : (
                  rows.map((grant) => {
                    const isExpanded = expandedGrantIds.has(grant.grant_id);
                    const hasChain = Boolean(
                      grant.supersedes || grant.superseded_by,
                    );
                    return (
                      <Fragment key={grant.grant_id}>
                        <TableRow>
                          <TableCell>
                            <Button
                              type="button"
                              size="sm"
                              variant={hasChain ? "secondary" : "ghost"}
                              className="h-7 px-2 text-xs gap-1"
                              aria-expanded={isExpanded}
                              aria-label={`${isExpanded ? "Hide" : "View"} chain for ${grant.grant_id}`}
                              onClick={() => toggleExpanded(grant.grant_id)}
                            >
                              {isExpanded ? (
                                <ChevronDown className="h-3.5 w-3.5" />
                              ) : (
                                <ChevronRight className="h-3.5 w-3.5" />
                              )}
                              <span>{isExpanded ? "Hide" : "History"}</span>
                            </Button>
                          </TableCell>
                          <TableCell className="font-mono text-xs">
                            {grant.subject}
                          </TableCell>
                          <TableCell className="font-mono text-xs">
                            {grant.action}
                          </TableCell>
                          <TableCell className="font-mono text-xs">
                            {grant.resource}
                          </TableCell>
                          <TableCell>
                            <Badge
                              variant={statusBadgeVariant(grant.status)}
                              className={statusBadgeClass(grant.status)}
                            >
                              {grant.status}
                            </Badge>
                          </TableCell>
                          <TableCell>
                            <Badge
                              variant="outline"
                              className={riskBadgeClass(grant.risk_level)}
                            >
                              {grant.risk_level}
                            </Badge>
                          </TableCell>
                          <TableCell className="font-mono text-xs whitespace-nowrap">
                            {formatNullable(grant.effective_from)}
                          </TableCell>
                          <TableCell className="font-mono text-xs whitespace-nowrap">
                            {formatEffectiveUntil(grant.effective_until)}
                          </TableCell>
                          <TableCell className="font-mono text-xs">
                            {formatNullable(grant.approved_by)}
                          </TableCell>
                          <TableCell className="font-mono text-xs">
                            {formatNullable(grant.revoked_by)}
                          </TableCell>
                          <TableCell className="text-right">
                            {grant.status === "approved" && (
                              <Button
                                type="button"
                                size="sm"
                                variant="outline"
                                className="text-destructive hover:text-destructive"
                                onClick={() => {
                                  setRevokeTarget(grant);
                                  setRevokeReason("");
                                }}
                              >
                                Revoke
                              </Button>
                            )}
                          </TableCell>
                        </TableRow>
                        {isExpanded && (
                          <GrantChainRow
                            grantId={grant.grant_id}
                            colSpan={11}
                          />
                        )}
                      </Fragment>
                    );
                  })
                )}
              </TableBody>
            </Table>
          </div>
        )}
      </section>

      {/* ── Point-in-Time Access Simulator ──────────────────────────────── */}
      <section className="rounded-lg border p-5 space-y-4">
        <div className="space-y-1">
          <div className="flex items-center gap-2">
            <Clock className="h-4 w-4 text-muted-foreground" />
            <h2 className="text-base font-semibold">
              Point-in-Time Access Simulator
            </h2>
          </div>
          <p className="text-sm text-muted-foreground">
            Test whether an agent is allowed to perform an action on a resource
            now or at a specific historical or future timestamp.
          </p>
        </div>

        <form onSubmit={handleSimulate} className="space-y-4">
          <div className="grid grid-cols-1 gap-3 md:grid-cols-2 lg:grid-cols-5">
            <div>
              <Label htmlFor="sim-agent">Agent</Label>
              <Input
                id="sim-agent"
                value={simAgent}
                onChange={(e) => setSimAgent(e.target.value)}
                placeholder="agent:billing"
                className="mt-1 font-mono text-sm"
              />
            </div>

            <div>
              <Label htmlFor="sim-action">Action</Label>
              <select
                id="sim-action"
                value={simAction}
                onChange={(e) => setSimAction(e.target.value)}
                className="mt-1 flex h-9 w-full rounded-md border border-input bg-background px-3 py-1 text-sm shadow-sm focus-visible:outline-none focus-visible:ring-1 focus-visible:ring-ring"
              >
                {SIMULATOR_ACTIONS.map((action) => (
                  <option key={action} value={action}>
                    {action}
                  </option>
                ))}
              </select>
            </div>

            <div>
              <Label htmlFor="sim-resource">Resource</Label>
              <Input
                id="sim-resource"
                value={simResource}
                onChange={(e) => setSimResource(e.target.value)}
                placeholder="dataset:invoices"
                className="mt-1 font-mono text-sm"
              />
            </div>

            <div>
              <Label htmlFor="sim-on-behalf-of">On Behalf Of (optional)</Label>
              <Input
                id="sim-on-behalf-of"
                value={simOnBehalfOf}
                onChange={(e) => setSimOnBehalfOf(e.target.value)}
                placeholder="user:alice"
                className="mt-1 font-mono text-sm"
              />
            </div>

            <div>
              <Label htmlFor="sim-at">Timestamp (optional)</Label>
              <Input
                id="sim-at"
                value={simAt}
                onChange={(e) => setSimAt(e.target.value)}
                placeholder="2026-06-01T12:00:00Z"
                className="mt-1 font-mono text-sm"
              />
            </div>
          </div>

          {simError && (
            <div className="flex items-center gap-2 rounded-md border border-destructive/40 bg-destructive/5 p-2.5 text-sm text-destructive">
              <ShieldAlert className="h-4 w-4 shrink-0" />
              <span>{simError}</span>
            </div>
          )}

          <div className="flex justify-end">
            <Button type="submit" disabled={simulateMutation.isPending}>
              <Play className="h-3.5 w-3.5 mr-1.5" />
              {simulateMutation.isPending ? "Simulating…" : "Run Simulation"}
            </Button>
          </div>
        </form>

        {simulateMutation.data && (
          <div
            data-testid="simulation-result"
            className="rounded-md border bg-muted/20 p-4 space-y-3"
          >
            <div className="flex flex-wrap items-center justify-between gap-2">
              <div className="flex items-center gap-2">
                {simulateMutation.data.allowed ? (
                  <Badge className="bg-emerald-600 text-white hover:bg-emerald-600 gap-1">
                    <ShieldCheck className="h-3.5 w-3.5" />
                    ALLOWED
                  </Badge>
                ) : (
                  <Badge variant="destructive" className="gap-1">
                    <ShieldX className="h-3.5 w-3.5" />
                    DENIED
                  </Badge>
                )}
                <span className="text-sm font-mono">
                  {simulateMutation.data.agent} →{" "}
                  {simulateMutation.data.action} on{" "}
                  {simulateMutation.data.resource}
                </span>
                {simulateMutation.data.on_behalf_of && (
                  <span className="text-xs text-muted-foreground">
                    (on behalf of{" "}
                    <span className="font-mono text-foreground">
                      {simulateMutation.data.on_behalf_of}
                    </span>
                    )
                  </span>
                )}
              </div>
              <span className="text-xs text-muted-foreground">
                Evaluated at:{" "}
                <span className="font-mono text-foreground">
                  {simulateMutation.data.at}
                </span>
              </span>
            </div>

            <div className="space-y-2">
              <h3 className="text-xs font-semibold uppercase tracking-wide text-muted-foreground">
                Matching Grants ({simulateMutation.data.matching_grants.length})
              </h3>
              {simulateMutation.data.matching_grants.length === 0 ? (
                <p className="text-xs text-muted-foreground">
                  No matching active grants at this timestamp.
                </p>
              ) : (
                <ul className="space-y-1.5">
                  {simulateMutation.data.matching_grants.map((g) => (
                    <li
                      key={g.grant_id}
                      className="flex flex-wrap items-center justify-between gap-2 rounded border bg-background px-3 py-2 text-xs"
                    >
                      <div className="flex flex-wrap items-center gap-2">
                        <span className="font-mono font-medium">
                          {g.grant_id}
                        </span>
                        <span className="font-mono text-muted-foreground">
                          {g.subject} · {g.action} · {g.resource}
                        </span>
                      </div>
                      <span className="font-mono text-muted-foreground">
                        {formatNullable(g.effective_from)} →{" "}
                        {formatEffectiveUntil(g.effective_until)}
                      </span>
                    </li>
                  ))}
                </ul>
              )}
            </div>
          </div>
        )}
      </section>

      {/* ── Revoke Grant Dialog ─────────────────────────────────────────── */}
      <Dialog
        open={revokeTarget !== null}
        onOpenChange={(open) => {
          if (!open) {
            setRevokeTarget(null);
            setRevokeReason("");
          }
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle className="text-destructive">Revoke grant</DialogTitle>
          </DialogHeader>
          <div className="space-y-3 py-2">
            <p className="text-sm text-muted-foreground">
              Revoking grant{" "}
              <span className="font-mono font-medium text-foreground">
                {revokeTarget?.grant_id}
              </span>{" "}
              immediately terminates{" "}
              <span className="font-mono font-medium text-foreground">
                {revokeTarget?.subject}
              </span>{" "}
              access ({revokeTarget?.action} on {revokeTarget?.resource}).
            </p>
            <div>
              <Label htmlFor="revoke-reason">Reason (optional)</Label>
              <Input
                id="revoke-reason"
                value={revokeReason}
                onChange={(e) => setRevokeReason(e.target.value)}
                placeholder="No longer required"
                className="mt-1"
              />
            </div>
          </div>
          <DialogFooter>
            <Button
              variant="outline"
              onClick={() => {
                setRevokeTarget(null);
                setRevokeReason("");
              }}
            >
              Cancel
            </Button>
            <Button
              variant="destructive"
              disabled={revokeMutation.isPending}
              onClick={handleConfirmRevoke}
            >
              {revokeMutation.isPending ? "Revoking…" : "Confirm revoke"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
