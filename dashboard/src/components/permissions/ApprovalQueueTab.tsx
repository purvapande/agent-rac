"use client";

import { useMemo, useState } from "react";
import { AlertCircle, Check, Clock, FileCode2, Pencil, ShieldAlert, X } from "lucide-react";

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
  useApproveGrant,
  useEditApproveGrant,
  useGrants,
  useRejectGrant,
} from "@/hooks/segmentation/usePermissions";
import { useToast } from "@/hooks/use-toast";
import type { GrantNode, RiskLevel } from "@/types/permissions";

const RISK_ORDER: Record<RiskLevel, number> = {
  critical: 0,
  high: 1,
  medium: 2,
  low: 3,
};

const RISK_META: Record<RiskLevel, { label: string; className: string }> = {
  critical: {
    label: "Critical",
    className:
      "border-red-700 bg-red-600 text-white hover:bg-red-700 dark:border-red-500 dark:bg-red-700",
  },
  high: {
    label: "High",
    className:
      "border-orange-300 bg-orange-100 text-orange-900 hover:bg-orange-100 dark:border-orange-800 dark:bg-orange-950 dark:text-orange-200",
  },
  medium: {
    label: "Medium",
    className:
      "border-amber-300 bg-amber-100 text-amber-900 hover:bg-amber-100 dark:border-amber-800 dark:bg-amber-950 dark:text-amber-200",
  },
  low: {
    label: "Low",
    className:
      "border-emerald-300 bg-emerald-100 text-emerald-900 hover:bg-emerald-100 dark:border-emerald-800 dark:bg-emerald-950 dark:text-emerald-200",
  },
};

const RISK_FILTER_OPTIONS: Array<{ value: RiskLevel | "all"; label: string }> = [
  { value: "all", label: "All risks" },
  { value: "critical", label: "Critical" },
  { value: "high", label: "High" },
  { value: "medium", label: "Medium" },
  { value: "low", label: "Low" },
];

type TtlMode = "indefinite" | "15m" | "1h" | "24h" | "custom";

const TTL_PRESETS: Array<{ mode: Exclude<TtlMode, "custom">; label: string; seconds?: number }> = [
  { mode: "indefinite", label: "Indefinite" },
  { mode: "15m", label: "15m", seconds: 900 },
  { mode: "1h", label: "1h", seconds: 3600 },
  { mode: "24h", label: "24h", seconds: 86400 },
];

function parseResource(resource: string): { category: string; key: string } {
  const idx = resource.indexOf(":");
  if (idx <= 0) {
    return { category: "resource", key: resource };
  }
  return {
    category: resource.slice(0, idx),
    key: resource.slice(idx + 1),
  };
}

function buildDurationPayload(
  mode: TtlMode,
  customUntil: string,
): { ttl_seconds?: number; effective_until?: string; error?: string } {
  if (mode === "indefinite") return {};
  if (mode === "custom") {
    const trimmed = customUntil.trim();
    if (!trimmed) {
      return { error: "Select a custom expiration date and time." };
    }
    const parsed = new Date(trimmed);
    if (Number.isNaN(parsed.getTime())) {
      return { error: "Enter a valid expiration date and time." };
    }
    return { effective_until: parsed.toISOString() };
  }
  const preset = TTL_PRESETS.find((p) => p.mode === mode);
  return preset?.seconds ? { ttl_seconds: preset.seconds } : {};
}

interface AgentProposalGroup {
  agentId: string;
  highestRisk: RiskLevel;
  grants: GrantNode[];
}

export function ApprovalQueueTab() {
  const grantsQuery = useGrants({ status: "proposed" });
  const approveMutation = useApproveGrant();
  const editApproveMutation = useEditApproveGrant();
  const rejectMutation = useRejectGrant();
  const { toast } = useToast();

  const [riskFilter, setRiskFilter] = useState<RiskLevel | "all">("all");
  const [bannerError, setBannerError] = useState<string | null>(null);

  // Approve dialog state
  const [approveTarget, setApproveTarget] = useState<GrantNode | null>(null);
  const [approveTtlMode, setApproveTtlMode] = useState<TtlMode>("indefinite");
  const [approveCustomUntil, setApproveCustomUntil] = useState("");
  const [approveError, setApproveError] = useState<string | null>(null);

  // Edit & Approve dialog state
  const [editTarget, setEditTarget] = useState<GrantNode | null>(null);
  const [editAction, setEditAction] = useState("");
  const [editResource, setEditResource] = useState("");
  const [editReasoning, setEditReasoning] = useState("");
  const [editTtlMode, setEditTtlMode] = useState<TtlMode>("indefinite");
  const [editCustomUntil, setEditCustomUntil] = useState("");
  const [editError, setEditError] = useState<string | null>(null);

  // Reject dialog state
  const [rejectTarget, setRejectTarget] = useState<GrantNode | null>(null);
  const [rejectReason, setRejectReason] = useState("");
  const [rejectError, setRejectError] = useState<string | null>(null);

  const allProposals = useMemo(() => grantsQuery.data ?? [], [grantsQuery.data]);

  const filteredProposals = useMemo(() => {
    if (riskFilter === "all") return allProposals;
    return allProposals.filter((g) => g.risk_level === riskFilter);
  }, [allProposals, riskFilter]);

  const groupedProposals: AgentProposalGroup[] = useMemo(() => {
    const byAgent = new Map<string, GrantNode[]>();
    for (const grant of filteredProposals) {
      const list = byAgent.get(grant.subject);
      if (list) {
        list.push(grant);
      } else {
        byAgent.set(grant.subject, [grant]);
      }
    }

    const groups: AgentProposalGroup[] = [];
    byAgent.forEach((grants, agentId) => {
      const sortedGrants = [...grants].sort((a, b) => {
        const riskDiff = RISK_ORDER[a.risk_level] - RISK_ORDER[b.risk_level];
        if (riskDiff !== 0) return riskDiff;
        return b.proposed_at.localeCompare(a.proposed_at);
      });
      groups.push({
        agentId,
        highestRisk: sortedGrants[0].risk_level,
        grants: sortedGrants,
      });
    });

    return groups.sort((a, b) => {
      const riskDiff = RISK_ORDER[a.highestRisk] - RISK_ORDER[b.highestRisk];
      if (riskDiff !== 0) return riskDiff;
      return a.agentId.localeCompare(b.agentId);
    });
  }, [filteredProposals]);

  function openApproveDialog(grant: GrantNode) {
    setApproveTarget(grant);
    setApproveTtlMode("indefinite");
    setApproveCustomUntil("");
    setApproveError(null);
    setBannerError(null);
  }

  function openEditDialog(grant: GrantNode) {
    setEditTarget(grant);
    setEditAction(grant.action);
    setEditResource(grant.resource);
    setEditReasoning(grant.reasoning ?? "");
    setEditTtlMode("indefinite");
    setEditCustomUntil("");
    setEditError(null);
    setBannerError(null);
  }

  function openRejectDialog(grant: GrantNode) {
    setRejectTarget(grant);
    setRejectReason("");
    setRejectError(null);
    setBannerError(null);
  }

  function handleConfirmApprove() {
    if (!approveTarget) return;
    const duration = buildDurationPayload(approveTtlMode, approveCustomUntil);
    if (duration.error) {
      setApproveError(duration.error);
      return;
    }
    setApproveError(null);
    const target = approveTarget;
    approveMutation.mutate(
      {
        grantId: target.grant_id,
        ttl_seconds: duration.ttl_seconds,
        effective_until: duration.effective_until,
      },
      {
        onSuccess: () => {
          toast({
            title: "Grant approved",
            description: `${target.subject} → ${target.action} on ${target.resource}`,
          });
          setApproveTarget(null);
        },
        onError: (e: Error) => {
          setApproveError(e.message);
          setBannerError(e.message);
          toast({
            title: "Failed to approve grant",
            description: e.message,
            variant: "destructive",
          });
        },
      },
    );
  }

  function handleConfirmEditApprove() {
    if (!editTarget) return;
    const action = editAction.trim();
    const resource = editResource.trim();
    if (!action || !resource) {
      setEditError("Action and resource are both required.");
      return;
    }
    const duration = buildDurationPayload(editTtlMode, editCustomUntil);
    if (duration.error) {
      setEditError(duration.error);
      return;
    }
    setEditError(null);
    const target = editTarget;
    const trimmedReasoning = editReasoning.trim();
    editApproveMutation.mutate(
      {
        grantId: target.grant_id,
        action,
        resource,
        ttl_seconds: duration.ttl_seconds,
        effective_until: duration.effective_until,
        reasoning: trimmedReasoning ? trimmedReasoning : undefined,
      },
      {
        onSuccess: () => {
          toast({
            title: "Grant edited and approved",
            description: `${target.subject} → ${action} on ${resource}`,
          });
          setEditTarget(null);
        },
        onError: (e: Error) => {
          setEditError(e.message);
          setBannerError(e.message);
          toast({
            title: "Failed to edit and approve grant",
            description: e.message,
            variant: "destructive",
          });
        },
      },
    );
  }

  function handleConfirmReject() {
    if (!rejectTarget) return;
    setRejectError(null);
    const target = rejectTarget;
    rejectMutation.mutate(
      {
        grantId: target.grant_id,
        reason: rejectReason.trim(),
      },
      {
        onSuccess: () => {
          toast({
            title: "Grant rejected",
            description: `${target.subject} → ${target.action} on ${target.resource}`,
          });
          setRejectTarget(null);
        },
        onError: (e: Error) => {
          setRejectError(e.message);
          setBannerError(e.message);
          toast({
            title: "Failed to reject grant",
            description: e.message,
            variant: "destructive",
          });
        },
      },
    );
  }

  if (grantsQuery.isLoading) {
    return (
      <div className="space-y-3" aria-label="Loading approval queue">
        {[1, 2, 3].map((i) => (
          <Skeleton key={i} className="h-24 w-full" />
        ))}
      </div>
    );
  }

  if (grantsQuery.isError) {
    return (
      <div
        role="alert"
        className="rounded-md border border-destructive/40 bg-destructive/5 p-4 flex items-center justify-between gap-4"
      >
        <div className="flex items-center gap-2 text-sm text-destructive">
          <AlertCircle className="h-4 w-4 shrink-0" />
          <span>{grantsQuery.error.message}</span>
        </div>
        <Button size="sm" variant="outline" onClick={() => grantsQuery.refetch()}>
          Retry
        </Button>
      </div>
    );
  }

  return (
    <div className="space-y-4">
      <div className="flex flex-wrap items-center justify-between gap-3">
        <div className="space-y-0.5">
          <p className="text-sm text-muted-foreground">
            Review proposed agent permissions before they take effect. Proposals are grouped by
            agent and ordered highest risk first.
          </p>
        </div>

        <div className="flex items-center gap-1.5" role="group" aria-label="Filter by risk level">
          {RISK_FILTER_OPTIONS.map((opt) => (
            <Button
              key={opt.value}
              size="sm"
              variant={riskFilter === opt.value ? "default" : "outline"}
              onClick={() => setRiskFilter(opt.value)}
            >
              {opt.label}
            </Button>
          ))}
        </div>
      </div>

      {bannerError && (
        <div
          role="alert"
          className="rounded-md border border-destructive/40 bg-destructive/5 px-3 py-2 flex items-center justify-between gap-3 text-sm text-destructive"
        >
          <div className="flex items-center gap-2">
            <AlertCircle className="h-4 w-4 shrink-0" />
            <span>{bannerError}</span>
          </div>
          <Button
            size="sm"
            variant="ghost"
            className="h-6 px-2 text-destructive"
            onClick={() => setBannerError(null)}
          >
            Dismiss
          </Button>
        </div>
      )}

      {allProposals.length === 0 ? (
        <div className="rounded-md border border-dashed py-12 text-center text-sm text-muted-foreground">
          No pending grant proposals
        </div>
      ) : groupedProposals.length === 0 ? (
        <div className="rounded-md border border-dashed py-10 text-center space-y-2">
          <p className="text-sm text-muted-foreground">
            No pending grant proposals match the selected risk filter.
          </p>
          <Button size="sm" variant="outline" onClick={() => setRiskFilter("all")}>
            Show all risks
          </Button>
        </div>
      ) : (
        <div className="space-y-4">
          {groupedProposals.map((group) => {
            const groupRisk = RISK_META[group.highestRisk];
            return (
              <section
                key={group.agentId}
                aria-label={`Proposals for ${group.agentId}`}
                className="rounded-md border bg-card overflow-hidden"
              >
                <div className="flex items-center justify-between gap-3 border-b bg-muted/40 px-4 py-2.5">
                  <div className="flex items-center gap-2.5">
                    <ShieldAlert className="h-4 w-4 text-muted-foreground" />
                    <span className="font-mono text-sm font-semibold">{group.agentId}</span>
                    <Badge variant="secondary">
                      {group.grants.length} {group.grants.length === 1 ? "proposal" : "proposals"}
                    </Badge>
                  </div>
                  <Badge className={groupRisk.className}>Highest: {groupRisk.label}</Badge>
                </div>

                <div className="divide-y">
                  {group.grants.map((grant) => {
                    const { category, key } = parseResource(grant.resource);
                    const risk = RISK_META[grant.risk_level];
                    return (
                      <div
                        key={grant.grant_id}
                        data-testid={`proposal-${grant.grant_id}`}
                        className="p-4 flex flex-col gap-3 md:flex-row md:items-start md:justify-between"
                      >
                        <div className="space-y-2 min-w-0 flex-1">
                          <div className="flex flex-wrap items-center gap-2">
                            <Badge className={risk.className}>{risk.label}</Badge>
                            <Badge variant="outline" className="uppercase tracking-wide text-[11px]">
                              {category}
                            </Badge>
                            <span className="font-mono text-sm font-medium break-all">{key}</span>
                            <Badge variant="secondary" className="font-mono">
                              {grant.action}
                            </Badge>
                            {grant.sensitivity && (
                              <Badge variant="outline" className="text-muted-foreground">
                                {grant.sensitivity}
                              </Badge>
                            )}
                          </div>

                          {grant.evidence && (
                            <div className="flex items-center gap-1.5 text-xs text-muted-foreground font-mono">
                              <FileCode2 className="h-3.5 w-3.5 shrink-0" />
                              <span>{grant.evidence}</span>
                            </div>
                          )}

                          {grant.reasoning && (
                            <p className="text-sm text-muted-foreground">{grant.reasoning}</p>
                          )}

                          <p className="text-xs text-muted-foreground">
                            Proposed by <span className="font-mono">{grant.proposed_by}</span>
                          </p>
                        </div>

                        <div className="flex flex-wrap items-center gap-2 shrink-0">
                          <Button
                            size="sm"
                            onClick={() => openApproveDialog(grant)}
                          >
                            <Check className="h-3.5 w-3.5 mr-1" />
                            Approve
                          </Button>
                          <Button
                            size="sm"
                            variant="outline"
                            onClick={() => openEditDialog(grant)}
                          >
                            <Pencil className="h-3.5 w-3.5 mr-1" />
                            Edit &amp; Approve
                          </Button>
                          <Button
                            size="sm"
                            variant="outline"
                            className="text-destructive hover:text-destructive"
                            onClick={() => openRejectDialog(grant)}
                          >
                            <X className="h-3.5 w-3.5 mr-1" />
                            Reject
                          </Button>
                        </div>
                      </div>
                    );
                  })}
                </div>
              </section>
            );
          })}
        </div>
      )}

      {/* Approve grant dialog */}
      <Dialog
        open={approveTarget !== null}
        onOpenChange={(open) => {
          if (!open) {
            setApproveTarget(null);
            setApproveError(null);
          }
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Approve grant</DialogTitle>
          </DialogHeader>
          {approveTarget && (
            <div className="space-y-4 py-2">
              <div className="rounded-md border bg-muted/30 p-3 space-y-1 text-sm">
                <div>
                  <span className="text-muted-foreground">Agent: </span>
                  <span className="font-mono font-medium">{approveTarget.subject}</span>
                </div>
                <div>
                  <span className="text-muted-foreground">Action: </span>
                  <span className="font-mono font-medium">{approveTarget.action}</span>
                </div>
                <div>
                  <span className="text-muted-foreground">Resource: </span>
                  <span className="font-mono font-medium break-all">{approveTarget.resource}</span>
                </div>
              </div>

              <div className="space-y-2">
                <Label className="flex items-center gap-1.5">
                  <Clock className="h-3.5 w-3.5" />
                  Duration
                </Label>
                <div className="flex flex-wrap gap-2" role="group" aria-label="Approval duration">
                  {TTL_PRESETS.map((preset) => (
                    <Button
                      key={preset.mode}
                      type="button"
                      size="sm"
                      variant={approveTtlMode === preset.mode ? "default" : "outline"}
                      onClick={() => {
                        setApproveTtlMode(preset.mode);
                        setApproveError(null);
                      }}
                    >
                      {preset.label}
                    </Button>
                  ))}
                  <Button
                    type="button"
                    size="sm"
                    variant={approveTtlMode === "custom" ? "default" : "outline"}
                    onClick={() => {
                      setApproveTtlMode("custom");
                      setApproveError(null);
                    }}
                  >
                    Custom
                  </Button>
                </div>

                {approveTtlMode === "custom" && (
                  <div className="pt-1">
                    <Label htmlFor="approve-custom-until">Expires at</Label>
                    <Input
                      id="approve-custom-until"
                      type="datetime-local"
                      value={approveCustomUntil}
                      onChange={(e) => setApproveCustomUntil(e.target.value)}
                      className="mt-1"
                    />
                  </div>
                )}
              </div>

              {approveError && (
                <div
                  role="alert"
                  className="rounded-md border border-destructive/40 bg-destructive/5 p-2 text-sm text-destructive"
                >
                  {approveError}
                </div>
              )}
            </div>
          )}
          <DialogFooter>
            <Button variant="outline" onClick={() => setApproveTarget(null)}>
              Cancel
            </Button>
            <Button onClick={handleConfirmApprove} disabled={approveMutation.isPending}>
              {approveMutation.isPending ? "Approving…" : "Confirm approve"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Edit & Approve dialog */}
      <Dialog
        open={editTarget !== null}
        onOpenChange={(open) => {
          if (!open) {
            setEditTarget(null);
            setEditError(null);
          }
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle>Edit &amp; Approve grant</DialogTitle>
          </DialogHeader>
          {editTarget && (
            <div className="space-y-3 py-2">
              <p className="text-xs text-muted-foreground">
                Narrow the proposed action or resource scope for{" "}
                <span className="font-mono font-medium text-foreground">{editTarget.subject}</span>.
                Widening a proposal is rejected by the server.
              </p>

              <div>
                <Label htmlFor="edit-grant-action">Action</Label>
                <Input
                  id="edit-grant-action"
                  value={editAction}
                  onChange={(e) => setEditAction(e.target.value)}
                  className="mt-1 font-mono"
                />
              </div>

              <div>
                <Label htmlFor="edit-grant-resource">Resource</Label>
                <Input
                  id="edit-grant-resource"
                  value={editResource}
                  onChange={(e) => setEditResource(e.target.value)}
                  className="mt-1 font-mono"
                />
              </div>

              <div>
                <Label htmlFor="edit-grant-reasoning">Reasoning (optional)</Label>
                <Input
                  id="edit-grant-reasoning"
                  value={editReasoning}
                  onChange={(e) => setEditReasoning(e.target.value)}
                  placeholder="Why this scope was narrowed"
                  className="mt-1"
                />
              </div>

              <div className="space-y-2">
                <Label className="flex items-center gap-1.5">
                  <Clock className="h-3.5 w-3.5" />
                  Duration
                </Label>
                <div
                  className="flex flex-wrap gap-2"
                  role="group"
                  aria-label="Edit approval duration"
                >
                  {TTL_PRESETS.map((preset) => (
                    <Button
                      key={preset.mode}
                      type="button"
                      size="sm"
                      variant={editTtlMode === preset.mode ? "default" : "outline"}
                      onClick={() => {
                        setEditTtlMode(preset.mode);
                        setEditError(null);
                      }}
                    >
                      {preset.label}
                    </Button>
                  ))}
                  <Button
                    type="button"
                    size="sm"
                    variant={editTtlMode === "custom" ? "default" : "outline"}
                    onClick={() => {
                      setEditTtlMode("custom");
                      setEditError(null);
                    }}
                  >
                    Custom
                  </Button>
                </div>

                {editTtlMode === "custom" && (
                  <div className="pt-1">
                    <Label htmlFor="edit-custom-until">Expires at</Label>
                    <Input
                      id="edit-custom-until"
                      type="datetime-local"
                      value={editCustomUntil}
                      onChange={(e) => setEditCustomUntil(e.target.value)}
                      className="mt-1"
                    />
                  </div>
                )}
              </div>

              {editError && (
                <div
                  role="alert"
                  className="rounded-md border border-destructive/40 bg-destructive/5 p-2 text-sm text-destructive"
                >
                  {editError}
                </div>
              )}
            </div>
          )}
          <DialogFooter>
            <Button variant="outline" onClick={() => setEditTarget(null)}>
              Cancel
            </Button>
            <Button onClick={handleConfirmEditApprove} disabled={editApproveMutation.isPending}>
              {editApproveMutation.isPending ? "Saving…" : "Save & Approve"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>

      {/* Reject dialog */}
      <Dialog
        open={rejectTarget !== null}
        onOpenChange={(open) => {
          if (!open) {
            setRejectTarget(null);
            setRejectError(null);
          }
        }}
      >
        <DialogContent>
          <DialogHeader>
            <DialogTitle className="text-destructive">Reject grant</DialogTitle>
          </DialogHeader>
          {rejectTarget && (
            <div className="space-y-3 py-2">
              <div className="rounded-md border bg-muted/30 p-3 space-y-1 text-sm">
                <div>
                  <span className="text-muted-foreground">Agent: </span>
                  <span className="font-mono font-medium">{rejectTarget.subject}</span>
                </div>
                <div>
                  <span className="text-muted-foreground">Permission: </span>
                  <span className="font-mono font-medium">
                    {rejectTarget.action} on {rejectTarget.resource}
                  </span>
                </div>
              </div>

              <div>
                <Label htmlFor="reject-reason">Rejection reason</Label>
                <Input
                  id="reject-reason"
                  value={rejectReason}
                  onChange={(e) => setRejectReason(e.target.value)}
                  placeholder="Excessive privilege — read-only access is sufficient"
                  className="mt-1"
                />
              </div>

              {rejectError && (
                <div
                  role="alert"
                  className="rounded-md border border-destructive/40 bg-destructive/5 p-2 text-sm text-destructive"
                >
                  {rejectError}
                </div>
              )}
            </div>
          )}
          <DialogFooter>
            <Button variant="outline" onClick={() => setRejectTarget(null)}>
              Cancel
            </Button>
            <Button
              variant="destructive"
              onClick={handleConfirmReject}
              disabled={rejectMutation.isPending}
            >
              {rejectMutation.isPending ? "Rejecting…" : "Confirm reject"}
            </Button>
          </DialogFooter>
        </DialogContent>
      </Dialog>
    </div>
  );
}
