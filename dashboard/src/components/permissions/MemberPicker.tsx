"use client";

import { ChevronRight } from "lucide-react";
import { useMemo, useState } from "react";

import { Badge } from "@/components/ui/badge";
import { Button } from "@/components/ui/button";
import { Input } from "@/components/ui/input";
import { Label } from "@/components/ui/label";
import { Skeleton } from "@/components/ui/skeleton";
import { useAvailableResources } from "@/hooks/segmentation/usePermissions";
import { cn } from "@/lib/utils";

export const MEMBER_TYPE_LABELS: Record<string, string> = {
  table: "Database Table",
  database: "Database",
  code_path: "Source Code",
  script: "Script",
  tool: "Tool",
};

export const MEMBER_TYPE_ORDER = [
  "table",
  "database",
  "code_path",
  "script",
  "tool",
] as const;

export function memberKeyFromParts(type: string, name: string): string {
  const prefixes: Record<string, string> = {
    table: "table/",
    database: "db/",
    code_path: name.endsWith("/") ? "" : "",
    script: "script/",
    tool: "tool/",
  };
  if (type === "code_path") {
    // code_path names already come with "src/" prefix from the discovery endpoint
    return name.endsWith("/") ? name : `${name}/`;
  }
  return `${prefixes[type] ?? ""}${name}`;
}

export interface MemberRow {
  type: string;
  name: string;
  key: string;
}

/** One selectable option within a group: an identity (`id`) plus what a user reads and searches (`label`). */
export interface MemberPickerItem {
  id: string;
  label: string;
}

/** One labelled, collapsible section of the picker (e.g. a resource type, or "Users"). */
export interface MemberPickerGroup {
  type: string;
  label: string;
  items: MemberPickerItem[];
}

/**
 * Overrides the picker's data source. Default (omitted) mode is the
 * resource-group case — types table/database/code_path/script/tool off
 * `useAvailableResources()`. Any other caller (e.g. TeamsTab picking users)
 * supplies its own groups instead of a second copy of this search+checklist UI.
 */
export interface MemberPickerSource {
  isLoading: boolean;
  groups: MemberPickerGroup[];
  emptyMessage?: (type: string, hasSearch: boolean) => string;
}

function defaultEmptyMessage(type: string, hasSearch: boolean): string {
  if (type === "tool") return "No integrations connected yet";
  return hasSearch ? "No matches" : "None available";
}

export function MemberPicker({
  members,
  onChange,
  source,
  searchPlaceholder = "Search resources…",
}: {
  members: MemberRow[];
  onChange: (rows: MemberRow[]) => void;
  /** Overrides the resource-group data source — see `MemberPickerSource`. */
  source?: MemberPickerSource;
  searchPlaceholder?: string;
}) {
  // Skipped entirely once `source` is supplied — a team-member picker has no
  // business fetching the resource-group catalogue.
  const available = useAvailableResources(source === undefined);
  const [search, setSearch] = useState<string>("");
  const [pendingKeys, setPendingKeys] = useState<Set<string>>(new Set());

  const resolved: MemberPickerSource = useMemo(() => {
    if (source) return source;
    const options = available.data ?? {};
    return {
      isLoading: available.isLoading,
      groups: MEMBER_TYPE_ORDER.map((type) => ({
        type,
        label: MEMBER_TYPE_LABELS[type],
        items: (options[type] ?? []).map((name) => ({
          id: memberKeyFromParts(type, name),
          label: name,
        })),
      })),
    };
  }, [source, available.isLoading, available.data]);

  const emptyMessage = resolved.emptyMessage ?? defaultEmptyMessage;

  const [expandedTypes, setExpandedTypes] = useState<Set<string>>(
    () => new Set(resolved.groups.map((g) => g.type)),
  );

  const keyToMeta = useMemo(() => {
    const map = new Map<string, { type: string; name: string }>();
    for (const group of resolved.groups) {
      for (const item of group.items) {
        map.set(item.id, { type: group.type, name: item.label });
      }
    }
    return map;
  }, [resolved.groups]);

  const committedKeys = useMemo(() => new Set(members.map((m) => m.key)), [members]);

  const filteredGroups = useMemo(() => {
    const q = search.toLowerCase().trim();
    return resolved.groups.map(({ type, label, items }) => ({
      type,
      label,
      items: q ? items.filter((i) => i.label.toLowerCase().includes(q)) : items,
    }));
  }, [resolved.groups, search]);

  const togglePending = (key: string) => {
    if (committedKeys.has(key)) return;
    setPendingKeys((prev) => {
      const next = new Set(prev);
      if (next.has(key)) next.delete(key);
      else next.add(key);
      return next;
    });
  };

  const toggleType = (type: string) => {
    setExpandedTypes((prev) => {
      const next = new Set(prev);
      if (next.has(type)) next.delete(type);
      else next.add(type);
      return next;
    });
  };

  const handleAdd = () => {
    if (pendingKeys.size === 0) return;
    const newRows: MemberRow[] = [];
    for (const key of Array.from(pendingKeys)) {
      if (committedKeys.has(key)) continue;
      const meta = keyToMeta.get(key);
      if (meta) newRows.push({ ...meta, key });
    }
    onChange([...members, ...newRows]);
    setPendingKeys(new Set());
  };

  const handleRemove = (key: string) => {
    onChange(members.filter((m) => m.key !== key));
  };

  return (
    <div className="space-y-3">
      <Label>Members</Label>

      {/* Committed members list */}
      {members.length > 0 && (
        <div className="space-y-1">
          {members.map((m) => (
            <div
              key={m.key}
              className="flex items-center gap-2 rounded-md border border-input px-3 py-1.5 text-sm"
            >
              <Badge variant="outline" className="text-xs shrink-0">
                {resolved.groups.find((g) => g.type === m.type)?.label ??
                  MEMBER_TYPE_LABELS[m.type] ??
                  m.type}
              </Badge>
              <span className="font-mono text-xs flex-1 truncate">{m.name}</span>
              <button
                type="button"
                onClick={() => handleRemove(m.key)}
                className="text-muted-foreground hover:text-destructive text-xs ml-auto shrink-0"
              >
                ✕
              </button>
            </div>
          ))}
        </div>
      )}

      {/* Picker panel */}
      <div className="rounded-md border border-input">
        {/* Search bar */}
        <div className="p-2 border-b border-input">
          <Input
            placeholder={searchPlaceholder}
            value={search}
            onChange={(e) => setSearch(e.target.value)}
            className="h-8 text-sm"
          />
        </div>

        {/* Grouped scrollable list */}
        <div className="max-h-64 overflow-y-auto divide-y divide-border">
          {resolved.isLoading ? (
            <Skeleton className="h-32 m-2" />
          ) : (
            <>
              {filteredGroups.map(({ type, label, items }) => (
                <div key={type}>
                  <button
                    type="button"
                    onClick={() => toggleType(type)}
                    className="w-full flex items-center justify-between px-3 py-2 text-xs font-semibold uppercase tracking-wide text-muted-foreground hover:bg-muted/50 transition-colors"
                  >
                    <span className="flex items-center gap-1.5">
                      <ChevronRight
                        className={cn(
                          "h-3 w-3 transition-transform",
                          expandedTypes.has(type) && "rotate-90",
                        )}
                      />
                      {label}
                    </span>
                    <span className="font-mono">{items.length || "—"}</span>
                  </button>

                  {expandedTypes.has(type) && items.length > 0 && (
                    <div className="pb-1">
                      {items.map((item) => {
                        const isCommitted = committedKeys.has(item.id);
                        const isPending = pendingKeys.has(item.id);
                        return (
                          <label
                            key={item.id}
                            className={cn(
                              "flex items-center gap-2.5 px-4 py-1.5 text-sm cursor-pointer hover:bg-muted/40 transition-colors",
                              isCommitted && "opacity-40 cursor-not-allowed",
                            )}
                          >
                            <input
                              type="checkbox"
                              checked={isPending || isCommitted}
                              disabled={isCommitted}
                              onChange={() => togglePending(item.id)}
                              className="h-3.5 w-3.5 cursor-pointer"
                            />
                            <span className="font-mono text-xs truncate">{item.label}</span>
                            {isCommitted && (
                              <Badge variant="outline" className="text-[10px] ml-auto shrink-0">
                                added
                              </Badge>
                            )}
                          </label>
                        );
                      })}
                    </div>
                  )}

                  {expandedTypes.has(type) && items.length === 0 && (
                    <p className="px-4 py-2 text-xs text-muted-foreground italic">
                      {emptyMessage(type, !!search)}
                    </p>
                  )}
                </div>
              ))}

              {search && filteredGroups.every((g) => g.items.length === 0) && (
                <p className="px-4 py-4 text-sm text-muted-foreground text-center">
                  No resources match &ldquo;{search}&rdquo;
                </p>
              )}
            </>
          )}
        </div>

        {/* Footer */}
        <div className="flex items-center justify-between px-3 py-2 border-t border-input bg-muted/30">
          <span className="text-xs text-muted-foreground">
            {pendingKeys.size > 0 ? `${pendingKeys.size} selected` : "Select resources above"}
          </span>
          <Button
            type="button"
            size="sm"
            variant="outline"
            onClick={handleAdd}
            disabled={pendingKeys.size === 0}
          >
            Add{pendingKeys.size > 0 ? ` (${pendingKeys.size})` : ""}
          </Button>
        </div>
      </div>
    </div>
  );
}
