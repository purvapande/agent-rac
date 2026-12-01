/**
 * Freshness profiles for TanStack Query.
 *
 * One named profile per kind of data. Hooks pick a profile rather than
 * re-deciding `staleTime` / `refetchInterval` per file — that's how the four
 * surfaces ended up with four different polling cadences.
 *
 * | Profile          | Use for                                                    |
 * |------------------|------------------------------------------------------------|
 * | staticRef        | Reference data that ~never changes mid-session             |
 * |                  | (permission graph, agent catalogue, dictionary metadata)   |
 * | slowList         | Lists you tab away from and back to                        |
 * |                  | (runs list, audit log historical, HITL queue list)         |
 * | liveProgress(on) | A running thing you're watching                            |
 * |                  | (run detail while running, KG extraction passes,           |
 * |                  | extraction status). Pass `false` once terminal.            |
 * | livePush(on)     | A running thing where push invalidation drives freshness.  |
 * |                  | The hook subscribes to an SSE stream and invalidates this  |
 * |                  | query on each event; the polling cadence is the safety net |
 * |                  | for Redis outage / dropped SSE only — much slower than     |
 * |                  | liveProgress (KG extraction events; see                    |
 * |                  | useExtractionStream in lib/knowledge_graph/stream.ts).     |
 * | userPrefs        | User-editable settings (model preference, tuning config,   |
 * |                  | credentials) — short cache, invalidate on mutation         |
 *
 * Global defaults (set in QueryProvider): `refetchOnWindowFocus: true`,
 * `refetchOnReconnect: true`. Profiles refine, they don't fight the global.
 */

// Deliberately NOT `Pick<UseQueryOptions, ...>`: every profile below is a
// plain literal value, never a function of `Query<TData, ...>`. Picking from
// the (unparameterized, so TData=unknown) library type pulls in the
// `StaleTimeFunction<unknown, ...>` variant, which then fails to unify when
// spread into any concretely-typed `useQuery<T>({ ...profile })` call.
type Slice = {
  staleTime?: number;
  gcTime?: number;
  refetchInterval?: number | false;
  refetchOnWindowFocus?: boolean;
};

export const staticRef: Slice = {
  staleTime: Number.POSITIVE_INFINITY,
  refetchInterval: false,
  refetchOnWindowFocus: false,
};

export const slowList: Slice = {
  staleTime: 30_000,
  refetchInterval: false,
};

export function liveProgress(isActive: boolean): Slice {
  return {
    staleTime: isActive ? 0 : 30_000,
    refetchInterval: isActive ? 2_000 : false,
  };
}

/**
 * Push-driven freshness profile. The SSE subscription
 * (``useExtractionStream``) calls ``queryClient.invalidateQueries``
 * on every event, so the cache is fresh within milliseconds of a
 * backend commit. The 30 s ``refetchInterval`` is purely a safety
 * net — it picks up changes if the SSE channel dropped silently
 * (Redis outage, BFF reconnect blocked by middleware, etc.). Pass
 * ``false`` once the watched thing reaches a terminal state.
 */
export function livePush(isActive: boolean): Slice {
  return {
    staleTime: isActive ? 0 : 30_000,
    refetchInterval: isActive ? 30_000 : false,
  };
}

export const userPrefs: Slice = {
  staleTime: 5_000,
};
