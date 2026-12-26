import { useCallback, useSyncExternalStore } from "react";
import { useQueryClient, type QueryClient } from "@tanstack/react-query";
import { api, ApiResponseError, type SetupStatus } from "../../api/client";
import { useAgentSetup } from "./agent-state";

type Access = Awaited<ReturnType<typeof api.v4Access>> | undefined;
export const statusGrant = (access: Access) =>
  ["system-status", access?.subject?.type, access?.subject?.id, access?.evaluated_at_utc] as const;

// The shell keeps its client and access decision across navigation. Keep only the
// current decision's denial flags per client. Payloads still leave with the page.
type StatusDecision = { key: string; setup?: true; age?: true };
export const statusDecisions = new WeakMap<QueryClient, StatusDecision>();

export async function statusResource<T>(client: QueryClient, key: string, resource: "setup" | "age",
  queryKey: readonly unknown[], read: () => Promise<T>):
  Promise<{ denied: true; value?: never } | { denied: false; value: T }> {
  let decision = statusDecisions.get(client);
  if (decision?.key !== key) {
    decision = { key };
    statusDecisions.set(client, decision);
  }
  if (decision.setup || decision[resource]) return { denied: true };
  try {
    const value = await read();
    // A superseded request can finish after the denial or a change of subject.
    if (decision.setup || decision[resource] || statusDecisions.get(client) !== decision) return { denied: true };
    return { denied: false, value };
  } catch (error) {
    if (!(error instanceof ApiResponseError && error.status === 403)) throw error;
    decision[resource] = true;
    // A superseded fetch no longer notifies the observer. Replace only this page's
    // matching cached result, even if its replacement request is still in flight.
    if (statusDecisions.get(client) === decision) {
      client.setQueriesData({ queryKey, exact: true }, { denied: true });
    }
    return { denied: true };
  }
}

// Only the page owns the scoped request and its polling interval. The header
// watches its result without keeping that query alive across navigation.
export function useHeaderAgentCollection(access: Access, onStatusPage: boolean) {
  const client = useQueryClient();
  const allowed = Boolean(access?.platform_owner || access?.capabilities.includes("access.manage"));
  const grant = statusGrant(access);
  const key = JSON.stringify(grant);
  const subscribe = useCallback((notify: () => void) => client.getQueryCache().subscribe(notify), [client]);
  const current = useSyncExternalStore(subscribe, () => {
    if (!allowed) return;
    const decision = statusDecisions.get(client);
    if (decision?.key === key && decision.setup) return "denied" as const;
    if (!onStatusPage || decision?.key !== key) return;
    const state = client.getQueryState<{ denied: boolean; value?: SetupStatus }>(["setup-status", ...grant]);
    return state?.status === "success" && !state.data?.denied ? state.data?.value?.agent_collection : undefined;
  });
  const other = useAgentSetup(allowed && !onStatusPage && current !== "denied");
  if (!allowed || current === "denied") return;
  if (onStatusPage) return current;
  return other.isError ? undefined : other.data?.agent_collection;
}
