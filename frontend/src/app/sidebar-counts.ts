import { createContext } from "react";

export type SidebarCounts = {
  search?: string;
  access?: object;
  counts?: Partial<Record<"problems" | "security-events" | "ad-report", number>>;
  adFailuresState?: "partial" | "stale";
  problemSearch?: { queue_view: "current"; domain?: number; scope?: "all"; collapse?: "off" };
  reportDomain?: number;
};
export const SidebarCountsContext = createContext<(counts: SidebarCounts) => void>(() => {});

export const confirmedSidebarCount = (value: unknown): number | undefined =>
  typeof value === "number" && Number.isSafeInteger(value) && value >= 0 ? value : undefined;

export type AdCounts = { domain: number; failed: number; total: number };

export function adStateSearch<T extends number | string>(domain: T, failed?: number): Record<string, T | "failed"> {
  return failed ? { domain, qualification: "failed" } : { domain };
}
