import { createContext } from "react";

export type SidebarCounts = Record<string, number | undefined>;
export const SidebarCountsContext = createContext<(counts: SidebarCounts) => void>(() => {});
