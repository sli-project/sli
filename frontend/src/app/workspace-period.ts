import { createContext, useContext } from "react";
import { periodBounds, type PeriodPreset, type PeriodValue } from "../design-system";
import { isPeriodBoundary } from "../design-system/PeriodPicker";
import { localDateTimeToUtc, type DisplayTimeZone } from "../shared/date-time";

const problems = "/report/security.problems";
const routes = new Set(["/", problems, "/report/security.events.chains", "/report/events.journal"]);
const calendarDay = /^\d{4}-\d{2}-\d{2}$/;
export const workspacePeriodPresets: PeriodPreset[] = ["2h", "24h", "7d", "30d", "90d", "custom"];
export const defaultWorkspacePeriod: PeriodValue = { preset: "24h" };
export const WorkspacePeriodContext = createContext<{ period: PeriodValue; setPeriod: (period: PeriodValue) => void } | null>(null);
export const useWorkspacePeriod = () => useContext(WorkspacePeriodContext);

export function readWorkspacePeriod(path: string, search: string, zone: DisplayTimeZone): PeriodValue | undefined {
  if (!routes.has(path)) return;
  const query = new URLSearchParams(search);
  const preset = workspacePeriodPresets.find((value) => value === query.get("period"));
  if (preset && preset !== "custom") return { preset };
  const problemsPage = path === problems || path === "/";
  const from = query.get("from") ?? (problemsPage ? query.get("time_from") : null);
  const to = query.get("to") ?? (problemsPage ? query.get("time_to") : null);
  if (!from || !to || (!preset && !problemsPage)) return;
  if (calendarDay.test(from) && calendarDay.test(to))
    return isPeriodBoundary(from, "date") && isPeriodBoundary(to, "date") && from <= to ? { preset: "custom", from, to } : undefined;
  const start = localDateTimeToUtc(from, zone);
  const end = localDateTimeToUtc(to, zone);
  if (start && end && start < end) return { preset: "custom", from: start, to: end };
}

export function workspacePeriodSearch(path: string, period: PeriodValue, zone: DisplayTimeZone, now?: Date) {
  if (!routes.has(path)) return undefined;
  const search: Record<string, string> = { period: period.preset };
  if (period.preset === "custom" && period.from && period.to) {
    search.from = period.from;
    search.to = period.to;
  }
  if (path === problems) {
    // The queue currently reads its absolute window under the legacy names.
    const { from, to } = search;
    if (from && to && isPeriodBoundary(from, "date") && isPeriodBoundary(to, "date")) {
      const next = new Date(Date.parse(to) + 86_400_000).toISOString().slice(0, 10);
      const start = localDateTimeToUtc(`${from}T00:00`, zone);
      const end = localDateTimeToUtc(`${next}T00:00`, zone);
      if (start && end) Object.assign(search, { time_from: start, time_to: end });
    } else if (from && to) {
      const start = localDateTimeToUtc(from, zone);
      const end = localDateTimeToUtc(to, zone);
      if (start && end && start < end) Object.assign(search, { time_from: start, time_to: end });
    } else {
      const bounds = periodBounds(period, now);
      if (bounds) Object.assign(search, { time_from: bounds.from, time_to: bounds.to });
    }
  }
  return search;
}
