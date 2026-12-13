import type { PlatformSetting } from "../../api/client";

export const workingTimeKey = "security.working_time";
export const workingTimeSection = "working-time";
export const workingTimeHref = `/app/settings#${workingTimeSection}`;
export const weekdays = ["mon", "tue", "wed", "thu", "fri", "sat", "sun"] as const;

export type WorkingTime = {
  timezone: string;
  weekdays: number[];
  start: string;
  end: string;
  excluded_dates: string[];
  exceptions: unknown[];
};

export function effectiveWorkingTime(items: Pick<PlatformSetting, "key" | "value">[] | undefined): WorkingTime | null {
  const value = items?.find(item => item.key === workingTimeKey)?.value;
  if (!value) return null;
  try {
    const parsed = JSON.parse(value) as Partial<WorkingTime> | null;
    if (!parsed || typeof parsed !== "object") return null;
    return {
      timezone: typeof parsed.timezone === "string" ? parsed.timezone : "",
      weekdays: Array.isArray(parsed.weekdays)
        ? parsed.weekdays.filter((day): day is number => Number.isInteger(day) && day >= 0 && day <= 6)
        : [],
      start: typeof parsed.start === "string" ? parsed.start : "",
      end: typeof parsed.end === "string" ? parsed.end : "",
      excluded_dates: Array.isArray(parsed.excluded_dates) ? parsed.excluded_dates : [],
      exceptions: Array.isArray(parsed.exceptions) ? parsed.exceptions : [],
    };
  } catch {
    return null;
  }
}
