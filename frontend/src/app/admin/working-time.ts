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
  return value ? JSON.parse(value) as WorkingTime | null : null;
}
