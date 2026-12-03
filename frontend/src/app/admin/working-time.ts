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

export function readWorkingTime(value: string | undefined): WorkingTime | null {
  return value ? JSON.parse(value) as WorkingTime | null : null;
}
