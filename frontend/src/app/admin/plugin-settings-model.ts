import type { SettingsSchema } from "../../api/plugin-settings-types";
import { t, type MessageKey } from "../../i18n";
import { weekdays, type WorkingTime } from "./working-time";

export const workstationLogonPolicyKey = "workstations.logon_policy";
export const adExceptionsKey = "ad.service_account_exceptions";
export const fileExceptionsKey = "file_audit.excluded_accounts";

export function workstationLogonPolicy(value: unknown) {
  if (!value || typeof value !== "object") return null;
  const policy = value as { version: number; enabled?: boolean; policies: unknown[] };
  return Number.isInteger(policy.version) && Array.isArray(policy.policies) ? policy : null;
}

type CheckSentence = { sentence: MessageKey; fields: Record<string, string> };

export const checkSentences: Record<string, CheckSentence> = {
  password_age: { sentence: "pluginPage.checks.passwordAge", fields: { days: "ad.password_max_age_days" } },
  inactivity: { sentence: "pluginPage.checks.inactivity", fields: { days: "ad.inactivity_days" } },
  distributed_password_spray: {
    sentence: "pluginPage.checks.distributedReview",
    fields: {
      accounts: "windows_auth.distributed_min_accounts",
      sources: "windows_auth.distributed_min_sources",
      attempts: "windows_auth.distributed_max_failures_per_account",
      hours: "windows_auth.distributed_window_hours",
    },
  },
  "file-audit.out-of-hours": { sentence: "pluginPage.checks.file.outOfHours", fields: {} },
  "file-audit.acl-review": { sentence: "pluginPage.checks.file.aclReview", fields: {} },
  "file-audit.broad-write": { sentence: "pluginPage.checks.file.broadWrite", fields: {} },
  "file-audit.direct-user-rights": { sentence: "pluginPage.checks.file.directRights", fields: {} },
  "file-audit.disabled-account-rights": { sentence: "pluginPage.checks.file.disabledAccount", fields: {} },
  "file-audit.mass-read": { sentence: "pluginPage.checks.file.massRead", fields: {} },
  "file-audit.mass-write": { sentence: "pluginPage.checks.file.massWrite", fields: {} },
  "file-audit.mass-delete": { sentence: "pluginPage.checks.file.massDelete", fields: {} },
};

export const livePasswordChecks = [
  { code: "semantic.qw.password-spray", sentence: "pluginPage.checks.liveSpray", label: "pluginPage.checks.liveSprayLabel" },
  { code: "semantic.qw.password-brute-force", sentence: "pluginPage.checks.liveBrute", label: "pluginPage.checks.liveBruteLabel" },
] as const;

export function problemRuleCode(ruleId: string) {
  return ruleId === "file-audit.broad-write" ? "semantic.qw.file-acl-broad-write" : ruleId;
}

export function scheduleLabel(schedule: Pick<WorkingTime, "weekdays" | "start" | "end">) {
  const days = schedule.weekdays.slice().sort((a, b) => a - b);
  const label = (day: number) => t(`platformSettings.day.${weekdays[day]}`);
  const first = days[0], last = days.at(-1) ?? first;
  const interval = days.length > 2 && last - first + 1 === days.length
    ? `${label(first)}–${label(last)}` : days.map(label).join(", ");
  return `${interval} ${schedule.start}–${schedule.end}`;
}

export const schemaTypes = (node: SettingsSchema) => Array.isArray(node.type) ? node.type : [node.type];

/** Validate recursively before any PUT; the server remains authoritative. */
export function validSetting(value: unknown, node: SettingsSchema): boolean {
  const types = schemaTypes(node);
  const kind = value === null ? "null" : Array.isArray(value) ? "array" : typeof value;
  if (!types.includes(kind) && !(kind === "number" && types.includes("integer") && Number.isSafeInteger(value))) return false;
  if (node.enum && !node.enum.some((entry) => JSON.stringify(entry) === JSON.stringify(value))) return false;
  if (node.oneOf && node.oneOf.filter((branch) => validSetting(value, branch)).length !== 1) return false;
  if (typeof value === "number" && (!Number.isFinite(value) || (node.minimum !== undefined && value < node.minimum) || (node.maximum !== undefined && value > node.maximum))) return false;
  if (typeof value === "string") {
    const length = Array.from(value).length;
    if ((node.minLength !== undefined && length < node.minLength) || (node.maxLength !== undefined && length > node.maxLength)) return false;
    try { if (node.pattern && !new RegExp(node.pattern, "u").test(value)) return false; } catch { return false; }
  }
  if (Array.isArray(value)) {
    if ((node.minItems !== undefined && value.length < node.minItems) || (node.maxItems !== undefined && value.length > node.maxItems)) return false;
    if (node.uniqueItems && new Set(value.map((entry) => JSON.stringify(entry))).size !== value.length) return false;
    if (node.items && !value.every((entry) => validSetting(entry, node.items!))) return false;
  } else if (value !== null && typeof value === "object") {
    const record = value as Record<string, unknown>;
    if (node.required?.some((key) => !Object.hasOwn(record, key))) return false;
    if (node.additionalProperties === false && Object.keys(record).some((key) => !Object.hasOwn(node.properties ?? {}, key))) return false;
    if (Object.entries(node.properties ?? {}).some(([key, child]) => Object.hasOwn(record, key) && !validSetting(record[key], child))) return false;
  }
  return true;
}

export function initialSetting(node: SettingsSchema): unknown {
  if (node.default !== undefined) return node.default;
  if (node.enum) return node.enum[0];
  if (node.oneOf) return initialSetting(node.oneOf[0]);
  const types = schemaTypes(node);
  if (types.includes("object")) return Object.fromEntries(Object.entries(node.properties ?? {})
    .filter(([key]) => node.required?.includes(key)).map(([key, child]) => [key, initialSetting(child)]));
  if (types.includes("array")) return [];
  if (types.includes("boolean")) return false;
  if (types.includes("integer") || types.includes("number")) return node.minimum ?? 0;
  return "";
}
