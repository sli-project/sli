import { ApiResponseError } from "../../api/client";
import type { NotificationKind, NotificationRuleKind, NotificationSeverity, NotificationWorkspace, SmtpSetup } from "../../api/notification-types";
import { SeverityBadge } from "../../design-system";
import { getLocale, t, type MessageKey } from "../../i18n";

export type Recipient = { channel: NotificationKind; recipient_user_id: number };
export type Options = {
  name: string; enabled: boolean; object_kind: NotificationRuleKind; minimum_severity: NotificationSeverity;
  categories: string[]; kinds: string[]; subtypes: string[]; domains: string[]; objects: string[];
  recipients: Recipient[]; schedule: "always" | "working_hours"; outside: "digest" | "critical_only";
  digest_time: string; reminder_hours?: number | null; escalation?: (Recipient & { minutes: number }) | null;
};
export type Rule = { legacy?: boolean; migrated?: boolean; id: string; revision: number; options: Options; fired_at?: string; smtp_failure_code?: string; smtp_failure_at?: string; problem_title?: string };
export type Catalog = { catalog: { kind: string; category: string }[]; subtypes: string[] };
export type Directory = {
  data: NotificationWorkspace; smtp?: SmtpSetup; selfUserId?: number; telegram: string;
};
export type Preview = { count: number; items: { time: string; problem_title: string; object?: string }[] };

export async function requestRules<T>(suffix: string, body?: (Options & { revision?: number }) | Template | { revision: number }, signal?: AbortSignal): Promise<T> {
  const response = await fetch("/api/v1/notification-rules" + suffix, {
    method: body ? "POST" : "GET", credentials: "same-origin", signal,
    headers: { Accept: "application/json", "Accept-Language": getLocale(), ...(body && { "Content-Type": "application/json" }) },
    body: body && JSON.stringify(body),
  });
  if (!response.ok) {
    if (response.status === 400 && suffix.startsWith("/templates")) {
      const data = await response.json().catch(() => null);
      if (typeof data?.macro === "string") throw new Error(t("notify.unknownMacro", { macro: data.macro }));
      throw new Error(t("notify.invalidTemplate"));
    }
    throw new ApiResponseError(response.status);
  }
  return response.json();
}

export type Template = { kind: string; language: "en" | "ru"; body: string };

export function migratedName(name: string) {
  const match = /^(Security problems|SLI failures) · (telegram|smtp|syslog|webhook)$/.exec(name);
  return match ? t(match[1] === "Security problems" ? "notify.publishedProblems" : "notify.failures")
    + " · " + channelLabel(match[2] as NotificationKind) : name;
}

export const ruleName = (rule: Rule) => rule.legacy || rule.migrated ? migratedName(rule.options.name) : rule.options.name;

export const saveRule = (item: Rule | null, options: Options) => item
  ? requestRules("/" + encodeURIComponent(item.id), { ...options, revision: item.revision })
  : requestRules("", options);
export const deleteRule = (item: Rule) =>
  requestRules("/" + encodeURIComponent(item.id) + "/delete", { revision: item.revision });
export const ruleError = (error: Error, fallback: MessageKey = "notify.ruleSaveFailed") =>
  t(error instanceof ApiResponseError && error.status === 409 ? "notify.conflict"
    : error instanceof ApiResponseError && error.status === 403 ? "notify.denied" : fallback);
export const channelLabel = (channel: NotificationKind) => t(`reports.v2.notifications.channels.columns.kind.labels.${channel}`);
export function catalogLabel(value: string, group = false) {
  const key = `notify.${group ? "category" : "kind"}.${value}` as MessageKey;
  const label = t(key);
  return label === key ? t("notify.unknownKind") : label;
}

export function choices({ smtp, selfUserId, telegram }: Directory, channel: NotificationKind) {
  if (channel === "smtp") return (smtp?.recipients ?? []).filter(row => row.mailbox)
    .map(row => ({ value: row.user_id, label: row.mailbox }));
  if (!selfUserId) return [];
  if (channel === "telegram") return telegram && telegram !== "—" ? [{ value: selfUserId, label: telegram }] : [];
  return [{ value: selfUserId, label: channelLabel(channel) }];
}
export function recipientLabel(directory: Directory, recipient: Recipient) {
  const channel = channelLabel(recipient.channel);
  const destination = choices(directory, recipient.channel).find(row => row.value === recipient.recipient_user_id);
  return destination && destination.label !== channel ? `${channel}: ${destination.label}` : channel;
}

export function ruleConditions(o: Options) {
  const kinds = [...o.categories.map(key => catalogLabel(key, true)), ...o.kinds.map(key => catalogLabel(key)),
    ...o.subtypes.map(key => catalogLabel(key))];
  return <>
    {o.object_kind === "system_status" && <>{t("notify.failures")} · </>}
    <SeverityBadge severity={o.minimum_severity} label={`≥ ${t(`shell.severity.${o.minimum_severity}`)}`}/>
    {" · "}{kinds.join(", ") || t("notify.allKinds").toLocaleLowerCase()}
    {" · "}{o.domains.join(", ") || t("notify.allDomains").toLocaleLowerCase()}
    {o.objects.length > 0 && " · " + o.objects.join(", ")}
  </>;
}
