import { plural, t, type MessageKey } from "./index";
import { ru } from "./ru";
import dateParams from "../../../config/i18n/date-params.json";
import { formatDateTime } from "../shared/date-time";

export type ApiMessage = {
  code: string;
  params: Record<string, string | number>;
  text?: string;
  rendered?: boolean;
};

/** Prefer the current UI language, keeping server text for codes from newer servers. */
export function resolveMessage(value: unknown, fallback = "", timeZone?: string): string {
  if (!value || typeof value !== "object") return fallback;
  const message = value as Partial<ApiMessage>;
  if (typeof message.code !== "string") return fallback;
  const params = message.params && typeof message.params === "object"
    ? Object.fromEntries(Object.entries(message.params).filter(([, value]) => typeof value === "string" || typeof value === "number")) : {};
  const t109 = /^security\.problems\.presentation\.t109\.(?:agent-tamper|audit-disabled|security-log-cleared)\.(what|next)$/.exec(message.code);
  const actor = String(params.actor ?? "").trim();
  const hasActor = actor !== "" && actor !== "-" && actor !== "—";
  if (message.rendered === true && typeof message.text === "string" &&
      !(t109 && !hasActor && message.text.includes("{actor}"))) return message.text;
  let code = message.code;
  if (t109?.[1] === "what" && hasActor) code += "_with_actor";
  if (t109?.[1] === "next" && !hasActor) code += "_without_names";
  if (!Object.hasOwn(ru, code)) return typeof message.text === "string" ? message.text : fallback;
  if (code === "reports.v2.ad.infrastructure.controls.password.maximum_age.expected" && /^\d+$/.test(String(params.days))) {
    const days = Number(params.days);
    const form = plural(days, { one: "one", few: "few", many: "many" });
    const limit = t(`reports.ad.state.days.${form}` as MessageKey, { count: days });
    return days === 1 ? limit : `1–${limit}`;
  }
  if (code === "reports.v2.ad.infrastructure.controls.password.history_length.finding" && /^\d+$/.test(String(params.value))) {
    const form = plural(Number(params.value), { one: "one", few: "few", many: "many" });
    return t(`reports.ad.state.history.${form}` as MessageKey, params);
  }
  const formats = (dateParams as Record<string, Record<string, string>>)[code];
  for (const [name, kind] of Object.entries(formats ?? {})) {
    if (message.params && Object.hasOwn(message.params, name)) {
      const raw = message.params[name];
      const value = typeof raw === "string" && (kind === "date" || /(?:Z|[+-]\d{2}:\d{2})$/i.test(raw)) ? raw : null;
      // A working-hours explanation names the policy zone beside the date;
      // translating it into the viewer's zone would change the explanation.
      const zone = kind === "local_datetime" ? String(message.params.timezone ?? "invalid:—") : timeZone;
      params[name] = formatDateTime(value, zone, { withTime: kind !== "date" });
    }
  }
  return t(code as MessageKey, params);
}

/** Apply explicit report presentation envelopes, leaving source fields intact. */
export function resolvePresentation<T>(value: T, timeZone?: string): T {
  if (Array.isArray(value)) {
    const result = value.map((item) => resolvePresentation(item, timeZone));
    return (result.some((item, index) => item !== value[index]) ? result : value) as T;
  }
  if (!value || typeof value !== "object") return value;
  const record = value as Record<string, unknown>;
  const result = Object.fromEntries(Object.entries(record).map(([key, item]) => [key, resolvePresentation(item, timeZone)]));
  if (record.presentation_messages && typeof record.presentation_messages === "object") {
    for (const [field, envelope] of Object.entries(record.presentation_messages)) {
      result[field] = resolveMessage(envelope, typeof record[field] === "string" ? record[field] : "", timeZone);
    }
  }
  if (record.labels_messages && typeof record.labels_messages === "object") {
    const labels = record.labels as Record<string, string> | undefined;
    result.labels = Object.fromEntries(Object.entries(record.labels_messages).map(([key, envelope]) => [key, resolveMessage(envelope, labels?.[key] ?? key)]));
  }
  if (Array.isArray(record.entity_messages)) {
    result.entity_text = record.entity_messages.map((item) => typeof item === "string" ? item : resolveMessage(item)).join(", ") || null;
  }
  return (Object.entries(result).some(([key, item]) => item !== record[key]) ? result : value) as T;
}
