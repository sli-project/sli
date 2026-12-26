import { t, type MessageKey } from "../../i18n";
import { reportAuditSubcategory } from "../../plugins/ad/gpo-audit-setting";

const labels = (key: string) => t(`reports.domain_changes.${key}` as MessageKey);
const sentence = (phrase: string) => phrase.charAt(0).toLowerCase() + phrase.slice(1);

export function auditChange(value: string, named = false) {
  const codes = new Set(value.split(/[\s,;]+/).filter(Boolean));
  if (!codes.size || [...codes].some((code) => !/^%%84(?:48|49|50|51)$/.test(code))) return "";
  if (!named && codes.size === 2 && codes.has("%%8449") && codes.has("%%8451")) return labels("audit_both");
  if (!named && codes.size === 2 && codes.has("%%8448") && codes.has("%%8450")) return labels("audit_none");
  return [
    ["%%8448", "%%8449", "audit_success_removed", "audit_success"],
    ["%%8450", "%%8451", "audit_failure_removed", "audit_failure"],
  ].flatMap(([off, on, removed, added]) => {
    if (codes.has(off) === codes.has(on)) return [];
    if (!named) return [labels(codes.has(on) ? added : removed)];
    const subject = on === "%%8449" ? t("agents.workstationAudit.success") : t("agents.workstationAudit.failure");
    return [sentence(codes.has(on) ? `${subject} ${sentence(t("plugins.enabled"))}` : labels(removed))];
  }).join(" · ");
}

export function auditGroups<T extends Record<string, unknown>>(rows: T[]) {
  const groups = new Map<string, { name: string; changes: Set<string>; members: T[] }>();
  for (const row of rows) {
    const guid = typeof row.subcategory_guid === "string" ? row.subcategory_guid.trim() : "";
    const name = reportAuditSubcategory(guid);
    if (!name || typeof row.observed_value !== "string") continue;
    const delta = auditChange(row.observed_value, true);
    if (!delta) continue;
    const key = guid.replace(/^\{|\}$/g, "").toLowerCase();
    const group = groups.get(key) ?? { name, changes: new Set<string>(), members: [] as T[] };
    group.members.push(row);
    for (const phrase of delta.split(" · ")) group.changes.add(phrase);
    groups.set(key, group);
  }
  return [...groups.values()].map(({ name, changes, members }) => ({
    title: `${name}: ${[...changes].join(" · ")}`, members,
  }));
}
