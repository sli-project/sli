import { t, type MessageKey } from "../../i18n";
import { audit_subcategories as subcategories } from "../../../../server-dotnet/src/Sli.Server/Gpo/declaration.json";

type AuditLeaf = "subcategoryguid" | "subcategoryname" | "settingvalue" | "auditsetting" | "policytarget";
const namedSubcategories = new Map(Object.values(subcategories).map(({ key, name }) => [name.toLowerCase(), key]));

export function auditLeaf(name?: string, path?: string, category?: string, extension?: string): AuditLeaf | undefined {
  const leaf = name?.toLowerCase();
  if (leaf === "subcategoryguid" || leaf === "subcategoryname" || leaf === "auditsetting" || leaf === "policytarget") return leaf;
  if ((leaf === "settingvalue" || leaf === "inclusionsetting") && [path, category, extension].some((part) => /audit/i.test(part ?? ""))) return "settingvalue";
  return undefined;
}

function auditKey(guid?: string) {
  const id = guid?.match(/^0cce([0-9a-f]{4})-69ae-11d9-bed3-505054503030$/)?.[1];
  return id && Object.hasOwn(subcategories, id) ? subcategories[id as keyof typeof subcategories].key
    : namedSubcategories.get(guid?.replace(/^audit /, "") ?? "");
}

export function reportAuditSubcategory(value: string) {
  const raw = value.trim();
  const guid = raw.replace(/^\{(.+)\}$/, "$1").toLowerCase();
  if (!/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(guid)) return "";
  const name = auditKey(guid);
  return name ? t(`agents.auditSubcategory.${name}` as MessageKey) : raw;
}

export function auditSubcategory(value?: string): string {
  const guid = value?.trim().replace(/^\{|\}$/g, "").toLowerCase();
  const name = auditKey(guid);
  if (name === "logon") return t("reports.gpo.audit.logon");
  if (name) return t(`agents.auditSubcategory.${name}` as MessageKey);
  if (guid && !/^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$/.test(guid)) return value!.trim();
  return t("reports.gpo.audit.subcategory");
}

export function auditMode(value?: string): string | undefined {
  const mode = value?.trim().toLowerCase();
  if (!mode) return undefined;
  const modes: Record<string, MessageKey> = {
    "0": "reports.gpo.audit.not_configured", "not configured": "reports.gpo.audit.not_configured",
    "no auditing": "reports.gpo.audit.none", none: "reports.gpo.audit.none",
    "1": "reports.gpo.audit.success", success: "reports.gpo.audit.success",
    "2": "reports.gpo.audit.failure", failure: "reports.gpo.audit.failure",
    "3": "reports.gpo.audit.both", "success and failure": "reports.gpo.audit.both",
    "success, failure": "reports.gpo.audit.both", successandfailure: "reports.gpo.audit.both",
    "4": "reports.gpo.audit.none",
  };
  return Object.hasOwn(modes, mode) ? t(modes[mode]) : undefined;
}

export function auditLeafValue(leaf: AuditLeaf | undefined, value: unknown, side?: "computer" | "user") {
  if (!leaf || typeof value !== "string") return value;
  if (leaf === "subcategoryguid" || leaf === "subcategoryname") return auditSubcategory(value);
  if (leaf === "policytarget") return side ? auditPath(side) : t("reports.gpo.audit.category");
  return auditMode(value);
}

export function auditLeafLabel(leaf: AuditLeaf, value?: string) {
  if (leaf === "subcategoryguid" || leaf === "subcategoryname") return auditSubcategory(value);
  return t(leaf === "policytarget" ? "reports.gpo.path" : "reports.gpo.audit.mode");
}

export function auditPath(side: "computer" | "user"): string {
  return t("reports.gpo.audit.path", { side: t(side === "computer" ? "reports.gpo.audit.computer_configuration" : "reports.gpo.audit.user_configuration") });
}
