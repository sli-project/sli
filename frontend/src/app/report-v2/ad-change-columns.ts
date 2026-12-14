import type { ReportColumnDto } from "../../api/report-v2-types";
import { formatCell, formatDateTime } from "../../design-system";
import { t, type MessageKey } from "../../i18n";
import { ru } from "../../i18n/ru";
import { EMPTY_VALUE } from "../../shared/format";
import { tableColumns } from "./DetailSection";

type Row = Record<string, unknown>;
const computerColumns = "reports.v2.ad.computers.v6.views.changes.columns";
const userGroups: Record<string, string> = {
  enabled: "identity", userPrincipalName: "identity", accountExpirationDate: "identity",
  ou: "organization", department: "organization", title: "organization", company: "organization", manager: "organization",
  mail: "contact", telephoneNumber: "contact", mobile: "contact",
  lockedOut: "authentication", passwordExpiry: "authentication", passwordLastSet: "authentication",
  passwordExpired: "authentication", passwordNeverExpires: "authentication", passwordNotRequired: "authentication",
  cannotChangePassword: "authentication", smartcardLogonRequired: "security", accountNotDelegated: "security",
  allowReversiblePasswordEncryption: "security", trustedForDelegation: "security", trustedToAuthForDelegation: "security",
  doesNotRequirePreAuth: "security", useDesKeyOnly: "security", primaryGroupID: "groups",
};

function label(key: string) {
  return Object.hasOwn(ru, key) ? t(key as MessageKey) : EMPTY_VALUE;
}

function userChange(row: Row) {
  const field = String(row.field);
  switch (row.type) {
    case "new_object": case "missing_current":
      return { name: t(`reports.ad.changes.${row.type}`), group: "lifecycle" };
    case "direct_group_added": case "direct_group_removed": case "effective_group_added": case "effective_group_removed":
      return { name: t(`reports.ad.changes.${row.type}`), group: "groups" };
    case "source_status_changed":
      return { name: label(`reports.ad.changes.source.${field}`), group: "quality" };
    default:
      return Object.hasOwn(userGroups, field)
        ? { name: label(`reports.ad.changes.${field}`), group: userGroups[field] }
        : { name: EMPTY_VALUE, group: null };
  }
}

function computerChange(row: Row) {
  if (row.change_type === "delegation_changed") return label(`${computerColumns}.field.labels.${row.field}`);
  return label(`${computerColumns}.change_type.labels.${row.change_type}`);
}

function changeValue(row: Row, value: unknown, timeZone?: string) {
  if (value == null || typeof value === "string" && !value.trim()) return EMPTY_VALUE;
  if (row.type === "source_status_changed") {
    if (value === "failed") return t("reports.renderer.branch_state.error");
    if (value === "no_record" || value === "missing_in_source" || value === "not_applicable")
      return t(`reports.ad.changes.${value}`);
    if (value === "unknown") return t("reports.values.unknown");
    return label(`reports.renderer.branch_state.${value === "observed" || value === "complete" ? "ok" : value}`);
  }
  // Membership rows carry the group name in field, even when it resembles an attribute.
  if (typeof row.type === "string" && row.type.includes("_group_")) return formatCell(value);
  if (row.field === "object") return t("reports.ad.changes.present");
  if (row.field === "presence" && typeof value === "boolean")
    return t(value ? "reports.ad.changes.present" : "reports.ad.changes.absent");
  if (row.field === "computer_type") return label(`${computerColumns}.computer_type.labels.${value}`);
  if (["passwordLastSet", "passwordExpiry", "accountExpirationDate", "laps_password_expiration_utc"].includes(String(row.field))) {
    // AD *_utc attributes can arrive without the UTC suffix.
    const date = String(value);
    return formatDateTime(/^\d{4}-\d\d-\d\dT[\d:.]+$/.test(date) ? date + "Z" : date, true, timeZone);
  }
  if (typeof value === "string" && /^(true|false)$/i.test(value)
    && (["enabled", "lockedOut", "unconstrained", "constrained", "resource_based"].includes(String(row.field))
      || userGroups[String(row.field)] === "security" || userGroups[String(row.field)] === "authentication"))
    return formatCell(value.toLowerCase() === "true");
  return formatCell(value);
}

export function adChangeColumns(columns: ReportColumnDto[], timeZone?: string) {
  return tableColumns(columns.filter(column => column.key !== "field"), timeZone).map(column => {
    const key = column.key;
    switch (key) {
      case "change": return { ...column, value: (row: Row) => userChange(row).name };
      case "group": return { ...column, value: (row: Row) => label(`reports.ad.changes.group.${userChange(row).group}`) };
      case "change_type": return { ...column, value: computerChange };
      case "before": case "after": return { ...column, value: (row: Row) => changeValue(row, row[key], timeZone) };
      default: return column;
    }
  });
}
