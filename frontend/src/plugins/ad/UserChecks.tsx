import { useState } from "react";
import type { ReportColumnDto, ReportOption } from "../../api/report-v2-types";
import { SeverityBadge, formatCell, type TableColumn } from "../../design-system";
import { isSeverity } from "../../design-system/SeverityBadge";
import { plural, t, type MessageKey } from "../../i18n";
import { formatNumber } from "../../shared/format";
import { exactNavigationId } from "../../app/event-presentation";
import { withReturnTo } from "../../app/report-v2/legacy";
import { entityProfileValue } from "../../app/entity-profile";
import { LastWorkplace } from "./ReportAdditions";
import { tableColumns } from "../../app/report-v2/DetailSection";

type Row = Record<string, unknown>;
export const userText = (value: unknown) => typeof value === "string" && value.trim() ? value : null;
export const userObject = (value: unknown): Row => value && typeof value === "object" ? value as Row : {};
export const userObjects = (value: unknown): Row[] => Array.isArray(value) ? value.filter((item): item is Row => Boolean(item) && typeof item === "object") : [];
const text = userText;
export function userDisplayText(value: unknown) {
  const label = text(value)?.replace(/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/g, "").trim();
  return label && label !== "-" && !/^S-\d+(?:-\d+)+$|^(?:CN|OU|DC)=/i.test(label) ? label.slice(0, 256) : null;
}
const object = userObject;
const objects = userObjects;
const count = (value: unknown) => typeof value === "number" && Number.isFinite(value) && value >= 0 ? value : null;
const missing = () => t("table.noValue");
const deviations: Record<string, MessageKey> = {
  locked_out: "reports.ad.users.deviation.locked_out",
  account_expired: "reports.ad.users.deviation.account_expired",
  password_expired: "reports.ad.users.deviation.password_expired",
  sensitive_uac_flag: "reports.ad.users.deviation.sensitive_setting",
  password_not_required: "reports.ad.users.deviation.password_not_required",
  kerberos_no_preauth: "reports.ad.users.deviation.kerberos_no_preauth",
  spn_privileged: "reports.ad.users.deviation.spn_privileged",
  spn_old_password: "reports.ad.users.deviation.spn_old_password",
  privileged_password_never_expires: "reports.ad.users.list.password_no_expiry",
  password_never_expires: "reports.ad.users.list.password_no_expiry",
  temporary_membership: "reports.ad.users.deviation.temporary_membership",
};

const severityOrder = { critical: 0, high: 1, medium: 2, low: 3 };

export function userAccountCount(total: number) {
  const params = { count: formatNumber(total) };
  return plural(total, {
    one: t("reports.ad.users.count.one", params),
    few: t("reports.ad.users.count.few", params),
    many: t("reports.ad.users.count.many", params),
  });
}

export function userDeviations(row: Row, firstKey?: string) {
  const reviewReasons = objects(row.review_reasons);
  const reasons = reviewReasons.length ? reviewReasons : objects(row.reasons);
  const confirmed = reasons.flatMap((reason) => {
    const key = String(reason.key);
    const days = count(object(reason.policy).threshold_days);
    const label = days !== null && (key === "password_age" || key === "old_password") ? t("reports.ad.users.deviation.password_age", { days })
      : days !== null && (key === "inactive_threshold" || key === "inactive_enabled") ? t("reports.ad.users.deviation.inactive", { days })
      : Object.hasOwn(deviations, key) ? t(deviations[key]) : text(reason.label);
    return label ? [{ key, label, severity: reason.severity }] : [];
  });
  const rank = (severity: unknown) => isSeverity(severity) ? severityOrder[severity] : Number.POSITIVE_INFINITY;
  if (confirmed.length) return confirmed.sort((a, b) => Number(b.key === firstKey) - Number(a.key === firstKey)
    || rank(a.severity) - rank(b.severity)).filter((reason, index, ordered) =>
      ordered.findIndex((item) => item.label === reason.label) === index);
  const label = text(row.reason_text) ?? (row.password_never_expires === true ? t("reports.ad.users.list.password_no_expiry") : null);
  return label ? [{ key: "", label, severity: row.severity }] : [];
}

export function DeviationList({ reasons }: { reasons: { key: string; label: string; severity: unknown }[] }) {
  return <ul className="sli-ds-path">{reasons.map((reason) => <li key={reason.key}>
    {reason.severity ? <><SeverityBadge severity={reason.severity}/> </> : null}{reason.label}
  </li>)}</ul>;
}

export function UserStateMark({ enabled }: { enabled: boolean }) {
  return <span aria-hidden="true" style={{ color: enabled ? "var(--sli-success)" : "var(--sli-text-muted)" }}>{enabled ? "●" : "⊘"}</span>;
}

export function userActivitySource(value: unknown): string | null {
  if (value === "windows_logon_event") return t("reports.ad.users.card.source_logon_event");
  if (value === "windows_event") return t("reports.ad.users.card.source_event");
  if (text(value)?.startsWith("partial lastLogon")) return t("reports.ad.users.card.source_dc_partial");
  if (value === "domain_controllers" || text(value)?.includes("lastLogon across")) return t("reports.ad.users.card.source_dc");
  return value === "active_directory" || text(value)?.includes("lastLogonTimestamp") ? t("reports.ad.users.card.source_ad") : null;
}

function UserReasons({ row, check }: { row: Row; check?: string }) {
  const [expanded, setExpanded] = useState(false);
  const [reason, ...otherReasons] = userDeviations(row, check);
  if (!reason) return missing();
  const severity = isSeverity(reason.severity) ? reason.severity : row.severity;
  return <>{isSeverity(severity) ? <><SeverityBadge severity={severity}/> </> : null}
    <span>{reason.label}</span>{otherReasons.length ? <> <button type="button" className="sli-ds-link-button"
      aria-expanded={expanded} aria-label={t("reports.ad.users.list.more_deviations", { count: otherReasons.length })}
      onClick={(event) => { event.stopPropagation(); setExpanded(!expanded); }}>+{formatNumber(otherReasons.length)}</button>
      {expanded ? <ul>{otherReasons.map((item) => <li key={item.key}>{item.label}</li>)}</ul> : null}</> : null}</>;
}

function groups(value: unknown): string[] {
  return Array.isArray(value) ? value.map(userDisplayText).filter((item): item is string => item !== null) : [];
}

export function userAccountLink(row: Row, account: string, status?: string) {
  const id = exactNavigationId(row.entity_id, "entity_id");
  return id ? <a href={withReturnTo("/app/entities/" + id, window.location.pathname + window.location.search)}
    aria-description={status} onClick={(event) => event.stopPropagation()}>{account}</a> : account;
}

export function userTableColumns(columns: ReportColumnDto[], onSelect: (row: Row, tab?: string) => void, timeZone?: string, review = false, check?: string, privileged = false): TableColumn<Row>[] {
  const order = review ? ["name", "state", "privilege_basis", "department", "ou", "activity", "reason"]
    : ["name", "state", "privilege_basis", "department", "ou", "activity", "last_workplace", "password_last_set", "groups", "reason"];
  const labels: Record<string, string> = {
    name: t("reports.ad.users.list.name"), state: t("reports.v2.ad.users.v2.params.account_state.label"), privilege_basis: t("reports.ad.users.list.privileges"),
    last_workplace: t("reports.ad.users.list.computer"), groups: t("reports.ad.users.list.direct_groups"),
    reason: t("reports.ad.users.list.deviation"),
  };
  const mapped = tableColumns(columns.filter((column) => order.includes(column.key)), timeZone);
  return order.flatMap((key) => {
    const column = mapped.find((item) => item.key === key);
    if (!column) return [];
    const label = labels[key] ?? column.label;
    return [{ ...column, label, hiddenByDefault: key === "name" ? undefined : false,
    renderHeader: key === "state" || key === "department" ? () => <span style={{ whiteSpace: "nowrap" }}>{label}</span> : column.renderHeader,
    render: (row: Row) => {
      if (key === "last_workplace") {
        const workplace = object(row.last_workplace);
        return text(workplace.computer) && text(workplace.at_utc)
          ? <LastWorkplace row={row} compact allowLogons={false} returnTo={window.location.pathname + window.location.search}/> : missing();
      }
      if (key === "reason") return <UserReasons key={String(row.entity_id ?? row.id)} row={row} check={check}/>;
      if (key === "state") return typeof row.enabled === "boolean"
        ? <span style={{ whiteSpace: "nowrap" }}>{t(row.enabled ? "reports.ad.users.card.enabled" : "reports.ad.users.card.disabled")}</span>
        : missing();
      if (key === "ou") {
        const raw = text(column.value?.(row));
        const value = raw ? userDisplayText(entityProfileValue("ou", raw, String)) : null;
        return value && value.length <= 24 ? <span style={{ whiteSpace: "nowrap" }}>{value}</span> : value ?? missing();
      }
      if (key === "activity") return row.activity_at
        ? <span style={{ whiteSpace: "nowrap" }}>{formatCell(row.activity_at, "datetime", timeZone)}</span> : "—";
      if (key === "privilege_basis") {
        const direct = groups(row.privilege_basis);
        const represented = new Set<string>();
        const nested = groups(row.nested_privilege_groups).map((name) => {
          const path = objects(row.privilege_paths).find((item) => item.relation === "nested" && objects(item.nodes).at(-1)?.name === name);
          const via = userDisplayText(objects(path?.nodes)[1]?.name);
          if (via) represented.add(via);
          return via ? t("reports.ad.users.list.via", { group: name, via }) : name;
        });
        const values = [...direct.filter((name) => !privileged || !represented.has(name)), ...nested];
        return values.length ? <button type="button" className="sli-ds-link-button" style={{ textAlign: "start" }} onClick={(event) => {
          event.stopPropagation(); onSelect(row, "rights");
        }}>{[...new Set(values)].join(", ")}</button> : missing();
      }
      if (key !== "name") return formatCell(column.value?.(row), key === "password_last_set" ? "date" : column.kind, timeZone);
      const name = userDisplayText(row.account_display_name) ?? userDisplayText(row.display_name);
      const account = userDisplayText(row.sam) ?? name ?? missing();
      const domain = userDisplayText(row.domain_name);
      const qualified = userDisplayText(row.display_name)?.includes("\\") && domain && !account.includes("\\")
        ? domain + "\\" + account : account;
      const displayName = name === account ? null : name;
      const status = typeof row.enabled === "boolean" ? t(row.enabled ? "reports.ad.users.card.enabled" : "reports.ad.users.card.disabled") : undefined;
      return <>{typeof row.enabled === "boolean" ? <><UserStateMark enabled={row.enabled}/> </> : null}
        {userAccountLink(row, qualified, status)}
        {displayName ? <> / {displayName}</> : null}</>;
    }}];
  });
}


export function UserCheckFilters({ options, selected, total, onChange }: {
  options: ReportOption[]; selected: string; total?: number; onChange: (check: string) => void;
}) {
  const checks = options.filter(({ count }) => typeof count === "number" && count > 0);
  if (!selected && (!checks.length || checks.length === 1 && checks[0].count === total)) return null;
  return <div className="sli-ds-header__actions" role="group" aria-label={t("reports.v2.ad.users.v2.params.check.label")}>
    <button type="button" className="sli-ds-chip" aria-pressed={!selected} onClick={() => onChange("")}>
      {t("reports.ad.users.list.all")}{typeof total === "number" ? " " + formatNumber(total) : ""}
    </button>
    {checks.map(({ value, label, count }) => <button key={value} type="button" className="sli-ds-chip" aria-pressed={value === selected}
      onClick={() => onChange(value === selected ? "" : value)}>{label} {formatNumber(count!)}</button>)}
  </div>;
}
