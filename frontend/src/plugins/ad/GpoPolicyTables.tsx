import type { ReactNode } from "react";
import { DataTable, Select, useDateFormatters, type TableColumn } from "../../design-system";
import { Icon } from "../../design-system/Icon";
import { periodLabel } from "../../design-system/PeriodPicker";
import { t, type MessageKey } from "../../i18n";

export const sides = ["computer", "user"] as const;
export type Side = typeof sides[number];
export const periods = ["24h", "7d", "30d", "90d"] as const;
export type GpoPeriod = typeof periods[number];
export type LinkRow = {
  id: string; gpo_guid?: string; gpo_name?: string; scope_name?: string; scope_type?: string;
  scope_dn?: string; path?: string; inherited?: boolean; inheritance_blocked?: boolean;
  order?: number; enabled?: boolean; enforced?: boolean; wmi_filter_id?: string; wmi_name?: string;
  wmi_state?: string; wmi_queries?: string[];
};

export function PolicyParts({ status }: { status?: string }) {
  return <span className="sli-ds-cell-with-icon">{sides.map((side) => {
    const disabledStatus = side === "computer" ? "ComputerSettingsDisabled" : "UserSettingsDisabled";
    const otherDisabled = side === "computer" ? "UserSettingsDisabled" : "ComputerSettingsDisabled";
    const state = status === disabledStatus || status === "AllSettingsDisabled" ? "configured_disabled"
      : status === otherDisabled || status === "AllSettingsEnabled" ? "configured_enabled" : "not_observed";
    const label = t("reports.gpo.part_state", { part: t(`reports.gpo.${side}`), state: t(`reports.gpo.${state}`) });
    return <span key={side} className={state === "configured_enabled" ? undefined : "sli-ds-text-muted"}
      role="img" aria-label={label} title={label}><Icon name={side}/>
      {state === "configured_disabled" ? <Icon name="close"/> : state === "not_observed" ? <Icon name="info"/> : null}</span>;
  })}</span>;
}

export function GpoChangePeriod({ value, onChange, window }: {
  value: GpoPeriod; onChange: (value: GpoPeriod) => void; window?: { from_utc?: string; to_utc_exclusive?: string };
}) {
  const { formatDateTime } = useDateFormatters();
  return <div className="sli-ds-split-report__toolbar">
    <Select label={t("period.label")} value={value} onChange={(next) => {
      const valid = periods.find((period) => period === next);
      if (valid) onChange(valid);
    }} options={periods.map((period) => ({ value: period, label: periodLabel(period) }))}/>
    {window?.from_utc && window.to_utc_exclusive ? <span className="sli-ds-header__updated">
      {formatDateTime(window.from_utc)} – {formatDateTime(window.to_utc_exclusive)}
    </span> : null}
  </div>;
}

export function sourceStatus(status?: string | null) {
  const values: Record<string, MessageKey> = {
    observed: "reports.v2.ad.gpo.v2.views.linked_scopes.columns.wmi_state.labels.observed",
    partial: "reports.v2.ad.gpo.v2.views.linked_scopes.columns.wmi_state.labels.partial",
    failed: "reports.v2.ad.gpo.v2.views.linked_scopes.columns.wmi_state.labels.failed",
    access_denied: "reports.v2.ad.gpo.v2.views.linked_scopes.columns.wmi_state.labels.access_denied",
    parse_error: "reports.v2.ad.gpo.v2.views.linked_scopes.columns.wmi_state.labels.parse_error",
    no_record: "reports.v2.ad.gpo.v2.views.linked_scopes.columns.wmi_state.labels.no_record",
    missing_in_source: "reports.gpo.not_observed",
    not_evaluated: "reports.gpo.not_observed",
    not_applicable: "reports.v2.ad.gpo.v2.views.linked_scopes.columns.wmi_state.labels.not_applicable",
  };
  return t(status && Object.hasOwn(values, status) ? values[status] : "reports.gpo.not_observed");
}

export function PolicyLinks({ rows, policy, unavailable, truncated }: {
  rows: LinkRow[]; policy?: (row: LinkRow) => ReactNode; unavailable?: boolean; truncated?: boolean;
}) {
  const prefix = "reports.v2.ad.gpo.v2.views.linked_scopes.columns";
  const types = ["domain", "ou", "site"] as const;
  const columns: TableColumn<LinkRow>[] = [
    ...(policy ? [{ key: "gpo", label: t("reports.gpo.policy"), render: policy }] : []),
    { key: "scope_name", label: t("reports.gpo.scope") },
    { key: "scope_type", label: t(`${prefix}.type.label`), render: (row) => {
      const type = types.find((value) => value === row.scope_type);
      return type ? t(`${prefix}.type.labels.${type}`) : "—";
    } },
    { key: "path", label: t("reports.gpo.path"), wrap: true, render: (row) => row.inherited && row.path
      ? <span title={row.scope_dn}>{row.path}</span> : row.scope_dn || row.path || "—" },
    { key: "inherited", label: t("reports.gpo.link_origin"), render: (row) => row.inherited == null ? "—"
      : t(row.inherited ? "reports.gpo.inherited" : "reports.gpo.direct") },
    { key: "inheritance_blocked", label: t(`${prefix}.blocked.label`), kind: "boolean" },
    { key: "enabled", label: t("reports.gpo.enabled"), kind: "boolean" },
    { key: "enforced", label: t("reports.gpo.enforced"), kind: "boolean" },
    { key: "order", label: t("reports.gpo.order"), kind: "number" },
    { key: "wmi_name", label: t(`${prefix}.wmi.label`), wrap: true, render: (row) => {
      if (!row.wmi_filter_id && !row.wmi_name && !row.wmi_state) return "—";
      const summary = [row.wmi_name || row.wmi_filter_id, sourceStatus(row.wmi_state)].filter(Boolean).join(" · ");
      return row.wmi_queries?.length ? <details><summary>{summary}</summary>
        <ul>{row.wmi_queries.map((query, index) => <li key={index}>{query}</li>)}</ul>
      </details> : summary;
    } },
  ];
  return <DataTable caption={t(policy ? "reports.gpo.linked_scopes" : "reports.gpo.links")} rows={rows} columns={columns}
    rowKey={(row) => row.id} localPagination emptyContent={t(unavailable ? "reports.gpo.links_not_collected" : "reports.gpo.links_empty")}
    footerControls={truncated ? <span>{t("reports.gpo.links_truncated")}</span> : undefined}/>;
}
