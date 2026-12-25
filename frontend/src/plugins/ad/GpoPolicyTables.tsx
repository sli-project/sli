import { formatNumber } from "../../shared/format";
import { useState, type ReactNode } from "react";
import { DataTable, Select, useDateFormatters, type TableColumn } from "../../design-system";
import { Icon } from "../../design-system/Icon";
import { periodLabel } from "../../design-system/PeriodPicker";
import { t } from "../../i18n";
import { boundedGpoText, isDn, isSid } from "./gpo-settings";

export const sides = ["computer", "user"] as const;
const partStateIcons = {
  configured_disabled: "close",
  configured_empty: "report",
  configured_enabled: "check",
  not_observed: "info",
} as const;
export type Side = typeof sides[number];
export const periods = ["24h", "7d", "30d", "90d"] as const;
export type GpoPeriod = typeof periods[number];
export type LinkRow = {
  id: string; link_id?: string; gpo_guid?: string; gpo_name?: string; scope_name?: string; scope_type?: string;
  scope_dn?: string; path?: string; inherited?: boolean; inheritance_blocked?: boolean;
  order?: number; winning_order?: number | null; enabled?: boolean; enforced?: boolean; outcome?: string; gpo_status?: string; wmi_filter_id?: string; wmi_name?: string;
  wmi_queries?: string[];
};

export function PolicyParts({ policy }: {
  policy: { gpo_status?: string; computer_setting_count?: number | null; user_setting_count?: number | null };
}) {
  const status = policy.gpo_status;
  return <span className="sli-ds-cell-with-icon">{sides.map((side) => {
    const disabledStatus = side === "computer" ? "ComputerSettingsDisabled" : "UserSettingsDisabled";
    const otherDisabled = side === "computer" ? "UserSettingsDisabled" : "ComputerSettingsDisabled";
    const state = status === disabledStatus || status === "AllSettingsDisabled" ? "configured_disabled"
      : status === otherDisabled || status === "AllSettingsEnabled"
        ? policy[`${side}_setting_count`] === 0 ? "configured_empty" : "configured_enabled"
        : "not_observed";
    const label = t("reports.gpo.part_state", { part: t(`reports.gpo.${side}`), state: t(`reports.gpo.${state}`) });
    return <span key={side} role="img" aria-label={label} title={label}
      className={`sli-ds-cell-with-icon${state === "configured_enabled" ? " sli-ds-text-success" : ""}`}>
      <Icon name={side}/><Icon name={partStateIcons[state]}/>
    </span>;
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

const prefix = "reports.v2.ad.gpo.v2.views.linked_scopes.columns";
const types = ["domain", "ou", "site"] as const;
function scopeName(row: LinkRow) {
  const name = boundedGpoText(row.scope_name);
  return name && !isDn(name) && !isSid(name) ? name : t("reports.gpo.unnamed_scope");
}

function wmiFilter(row: LinkRow) {
  if (!row.wmi_filter_id && !row.wmi_name) return "—";
  const summary = boundedGpoText(row.wmi_name) || "—";
  return <>{summary}{row.wmi_queries?.length ? <details><summary>{t("reports.gpo.raw_data")}</summary>
    <ul>{row.wmi_queries.map((query, index) => <li key={index}>{boundedGpoText(query)}</li>)}</ul>
  </details> : null}</>;
}

export function PolicyLinks({ rows, policy, unavailable, truncated }: {
  rows: LinkRow[]; policy: (row: LinkRow) => ReactNode; unavailable?: boolean; truncated?: boolean;
}) {
  const [expanded, setExpanded] = useState<Set<string>>(new Set());
  const orderColumn = (ranks: Map<string, number | null>): TableColumn<LinkRow> => ({
    key: "order",
    label: t("reports.gpo.order"),
    kind: "number",
    value: (row) => ranks.get(row.id) ?? undefined,
    render: (row) => {
      const rank = ranks.get(row.id);
      // Wrap dash in <span> so DataTable does not auto-hide the Order column when every row in the group is unknown/truncated.
      return rank == null ? <span>—</span> : formatNumber(rank);
    },
  });
  const baseColumns: TableColumn<LinkRow>[] = [
    { key: "gpo", label: t("reports.gpo.policy"), render: policy },
    { key: "scope_name", label: t("reports.gpo.scope"), render: scopeName },
    { key: "scope_type", label: t(`${prefix}.type.label`), render: (row) => {
      const type = types.find((value) => value === row.scope_type);
      return type ? t(`${prefix}.type.labels.${type}`) : "—";
    } },
    { key: "path", label: t("reports.gpo.path"), wrap: true, render: (row) =>
      row.path && !row.path.split(" → ").some(isDn) ? boundedGpoText(row.path) : "—" },
    { key: "inherited", label: t("reports.gpo.link_origin"), render: (row) => row.inherited == null ? "—"
      : t(row.inherited ? "reports.gpo.inherited" : "reports.gpo.direct") },
    { key: "inheritance_blocked", label: t(`${prefix}.blocked.label`), kind: "boolean" },
    { key: "enabled", label: t("reports.gpo.enabled"), kind: "boolean" },
    { key: "enforced", label: t("reports.gpo.enforced"), kind: "boolean" },
    { key: "wmi_name", label: t(`${prefix}.wmi.label`), wrap: true, render: wmiFilter },
  ];
  const columnsFor = (ranks: Map<string, number | null>): TableColumn<LinkRow>[] => [
    ...baseColumns.slice(0, 8),
    orderColumn(ranks),
    baseColumns[8],
  ];
  const groups = new Map<string, LinkRow[]>();
  for (const row of rows) {
    const key = JSON.stringify([row.scope_type, row.scope_dn?.toLowerCase() || row.path || row.scope_name || row.id]);
    const group = groups.get(key) ?? [];
    group.push(row);
    groups.set(key, group);
  }
  if (groups.size) return <>
    {Array.from(groups, ([key, links]) => {
      const ordered = sortWinningLinks(links);
      const ranks = computeGroupLinkOrders(ordered, truncated);
      return <details key={key} onToggle={event => {
      const open = event.currentTarget.open;
      setExpanded(current => {
        const next = new Set(current);
        if (open) next.add(key);
        else next.delete(key);
        return next;
      });
    }}>
      <summary>{scopeName(ordered[0])} · {formatNumber(ordered.length)}</summary>
      {expanded.has(key) && <DataTable caption={t("reports.gpo.linked_scopes")} rows={ordered} columns={columnsFor(ranks)}
        rowKey={row => row.id} localPagination/>}
    </details>;
    })}
    {truncated && <span>{t("reports.gpo.links_truncated")}</span>}
  </>;
  return <DataTable caption={t("reports.gpo.linked_scopes")} rows={rows} columns={columnsFor(computeGroupLinkOrders(rows, truncated))}
    rowKey={(row) => row.id} localPagination emptyContent={t(unavailable ? "reports.gpo.links_not_collected" : "reports.gpo.links_empty")}
    footerControls={truncated ? <span>{t("reports.gpo.links_truncated")}</span> : undefined}/>;
}

type LinkGroup = { row: LinkRow; inherited: LinkRow[]; copies: number };

function isBlockedLink(row: LinkRow) {
  return row.inherited === true && (row.outcome === "blocked"
    || row.inheritance_blocked === true && row.enforced !== true && row.outcome !== "linked");
}

export function groupPolicyLinks(rows: LinkRow[]) {
  const direct = new Map(rows.filter((row) => !row.inherited).map((row) => [row.link_id || row.id, row]));
  const groups = new Map<string, LinkGroup>();
  for (const row of rows) {
    const source = direct.get(row.link_id ?? "");
    const attached = row.inherited && source && !isBlockedLink(row) && row.enabled === source.enabled
      && row.enforced === source.enforced && row.order === source.order;
    const root = attached ? source : row;
    const scope = root.scope_dn || root.path || (root.scope_type === "domain" ? root.scope_name : root.id);
    const key = JSON.stringify([scope, root.scope_type, root.inherited,
      root.enabled, root.enforced, root.order, isBlockedLink(root), root.wmi_filter_id, root.wmi_name, root.wmi_queries,
      root.inherited ? root.link_id : undefined]);
    const group = groups.get(key) ?? { row: root, inherited: [], copies: 0 };
    if (attached) {
      group.inherited.push(row);
    } else {
      group.copies++;
    }
    groups.set(key, group);
  }
  return [...groups.values()];
}

function linkPathDepth(row: LinkRow) {
  return (row.path ?? "").split(" → ").filter(Boolean).length;
}

function isActiveLink(row: LinkRow) {
  return row.enabled !== false && !isBlockedLink(row) && row.gpo_status !== "AllSettingsDisabled";
}

export function computeGroupLinkOrders(rows: LinkRow[], truncated?: boolean): Map<string, number | null> {
  const result = new Map<string, number | null>();
  if (truncated || rows.some((row) => row.outcome === "unknown")) {
    for (const row of rows) result.set(row.id, null);
    return result;
  }
  let rank = 1;
  for (const row of sortWinningLinks(rows)) {
    result.set(row.id, isActiveLink(row) ? rank++ : null);
  }
  return result;
}

export function sortWinningLinks(rows: LinkRow[]) {
  return [...rows].sort((a, b) => {
    const aActive = isActiveLink(a);
    const bActive = isActiveLink(b);
    if (aActive !== bActive) return aActive ? -1 : 1;
    if (aActive) {
      const aEnforced = a.enforced === true;
      const bEnforced = b.enforced === true;
      if (aEnforced !== bEnforced) return aEnforced ? -1 : 1;
      if (aEnforced) {
        // Server writes paths from link anchor to target OU:
        // longer path = outermost ancestor, which wins among enforced links.
        const depth = linkPathDepth(b) - linkPathDepth(a);
        if (depth !== 0) return depth;
      } else {
        // Direct link wins; among inherited links, shorter path = closest parent OU wins.
        const aDirect = a.inherited !== true;
        const bDirect = b.inherited !== true;
        if (aDirect !== bDirect) return aDirect ? -1 : 1;
        const depth = linkPathDepth(a) - linkPathDepth(b);
        if (depth !== 0) return depth;
      }
    }
    // The last entry of gPLink has the highest precedence.
    return (b.order ?? -1) - (a.order ?? -1);
  });
}

export function PolicyCardLinks({ groups, unavailable }: { groups: LinkGroup[]; unavailable: boolean }) {
  const ordered = sortWinningLinks(groups.map((g) => g.row)).map((row) => groups.find((g) => g.row === row)!);
  const hasWinningOrder = ordered.some(({ row }) => typeof row.winning_order === "number");
  return <DataTable caption={t("reports.gpo.links")} rows={ordered} rowKey={({ row }) => row.id}
    pageScroll showFooter={false} emptyContent={t(unavailable ? "reports.gpo.links_not_collected" : "reports.gpo.links_empty")}
    columns={[
      { key: "scope", label: t("reports.gpo.scope"), wrap: true, render: ({ row, inherited, copies }) => {
        const type = types.find((value) => value === row.scope_type);
        const scope = scopeName(row);
        const descendants = [...new Map(inherited.map((child) => [child.scope_dn || child.id, child])).values()];
        return <>{type === "domain" && !row.inherited ? t("reports.gpo.linked_domain", { scope }) : scope}
          {copies > 1 && <> ×{copies}</>}
          {descendants.length > 0 && <details><summary>{t("reports.gpo.inherited_scopes")}{descendants.length > 1 && <> ×{descendants.length}</>}</summary>
            <ul>{descendants.map((child) => <li key={child.id}>{scopeName(child)}</li>)}</ul></details>}
          {row.scope_dn && <details><summary>{t("reports.gpo.raw_data")}</summary>{boundedGpoText(row.scope_dn)}</details>}
        </>;
      } },
      { key: "state", label: t("reports.gpo.link_origin"), wrap: true, render: ({ row }) => {
        const states = [
          row.inherited == null ? undefined : t(row.inherited ? "reports.gpo.inherited" : "reports.gpo.direct"),
          row.enabled === false && t("reports.gpo.configured_disabled"),
          row.enforced === true && t("reports.gpo.enforced"),
          isBlockedLink(row) && t(`${prefix}.blocked.label`),
        ].filter(Boolean);
        return states.length ? states.join(" · ") : "—";
      } },
      ...(hasWinningOrder ? [{ key: "order", label: t("reports.gpo.order"), kind: "number" as const,
        value: ({ row }: LinkGroup) => row.winning_order ?? undefined,
        render: ({ row }: LinkGroup) => row.winning_order == null ? <span>—</span> : formatNumber(row.winning_order) }] : []),
      { key: "wmi", label: t(`${prefix}.wmi.label`), wrap: true, render: ({ row }) => wmiFilter(row) },
    ]}/>;
}
