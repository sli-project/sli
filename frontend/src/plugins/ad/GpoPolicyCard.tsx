import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, ApiResponseError } from "../../api/client";
import type { ReportDefinitionDto } from "../../api/report-v2-types";
import { Badge, Button, DataTable, FilterChip, Panel, ReportLayout, Select, TabList, TabPanel, Tabs, type TableColumn } from "../../design-system";
import { Icon } from "../../design-system/Icon";
import { useDateFormatters } from "../../design-system/useDateFormatters";
import { t, type MessageKey } from "../../i18n";
import { auditLeaf, auditLeafLabel, auditLeafValue } from "./gpo-audit-setting";
import { displaySetting, displaySettings, gpoSettingLabel, gpoSettingMetadata, maskedValue, type Setting } from "./gpo-settings";
import { GpoSnapshotComparison, hasMismatch, type Versions } from "./GpoSnapshotComparison";
import { ReportDenied } from "../../app/report-v2/ReportDenied";
import { GpoChangePeriod, PolicyLinks, PolicyParts, periods, sides, sourceStatus, type GpoPeriod, type LinkRow, type Side } from "./GpoPolicyTables";

export type PolicyRow = Versions & {
  id: string;
  guid?: string;
  gpo_status?: string;
  display_name: string;
  setting_count?: number | null;
  computer_setting_count?: number | null;
  user_setting_count?: number | null;
  link_count?: number | null;
  unlinked?: boolean;
  owner?: string;
  owner_sid?: string;
  modification_time?: string;
  reason_count?: number;
  reasons?: { code: string; title?: string; category?: string }[];
  setting_status?: string;
};
type Permission = { id: string; trustee_name?: string; trustee_sid?: string; permission?: string; denied?: boolean; inherited?: boolean };
type Ace = Permission & { rights?: string[]; ace_index?: number; access_mask?: number };
export type Change = { id: string; object_id: string; object_type: string; field: string; kind: string; name?: string;
  observed_at?: string; before_value?: string | null; after_value?: string | null; related_object_id?: string;
  before_sha256?: string; after_sha256?: string };
type CardCollections = { settings?: Setting[]; setting_rows?: Setting[]; links?: LinkRow[]; permissions?: Permission[]; aces?: Ace[]; versions?: Versions[]; changes?: Change[] };
const tabs = ["settings", "links", "rights", "versions", "changes"] as const;
export type PolicyTab = typeof tabs[number];

const permissionLabels: Record<string, MessageKey> = {
  GpoRead: "reports.gpo.permission_read", GpoApply: "reports.gpo.permission_apply", GpoEdit: "reports.gpo.permission_edit",
  GpoEditDeleteModifySecurity: "reports.gpo.permission_manage", GpoCustom: "reports.gpo.permission_custom", GpoNone: "reports.gpo.permission_none",
};
const aceLabels: Record<string, MessageKey> = {
  read_control: "reports.gpo.read_permissions", read_property: "reports.gpo.read_properties",
  apply: "reports.gpo.permission_apply", edit: "reports.gpo.permission_edit",
  modify_permissions: "reports.gpo.modify_permissions", modify_owner: "reports.gpo.modify_owner",
};

function delegatedEdit(row: Permission) {
  return !row.denied && (row.permission === "GpoEdit" || row.permission === "GpoEditDeleteModifySecurity")
    && !!row.trustee_sid && !["S-1-3-0", "S-1-5-18", "S-1-5-32-544"].includes(row.trustee_sid)
    && !/^S-1-5-21-(?:\d+-){3}(512|519)$/i.test(row.trustee_sid);
}
const changeLabels: Record<string, MessageKey> = {
  gpo: "reports.gpo.policy", gpo_setting: "reports.gpo.parameter", gpo_link: "reports.gpo.link",
  display_name: "reports.gpo.policy", modification_time: "reports.gpo.modified",
  "computer.directory_version": "reports.gpo.computer_ad", "computer.sysvol_version": "reports.gpo.computer_sysvol",
  "user.directory_version": "reports.gpo.user_ad", "user.sysvol_version": "reports.gpo.user_sysvol",
};

export function GpoPolicyCard({ definition, domain, initial, backHref, preview }: {
  definition: ReportDefinitionDto; domain: string; initial: URLSearchParams; backHref: string;
  preview?: { onClose: () => void; fullPage: (tab: PolicyTab, item: string | null, period: GpoPeriod, capture: boolean) => string };
}) {
  const guid = initial.get("policy");
  const policyId = guid ?? initial.get("policy_id");
  const snapshot = initial.get("snapshot");
  const enabled = Boolean(domain && policyId && (guid || snapshot));
  const [tab, setTab] = useState<PolicyTab>(() => tabs.find((key) => key === initial.get("detail_tab")) ?? "settings");
  const [period, setPeriod] = useState<GpoPeriod>(() => periods.find((key) => key === initial.get("period")) ?? "90d");
  const [item, setItem] = useState(initial.get("setting"));
  const { formatDateTime } = useDateFormatters();
  const changeLocation = (nextTab: PolicyTab, nextItem: string | null, nextPeriod = period) => {
    if (!preview) {
      const address = new URL(window.location.href);
      address.searchParams.set("detail_tab", nextTab);
      if (nextItem) address.searchParams.set("setting", nextItem);
      else address.searchParams.delete("setting");
      if (nextTab === "changes") address.searchParams.set("period", nextPeriod);
      window.history.replaceState(window.history.state, "", address);
    }
    setTab(nextTab);
    setItem(nextItem);
    setPeriod(nextPeriod);
  };
  const policyParams = { domain, policy_id: policyId ?? "" };
  const detail = useQuery({
    queryKey: ["report-v2", "gpo-policy", domain, policyId, snapshot],
    queryFn: () => api.reportV2Data(definition.key, new URLSearchParams({ tab: "gpos", view: "all", ...policyParams, ...(snapshot ? { snapshot } : {}) })),
    enabled,
    staleTime: 60_000, retry: false, refetchOnWindowFocus: false,
  });
  const policy = detail.data?.items.find((row) => guid
    ? String(row.guid).replace(/^\{|\}$/g, "").toLowerCase() === guid.replace(/^\{|\}$/g, "").toLowerCase()
    : row.id === policyId) as PolicyRow | undefined;
  const selectedSnapshot = detail.data?.coverage.snapshot_id;
  const exact = typeof selectedSnapshot === "string" && (!snapshot || selectedSnapshot === snapshot)
    && String(detail.data?.coverage.domain_id) === domain;
  const history = useQuery({
    queryKey: ["report-v2", "gpo-policy-history", domain, policyId, selectedSnapshot, period],
    queryFn: () => api.reportV2Data(definition.key, new URLSearchParams({ tab: "changes", period, ...policyParams, snapshot: String(selectedSnapshot) })),
    enabled: enabled && exact && Boolean(policy),
    staleTime: 60_000, retry: false, refetchOnWindowFocus: false,
  });
  const back = <a className="sli-ds-button" href={backHref}>{t("reports.gpo.back_to_list")}</a>;
  const close = preview ? <Button icon="close" aria-label={t("reports.gpo.close_details")} onClick={preview.onClose}/> : null;
  const renderState = (state: "ok" | "denied" | "error" | "loading", content?: React.ReactNode) => preview ?
    <Panel title={t("reports.gpo.details")} action={close}>{content ?? <span role="status">{t("state.loading")}</span>}</Panel>
    : <ReportLayout title={t("reports.gpo.title")} domain={domain} actions={back} state={state} stateView={content}>{content}</ReportLayout>;
  if (detail.data?.state === "denied" || detail.error instanceof ApiResponseError && [401, 403].includes(detail.error.status))
    return renderState("denied", <ReportDenied reportKey={definition.key}/>);
  if (!enabled || detail.error instanceof ApiResponseError && detail.error.status === 404
      || detail.isSuccess && detail.data.state !== "error" && (!policy || !exact))
    return renderState("ok", <span role="status">{t("reports.gpo.snapshot_unavailable")}</span>);
  if (detail.isError || detail.data?.state === "error") return renderState("error", <div role="alert">{t("reports.gpo.card_failed")}{" "}
    <Button onClick={() => void detail.refetch()}>{t("state.retry")}</Button></div>);
  if (!policy) return renderState("loading");
  const fields = detail.data?.collections as CardCollections | undefined;
  const sources = detail.data?.coverage.policy_sources as Record<string, string | undefined> | undefined;
  const matchedHistory = history.data?.coverage.snapshot_id === selectedSnapshot && String(history.data?.coverage.domain_id) === domain;
  const changes = matchedHistory ? (history.data?.collections as CardCollections | undefined)?.changes ?? [] : [];
  const historyState = history.data?.coverage.policy_history_state;
  const historyCount = historyState === "ok" || historyState === "empty" || changes.length > 0 ? changes.length : undefined;
  const linkCount = policy.link_count ?? (fields?.links?.length ? fields.links.filter((row) => !row.inherited).length : undefined);
  const items = tabs.map((key) => {
    const count = key === "settings" ? policy.setting_count : key === "links" ? linkCount : key === "changes" ? historyCount : undefined;
    return { key, label: <>{t(`reports.gpo.${key}`)}{count == null ? null : <> <b>{count}</b></>}</> };
  });
  const content = () => {
    switch (tab) {
      case "settings": return (fields?.setting_rows ?? fields?.settings)?.length ? <PolicySettings settings={fields?.settings ?? []}
        settingRows={fields?.setting_rows} changes={changes} item={item} policy={policy}
        selectItem={(id) => changeLocation("settings", id)}/> : t(item ? "reports.gpo.setting_unavailable"
          : sources?.report === "observed" ? "reports.gpo.settings_empty" : "reports.gpo.not_observed");
      case "links": return <PolicyLinks rows={fields?.links ?? []} unavailable={linkCount == null}
        truncated={detail.data?.coverage.links_truncated === true}/>;
      case "rights": return <PolicyPermissions aces={fields?.aces ?? []} permissions={fields?.permissions ?? []} sources={sources}/>;
      case "versions": return <>
        <PolicyVersions current={fields?.versions?.[0]}/>
        <GpoSnapshotComparison reportKey={definition.key} domain={domain} policyId={policy.id} revision={detail.dataUpdatedAt}
          observed={typeof detail.data?.coverage.observed_at_utc === "string" ? detail.data.coverage.observed_at_utc : undefined}/>
      </>;
      case "changes": return <>
        <GpoChangePeriod value={period} onChange={(next) => changeLocation("changes", item, next)} window={history.data?.window}/>
        {history.isPending ? <span role="status">{t("state.loading")}</span> :
          history.isError || !matchedHistory || historyState === "unavailable" || history.data?.state === "error" || history.data?.state === "denied" ?
          <div role="alert">{t("reports.gpo.history_failed")}{" "}
            <Button onClick={() => void history.refetch()}>{t("state.retry")}</Button></div>
          : <PolicyChanges changes={changes} settings={fields?.settings ?? []} incomplete={historyState === "not_collected" || historyState === "partial"}/>}
      </>;
    }
  };
  const observed = detail.data?.coverage.observed_at_utc;
  const meta = <>
    {policy.guid ? <><span className="sli-ds-mono">{policy.guid}</span>
      <CopyValue key={policy.guid} value={policy.guid} label={t("reports.gpo.copy_guid")}/></> : null}
    {typeof observed === "string" ? <span>{t("reports.gpo.observed")} <time dateTime={observed} title={observed}>{formatDateTime(observed)}</time></span> : null}
    <PolicyParts status={policy.gpo_status}/>
    {policy.owner || policy.owner_sid ? <span>{t("reports.gpo.owner")} · {policy.owner || policy.owner_sid}
      {policy.owner && policy.owner_sid && policy.owner !== policy.owner_sid ? <> ({policy.owner_sid})</> : null}</span> : null}
  </>;
  const body = <Tabs active={tab} items={items} onChange={(key) => changeLocation(key as PolicyTab, item)}>
    <TabList label={policy.display_name}/>
    <TabPanel>{content()}</TabPanel>
  </Tabs>;
  if (preview) return <Panel title={policy.display_name} action={<div className="sli-ds-header__actions">
    <a className="sli-ds-button" href={preview.fullPage(tab, item, period, false)}
      onClick={(event) => { event.currentTarget.href = preview.fullPage(tab, item, period, true); }}>{t("reports.gpo.open_full")}</a>
    {close}
  </div>}><div className="sli-ds-header__meta">{meta}</div>{body}</Panel>;
  return <ReportLayout title={policy.display_name} domain={domain} actions={back} meta={meta}>{body}</ReportLayout>;
}

function CardTable<Row extends { id: string }>({ caption, rows, columns, emptyContent }: {
  caption: string; rows: Row[]; columns: TableColumn<Row>[]; emptyContent?: string;
}) {
  return <DataTable caption={caption} rows={rows} columns={columns} rowKey={(row) => row.id} stickyHeader={false} showFooter={false}
    emptyContent={emptyContent ?? t("reports.gpo.not_observed")}/>;
}

function PolicyPermissions({ aces, permissions, sources }: {
  aces: Ace[]; permissions: Permission[]; sources?: Record<string, string | undefined>;
}) {
  const aclObserved = aces.length > 0 || sources?.acl === "observed";
  const rows: Ace[] = aclObserved ? aces : permissions;
  const hasObservation = aclObserved || sources?.permissions === "observed";
  return <CardTable caption={t("reports.gpo.rights")} rows={rows}
    emptyContent={t(hasObservation ? "reports.gpo.permissions_empty" : "reports.gpo.not_observed")} columns={[
      { key: "trustee_name", label: t("reports.gpo.trustee"), wrap: true, render: (row) => {
        const name = row.trustee_name?.trim();
        return <>{name || row.trustee_sid || "—"}{name && row.trustee_sid && row.trustee_sid !== name
          ? <div className="sli-ds-text-muted">{row.trustee_sid}</div> : null}</>;
      } },
      { key: "permission", label: t("reports.gpo.allowed"), wrap: true, render: (row) => {
        const label = row.permission && Object.hasOwn(permissionLabels, row.permission) ? permissionLabels[row.permission] : undefined;
        const rights = row.rights?.filter((right) => Object.hasOwn(aceLabels, right)).map((right) => t(aceLabels[right]));
        const permission = aclObserved ? rights?.join(", ") || t("reports.gpo.permission_custom") : label ? t(label) : undefined;
        if (!permission || aclObserved && row.denied == null) return t("reports.gpo.not_observed");
        return row.denied ? t("reports.gpo.permission_denied", { permission }) :
          <>{permission}{!aclObserved && delegatedEdit(row) && <> <Badge tone="warning">{t("reports.gpo.can_edit")}</Badge></>}</>;
      } },
      { key: "inherited", label: t("reports.gpo.inherited"), kind: "boolean" },
      ...(aclObserved ? [{ key: "ace_index", label: t("reports.gpo.ace"), kind: "number" as const }] : []),
    ]}/>;
}

function PolicySettings({ settings, settingRows, changes, item, policy, selectItem }: {
  settings: Setting[]; settingRows?: Setting[]; changes: Change[]; item: string | null; policy: PolicyRow;
  selectItem: (id: string | null) => void;
}) {
  const { formatDateTime } = useDateFormatters();
  const display = useMemo(() => settingRows ? settingRows.map(displaySetting) : displaySettings(settings), [settingRows, settings]);
  const [side, setSide] = useState<Side | "">("");
  const [query, setQuery] = useState("");
  const [category, setCategory] = useState("");
  const [pageSize, setPageSize] = useState(50);
  const [page, setPage] = useState<number>();
  const text = query.trim().toLocaleLowerCase();
  const sideSettings = display.filter((row) => !side || row.side === side);
  const matching = sideSettings.filter((row) =>
    [row.setting_name, row.path, row.category, row.value_display].some((value) => (value ?? "").toLocaleLowerCase().includes(text)));
  const categories = [...new Set(sideSettings.map((row) => row.category))].sort((left, right) => left.localeCompare(right));
  const rows = matching.filter((row) => !category || row.category === category)
    .sort((left, right) => (left.category ?? "").localeCompare(right.category ?? "") ||
      (left.setting_name ?? "").localeCompare(right.setting_name ?? "") || (left.path ?? "").localeCompare(right.path ?? ""));
  const itemIndex = rows.findIndex((row) => row.id === item);
  const pageIndex = Math.min(page ?? Math.floor(Math.max(0, itemIndex) / pageSize), Math.max(0, Math.ceil(rows.length / pageSize) - 1));
  const start = pageIndex * pageSize;
  const visibleRows = rows.slice(start, start + pageSize);
  const lastChanges = new Map<string, Change>();
  for (const change of changes) {
    if (change.object_type === "gpo_setting" && change.field === "value_display" && !lastChanges.has(change.object_id)) lastChanges.set(change.object_id, change);
  }
  const open = (row: Setting) => { setPage(pageIndex); selectItem(item === row.id ? null : row.id); };
  const sideCounts = sides.map((key) => {
    const count = display.filter((row) => row.side === key).length;
    return { key, count: count || (policy[`${key}_setting_count`] === null ? undefined : 0) };
  });
  const columns: TableColumn<ReturnType<typeof displaySetting>>[] = [
    { key: "setting_name", label: t("reports.gpo.parameter"), width: "31%", wrap: true, render: (row) => <button type="button"
      className="sli-ds-table__disclosure" aria-expanded={item === row.id} onClick={(event) => { event.stopPropagation(); open(row); }}>
      <Icon name={item === row.id ? "chevron-down" : "chevron"}/>{row.setting_name || "—"}
    </button> },
    { key: "category", label: t("reports.gpo.category"), width: "17%", wrap: true },
    { key: "value_display", label: t("reports.gpo.value"), width: "25%", wrap: true,
      render: (row) => row.value_display ? <span className="sli-ds-table__value-preview">{row.value_display}</span> : t("reports.gpo.not_observed") },
    { key: "path", label: t("reports.gpo.path"), width: "27%", wrap: true, render: (row) =>
      row.path ? <span className="sli-ds-table__value-preview">{row.path}</span> : "—" },
    ...(!side && sideCounts.every(({ count }) => count) ? [{
      key: "side", label: t("reports.gpo.component"), render: (row: Setting) => t(`reports.gpo.${row.side}`),
    }] : []),
  ];
  return <>
    <div className="sli-ds-split-report__toolbar">
      <div className="sli-ds-header__meta" role="group" aria-label={t("reports.gpo.component")}>
        {[{ key: "" as const, count: display.length }, ...sideCounts].map(({ key, count }) => <FilterChip key={key} count={count} aria-pressed={side === key}
          onClick={() => { setSide(key); setCategory(""); setPage(0); selectItem(null); }}>
          {t(key ? `reports.gpo.${key}` : "reports.gpo.all_settings")}
        </FilterChip>)}
      </div>
      <label className="sli-ds-field" data-grow="" data-search=""><Icon name="search"/><input type="search" aria-label={t("reports.gpo.search_settings")} placeholder={t("reports.gpo.search_settings")}
        value={query} onChange={(event) => { setQuery(event.target.value); setPage(0); }}/></label>
      {categories.length > 1 ? <Select label={t("reports.gpo.category")} value={category}
        onChange={(value) => { setCategory(value); setPage(0); selectItem(null); }}
        options={[{ value: "", label: t("reports.gpo.all_categories") }, ...categories.map((name) => ({ value: name, label: name }))]}/> : null}
    </div>
    {item && !display.some((row) => row.id === item) ? <span role="status">{t("reports.gpo.setting_unavailable")}</span> : null}
    <DataTable caption={t("reports.gpo.settings")} rows={visibleRows} columns={columns} rowKey={(row) => row.id}
      total={rows.length} pageSize={{ value: pageSize, options: [25, 50, 100, 200], onChange: (size) => { setPageSize(size); setPage(0); } }}
      pagination={{ start: start + 1, onPrevious: pageIndex > 0 ? () => setPage(pageIndex - 1) : undefined,
        onNext: start + pageSize < rows.length ? () => setPage(pageIndex + 1) : undefined }}
      onRowClick={open} selectedKey={item} emptyContent={t("reports.gpo.settings_empty")} expandedContent={(row) => {
        if (item !== row.id) return null;
        const change = lastChanges.get(row.id);
        const original = settings.find((setting) => setting.id === row.id);
        const before = original && change?.before_value != null && change.after_value === original.value_display
          ? displaySetting({ ...original, value_display: change.before_value }).value_display : undefined;
        return <div className="sli-ds-table__row-details">
          <dl>
            <dt>{t("reports.gpo.configured_value")}</dt><dd>{row.value_display ?? t("reports.gpo.not_observed")}{typeof before === "string" && change?.observed_at
              ? <span className="sli-ds-text-muted"> · {t("reports.gpo.previous", { value: before, time: formatDateTime(change.observed_at) })}</span> : null}</dd>
            {row.path ? <><dt>{t("reports.gpo.path")}</dt><dd>{row.path}</dd></> : null}
            {row.source_xml_path ? <><dt>{t("reports.gpo.source")}</dt><dd>{row.source_xml_path}</dd></> : null}
            {row.source_status ? <><dt>{t("reports.gpo.source_status")}</dt><dd>{sourceStatus(row.source_status)}</dd></> : null}
            {row.masked ? <><dt>{t("reports.gpo.masking")}</dt><dd>{t("reports.gpo.value_hidden_reason")}</dd></> : null}
            {row.description ? <><dt>{t("reports.gpo.purpose")}</dt><dd>{row.description}</dd></> : null}
          </dl>
          {row.value_display ? <CopyValue key={row.value_display} value={row.value_display}/> : null}
        </div>;
      }}/>
  </>;
}

function CopyValue({ value, label = t("reports.gpo.copy") }: { value: string; label?: string }) {
  const [state, setState] = useState<"ready" | "copied" | "failed">("ready");
  return <button type="button" className="sli-ds-text-button" onClick={async () => {
    try { await navigator.clipboard.writeText(value); setState("copied"); } catch { setState("failed"); }
  }}>{state === "ready" ? label : t(state === "copied" ? "reports.gpo.copied" : "reports.gpo.copy_failed")}</button>;
}

function PolicyVersions({ current }: { current?: Versions }) {
  const components = current ? sides.map((side) => ({ id: side, row: current })) : [];
  return <CardTable caption={t("reports.gpo.versions")} rows={components} columns={[
      { key: "component", label: t("reports.gpo.component"), render: ({ id }) => t(`reports.gpo.${id}`) },
      ...(["directory_version", "sysvol_version"] as const).map((source): TableColumn<typeof components[number]> => ({
        key: source, label: t(source === "directory_version" ? "reports.gpo.ad" : "reports.gpo.sysvol"), kind: "number",
        render: ({ id, row }) => hasMismatch(row, id) ? <strong className="sli-ds-value-mismatch">{row[`${id}_${source}`]}</strong>
          : row[`${id}_${source}`] ?? t(source === "sysvol_version" ? "reports.gpo.sysvol_unavailable" : "reports.gpo.not_observed"),
      })),
      { key: "basis", label: t("reports.gpo.basis"), render: ({ id, row }) => hasMismatch(row, id)
        ? t("reports.gpo.component_mismatch", { component: t(`reports.gpo.${id}`) })
        : row[`${id}_sysvol_version`] == null && row.sysvol_status ? sourceStatus(row.sysvol_status) : "—" },
    ]}/>;
}

export function PolicyChanges({ changes, settings = [], incomplete, policyNames }: {
  changes: Change[]; settings?: Setting[]; incomplete?: boolean; policyNames?: Map<string, string>;
}) {
  const byId = new Map(settings.map((setting) => [setting.id, setting]));
  const display = new Map(displaySettings(settings).map((setting) => [setting.id, setting]));
  const displayed = changes.filter((change) => change.object_type !== "gpo_setting" || !gpoSettingMetadata(change.name)).map((change) => {
    const setting = change.object_type === "gpo_setting" ? byId.get(change.object_id) : undefined;
    const leaf = auditLeaf(setting?.setting_name, setting?.path, setting?.category, setting?.extension);
    if (!leaf) return { ...change, name: display.get(change.object_id)?.setting_name ??
      (change.name === "KeyPath" ? t("reports.gpo.path") : change.object_type === "gpo_setting" ? gpoSettingLabel(change.name) : change.name) };
    const name = auditLeafLabel(leaf, setting?.value_display);
    if (change.field !== "value_display") return { ...change, name, before_value: undefined, after_value: undefined };
    const before = auditLeafValue(leaf, change.before_value, setting?.side);
    const after = auditLeafValue(leaf, change.after_value, setting?.side);
    return { ...change, name, before_value: typeof before === "string" ? before : undefined,
      after_value: typeof after === "string" ? after : undefined };
  });
  if (displayed.length === 0) return <span role="status">{t(incomplete ? "reports.gpo.history_not_observed" : "reports.gpo.changes_empty")}</span>;
  return <CardTable caption={t("reports.gpo.changes")} rows={displayed} columns={[
    { key: "observed_at", label: t("reports.gpo.time"), kind: "datetime", width: "13rem" },
    ...(policyNames ? [{ key: "policy", label: t("reports.gpo.policy"), wrap: true, render: (row: Change) => {
      const id = row.object_type === "gpo" ? row.object_id : row.related_object_id;
      return id ? policyNames.get(id) ?? id : "—";
    } }] : []),
    { key: "name", label: t("reports.gpo.parameter"), render: (row) => {
      const key = [row.field, row.object_type].find((value) => Object.hasOwn(changeLabels, value));
      const subject = row.name || (key ? t(changeLabels[key]) : undefined);
      return subject || row.object_id || "—";
    } },
    { key: "change", label: t("reports.gpo.change"), wrap: true, render: (row) => {
      if (row.before_value != null || row.after_value != null) {
        const value = (text?: string | null) => text === maskedValue ? t("reports.gpo.masked_setting") : text ?? "—";
        return <>{value(row.before_value)} → <b>{value(row.after_value)}</b></>;
      }
      const kind = t(row.kind === "object_added" ? "reports.gpo.added" : row.kind === "object_removed" ? "reports.gpo.removed" : "reports.gpo.changed");
      return row.before_sha256 || row.after_sha256 ? <details><summary>{kind}</summary>
        <span className="sli-ds-mono">{row.before_sha256 || "—"} → {row.after_sha256 || "—"}</span>
      </details> : kind;
    } },
  ]}/>;
}
