import { useMemo, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, ApiResponseError } from "../../api/client";
import type { ReportDefinitionDto } from "../../api/report-v2-types";
import { Badge, Button, DataTable, FactList, FilterChip, ReportLayout, Select, TabList, TabPanel, Tabs, type TableColumn } from "../../design-system";
import { Icon } from "../../design-system/Icon";
import { useDateFormatters } from "../../design-system/useDateFormatters";
import { counted, t, type MessageKey } from "../../i18n";
import { auditLeaf, auditLeafLabel, auditLeafValue } from "./gpo-audit-setting";
import { boundedGpoText, displaySetting, displaySettings, gpoSettingMetadata, isBinarySetting, isTemplateSetting, templateValue, isDn, isSid, maskedValue, projectedSettings, type Setting } from "./gpo-settings";
import { GpoSnapshotComparison, type Versions } from "./GpoSnapshotComparison";
import { ReportDenied } from "../../app/report-v2/ReportDenied";
import { GpoChangePeriod, groupPolicyLinks, PolicyCardLinks, periods, sides, type GpoPeriod, type LinkRow, type Side } from "./GpoPolicyTables";

export type GpoDefinition = ReportDefinitionDto & { visible_settings?: boolean; policy_events?: boolean };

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
type Ace = Permission & { rights?: string[]; ace_index?: number; access_mask?: number; object_type?: string; propagation_flags?: number };
export type Change = { id: string; object_id: string; object_type: string; field: string; kind: string; name?: string; path?: string;
  observed_at?: string; before_value?: string | null; after_value?: string | null; related_object_id?: string;
  before_sha256?: string; after_sha256?: string };
type PolicyEvent = { event_id: number; observed_at: string; controller?: string | null; channel: string; actor?: string | null };
const eventLabels: Record<number, MessageKey> = {
  5136: "reports.gpo.events_5136", 5137: "reports.gpo.events_5137", 5141: "reports.gpo.events_5141",
  6144: "reports.gpo.events_6144", 6145: "reports.gpo.events_6145", 1058: "reports.gpo.events_1058",
};

function PolicyEvents({ rows, state, manage, truncated, onRetry }: {
  rows: PolicyEvent[]; state: string; manage: boolean; truncated: boolean; onRetry: () => void;
}) {
  const events = rows.filter(row => Object.hasOwn(eventLabels, row.event_id));
  return <>
    <h3 className="sli-ds-section-title">{t("reports.gpo.events_title")}</h3>
    {state === "restricted" ? <div role="status">{t("reports.gpo.events_restricted")}</div>
      : state === "error" ? <div role="alert">{t("reports.gpo.events_failed")}{" "}
          <Button onClick={onRetry}>{t("state.retry")}</Button></div>
      : state !== "ok" && state !== "partial" && state !== "limited" ? <div role="status">{t("reports.gpo.events_unavailable")}</div>
      : <>
        {state === "limited" && <div role="status">{t("reports.gpo.events_scope")}</div>}
        {state === "partial" && <div role="status"><Icon name="warning"/> {t("reports.gpo.events_partial")}{" "}
          {manage && <a href="/app/agents">{t("reports.gpo.events_manage")}</a>}
        </div>}
        {events.length === 0 ? state === "ok" ? <div role="status">{t("reports.gpo.events_empty")}</div> : null : <>
          <div>{t("reports.gpo.events_limited")}</div>
          <DataTable caption={t("reports.gpo.events_title")} rows={events.map((event, index) => ({ ...event, index }))}
            rowKey={row => String(row.index)} wrapCells="words" showFooter={false} showEmptyColumns columns={[
              { key: "observed_at", label: t("reports.gpo.time"), kind: "datetime" },
              { key: "controller", label: t("reports.gpo.events_source"), minWidth: "20ch" },
              { key: "event_id", label: t("reports.gpo.events_id"), render: row => <>{row.channel} {String(row.event_id)}</> },
              { key: "result", label: t("reports.gpo.events_result"), render: row => t(eventLabels[row.event_id]) },
              { key: "actor", label: t("reports.gpo.events_actor"), render: row =>
                [5136, 5137, 5141].includes(row.event_id) ? boundedGpoText(row.actor) || "—" : "—" },
            ]}/>
          {truncated && <div role="status">{t("reports.gpo.events_truncated")}</div>}
        </>}
      </>}
  </>;
}

type CardCollections = { policy_events?: PolicyEvent[]; settings?: Setting[]; setting_rows?: Setting[]; visible_setting_rows?: Setting[];
  links?: LinkRow[]; permissions?: Permission[]; aces?: Ace[]; versions?: Versions[]; changes?: Change[] };
export const policyTabs = ["settings", "links", "rights", "versions", "changes"] as const;
export type PolicyTab = typeof policyTabs[number];

const permissionLabels: Record<string, MessageKey> = {
  GpoRead: "reports.gpo.permission_read", GpoApply: "reports.gpo.permission_apply", GpoEdit: "reports.gpo.permission_edit",
  GpoEditDeleteModifySecurity: "reports.gpo.permission_manage", GpoCustom: "reports.gpo.permission_custom", GpoNone: "reports.gpo.permission_none",
};
const aceLabels: Record<string, MessageKey> = {
  read_control: "reports.gpo.read_permissions", read_property: "reports.gpo.read_properties",
  apply: "reports.gpo.permission_apply", edit: "reports.gpo.permission_edit",
  modify_permissions: "reports.gpo.modify_permissions", modify_owner: "reports.gpo.modify_owner",
};

const wellKnownTrustees: Record<string, MessageKey> = {
  "S-1-1-0": "reports.gpo.trustee_everyone", "S-1-5-9": "reports.gpo.trustee_domain_controllers",
  "S-1-5-11": "reports.gpo.trustee_authenticated", "S-1-5-18": "reports.gpo.trustee_system",
};
const domainAdmin = /^S-1-5-21-(?:\d+-){3}512$/i;
const enterpriseAdmin = /^S-1-5-21-(?:\d+-){3}519$/i;
const applyGuid = "edacfd8f-ffb3-11d1-b41d-00a0c968f939";
const zeroGuid = "00000000-0000-0000-0000-000000000000";
const additionalRights: [number, MessageKey][] = [
  [0x1, "reports.gpo.ace_create_child"], [0x2, "reports.gpo.ace_delete_child"], [0x4, "reports.gpo.ace_list_children"],
  [0x8, "reports.gpo.ace_validated_write"], [0x40, "reports.gpo.ace_delete_tree"], [0x80, "reports.gpo.ace_list_object"],
  [0x10000, "reports.gpo.ace_delete"], [0x100000, "reports.gpo.ace_synchronize"], [0x1000000, "reports.gpo.ace_system_security"],
];

function trusteeName(name?: string, sid?: string) {
  const observed = boundedGpoText(name)?.trim();
  if (observed && !isSid(observed) && !isDn(observed)) return observed;
  const key = sid?.toUpperCase() ?? "";
  if (Object.hasOwn(wellKnownTrustees, key)) return t(wellKnownTrustees[key]);
  if (domainAdmin.test(key)) return t("reports.gpo.trustee_domain_admins");
  if (enterpriseAdmin.test(key)) return t("reports.gpo.trustee_enterprise_admins");
  return t("reports.gpo.trustee_unknown");
}

function usesDefaultPermissions(rows: Ace[], acl: boolean, domainSid?: string) {
  if (rows.length !== (acl ? 6 : 5) || !domainSid || rows.some((row) => row.denied !== false || row.inherited !== false)) return false;
  const grants = new Set(rows.map((row) => acl ? JSON.stringify([row.trustee_sid, row.access_mask, row.object_type, row.propagation_flags])
    : JSON.stringify([row.trustee_sid, row.permission])));
  if (!acl) return [
    [domainSid + "-512", "GpoEditDeleteModifySecurity"], [domainSid + "-519", "GpoEditDeleteModifySecurity"],
    ["S-1-5-18", "GpoEditDeleteModifySecurity"], ["S-1-5-11", "GpoApply"], ["S-1-5-9", "GpoRead"],
  ].every((grant) => grants.has(JSON.stringify(grant)));
  return [
    [domainSid + "-512", 0xf01ff, zeroGuid, 0], [domainSid + "-519", 0xf01ff, zeroGuid, 0], ["S-1-5-18", 0xf01ff, zeroGuid, 0],
    ["S-1-5-9", 0x20094, zeroGuid, 0], ["S-1-5-11", 0x20094, zeroGuid, 0], ["S-1-5-11", 0x100, applyGuid, 0],
  ].every((grant) => grants.has(JSON.stringify(grant)));
}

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

export function GpoPolicyCard({ definition, domain, initial, backHref }: {
  definition: GpoDefinition; domain: string; initial: URLSearchParams; backHref: string;
}) {
  const guid = initial.get("policy");
  const policyId = guid ?? initial.get("policy_id");
  const snapshot = initial.get("snapshot");
  const enabled = Boolean(domain && policyId && (guid || snapshot));
  const [tab, setTab] = useState<PolicyTab>(() => policyTabs.find((key) => key === initial.get("detail_tab")) ?? "settings");
  const [period, setPeriod] = useState<GpoPeriod>(() => periods.find((key) => key === initial.get("period")) ?? "90d");
  const [item, setItem] = useState(initial.get("setting"));
  const { formatDateTime } = useDateFormatters();
  const changeLocation = (nextTab: PolicyTab, nextItem: string | null, nextPeriod = period) => {
    const address = new URL(window.location.href);
    address.searchParams.set("detail_tab", nextTab);
    if (nextItem) address.searchParams.set("setting", nextItem);
    else address.searchParams.delete("setting");
    if (nextTab === "changes") address.searchParams.set("period", nextPeriod);
    window.history.replaceState(window.history.state, "", address);
    setTab(nextTab);
    setItem(nextItem);
    setPeriod(nextPeriod);
  };
  const policyParams = { domain, policy_id: policyId ?? "" };
  const visibleSettings = definition.visible_settings === true;
  const detail = useQuery({
    queryKey: ["report-v2", "gpo-policy", domain, policyId, snapshot, visibleSettings],
    queryFn: () => api.reportV2Data(definition.key, new URLSearchParams({ tab: "gpos", view: "all", ...policyParams,
      ...(snapshot ? { snapshot } : {}), ...(visibleSettings ? { visible_settings: "1" } : {}) })),
    enabled,
    staleTime: 60_000, retry: false, refetchOnWindowFocus: false,
  });
  const policy = detail.data?.items.find((row) => guid
    ? String(row.guid).replace(/^\{|\}$/g, "").toLowerCase() === guid.replace(/^\{|\}$/g, "").toLowerCase()
    : row.id === policyId) as PolicyRow | undefined;
  const selectedSnapshot = detail.data?.coverage.snapshot_id;
  const exact = typeof selectedSnapshot === "string" && (!snapshot || selectedSnapshot === snapshot)
    && String(detail.data?.coverage.domain_id) === domain;
  const fields = detail.data?.collections as CardCollections | undefined;
  const settings = useMemo(() => {
    if (fields?.visible_setting_rows) return fields.visible_setting_rows.map(displaySetting);
    if (!fields?.setting_rows) return displaySettings(fields?.settings ?? []);
    return projectedSettings(fields.setting_rows);
  }, [fields]);
  const links = useMemo(() => groupPolicyLinks(fields?.links ?? []), [fields]);
  const history = useQuery({
    queryKey: ["report-v2", "gpo-policy-history", domain, policyId, selectedSnapshot, period],
    queryFn: ({ signal }) => api.reportV2Data(definition.key, new URLSearchParams({ tab: "changes", period, ...policyParams, snapshot: String(selectedSnapshot) }), signal),
    enabled: enabled && exact && Boolean(policy) && (tab === "changes" || tab === "settings" && Boolean(item)),
    staleTime: 60_000, retry: false, refetchOnWindowFocus: false,
  });
  const events = useQuery({
    queryKey: ["report-v2", "gpo-policy-events", domain, policyId, selectedSnapshot, period],
    queryFn: ({ signal }) => api.reportV2Data(definition.key, new URLSearchParams({
      tab: "changes", period, ...policyParams, snapshot: String(selectedSnapshot), policy_events: "1",
    }), signal),
    enabled: definition.policy_events === true && enabled && exact && Boolean(policy) && tab === "changes",
    staleTime: 60_000, retry: false, refetchOnWindowFocus: false,
  });
  const back = <a className="sli-ds-button" href={backHref}>{t("reports.gpo.back_to_list")}</a>;
  const renderState = (state: "ok" | "denied" | "error" | "loading", content?: React.ReactNode) =>
    <ReportLayout title={t("reports.gpo.title")} domain={domain} actions={back} state={state} stateView={content}>{content}</ReportLayout>;
  if (detail.data?.state === "denied" || detail.error instanceof ApiResponseError && [401, 403].includes(detail.error.status))
    return renderState("denied", <ReportDenied reportKey={definition.key}/>);
  if (!enabled || detail.error instanceof ApiResponseError && detail.error.status === 404
      || detail.isSuccess && detail.data.state !== "error" && (!policy || !exact))
    return renderState("ok", <span role="status">{t("reports.gpo.snapshot_unavailable")}</span>);
  if (detail.isError || detail.data?.state === "error") return renderState("error", <div role="alert">{t("reports.gpo.card_failed")}{" "}
    <Button onClick={() => void detail.refetch()}>{t("state.retry")}</Button></div>);
  if (!policy) return renderState("loading");
  const sources = detail.data?.coverage.policy_sources as Record<string, string | undefined> | undefined;
  const matchedHistory = history.data?.coverage.snapshot_id === selectedSnapshot && String(history.data?.coverage.domain_id) === domain;
  const changes = matchedHistory ? (history.data?.collections as CardCollections | undefined)?.changes ?? [] : [];
  const historyState = history.data?.coverage.policy_history_state;
  const matchedEvents = events.data?.coverage.snapshot_id === selectedSnapshot && String(events.data?.coverage.domain_id) === domain;
  const eventState = events.isError ? "error"
    : matchedEvents && typeof events.data?.coverage.policy_events_state === "string"
      ? events.data.coverage.policy_events_state : "unavailable";
  const linkCount = links.length || (policy.link_count === 0 || sources?.links === "observed" ? 0 : undefined);
  const items = policyTabs.map((key) => {
    const count = key === "settings" && (settings.length || policy.setting_count != null) ? settings.length : key === "links" ? linkCount : undefined;
    return { key, label: <>{t(`reports.gpo.${key}`)}{count == null ? null : <> <b>{count}</b></>}</> };
  });
  const content = () => {
    switch (tab) {
      case "settings": return settings.length ? <PolicySettings settings={fields?.settings ?? []}
        display={settings} changes={changes} item={item} policy={policy}
        selectItem={(id) => changeLocation("settings", id)}/> : t(item ? "reports.gpo.setting_unavailable"
          : sources?.report === "observed" ? "reports.gpo.settings_empty" : "reports.gpo.not_observed");
      case "links": return <PolicyCardLinks groups={links} unavailable={linkCount == null}/>;
      case "rights": return <>
        <FactList facts={[{ label: t("reports.gpo.owner"), value: policy.owner || policy.owner_sid
          ? boundedGpoText(policy.owner) || boundedGpoText(policy.owner_sid) : "—" }]}/>
        <PolicyPermissions aces={fields?.aces ?? []} permissions={fields?.permissions ?? []} sources={sources}
          domainSid={boundedGpoText(detail.data?.coverage.domain_sid as string | undefined)}/>
      </>;
      case "versions": return <GpoSnapshotComparison reportKey={definition.key} domain={domain} policyId={policy.id} revision={detail.dataUpdatedAt}
        observed={typeof detail.data?.coverage.observed_at_utc === "string" ? detail.data.coverage.observed_at_utc : undefined}/>;
      case "changes": return <>
        <GpoChangePeriod value={period} onChange={(next) => changeLocation("changes", item, next)} window={history.data?.window}/>
        {definition.policy_events && <>
          {events.isPending ? <span role="status">{t("state.loading")}</span> :
            <PolicyEvents state={eventState}
              rows={matchedEvents && !events.isError ? (events.data?.collections as CardCollections | undefined)?.policy_events ?? [] : []}
              manage={events.data?.coverage.policy_events_manage === true} truncated={events.data?.coverage.policy_events_truncated === true}
              onRetry={() => void events.refetch()}/>}
          <h3 className="sli-ds-section-title">{t("reports.gpo.events_changes")}</h3>
        </>}
        {history.isPending ? <span role="status">{t("state.loading")}</span> :
          history.isError || !matchedHistory || historyState === "unavailable" || history.data?.state === "error" || history.data?.state === "denied" ?
          <div role="alert">{t("reports.gpo.history_failed")}{" "}
            <Button onClick={() => void history.refetch()}>{t("state.retry")}</Button></div>
          : definition.policy_events && changes.length === 0 ? <span role="status">{t("reports.gpo.events_snapshot_empty")}</span>
          : <PolicyChanges changes={changes} settings={fields?.settings ?? []}/>}
      </>;
    }
  };
  const observed = detail.data?.coverage.observed_at_utc;
  const meta = typeof observed === "string" ? <time dateTime={observed}>{formatDateTime(observed)}</time> : undefined;
  const body = <Tabs active={tab} items={items} onChange={(key) => changeLocation(key as PolicyTab, item)}>
    <TabList label={policy.display_name}/>
    <TabPanel>{content()}</TabPanel>
  </Tabs>;
  return <ReportLayout title={boundedGpoText(policy.display_name) ?? ""} domain={domain} actions={back} meta={meta}>{body}
    {(policy.guid || policy.owner || policy.owner_sid) && <details><summary>{t("reports.gpo.raw_data")}</summary>
      {policy.guid && <div><span className="sli-ds-mono">{boundedGpoText(policy.guid)}</span>{" "}
        <CopyValue value={boundedGpoText(policy.guid)!} label={t("reports.gpo.copy_guid")}/></div>}
      {(policy.owner || policy.owner_sid) && <div>{t("reports.gpo.owner")} · {boundedGpoText(policy.owner)}{" "}{boundedGpoText(policy.owner_sid)}</div>}
    </details>}
  </ReportLayout>;
}

function CardTable<Row extends { id: string }>({ caption, rows, columns, emptyContent, showEmptyColumns }: {
  caption: string; rows: Row[]; columns: TableColumn<Row>[]; emptyContent?: string; showEmptyColumns?: boolean;
}) {
  return <DataTable caption={caption} rows={rows} columns={columns} rowKey={(row) => row.id} pageScroll showFooter={false}
    showEmptyColumns={showEmptyColumns} emptyContent={emptyContent ?? t("reports.gpo.not_observed")}/>;
}

function aceRights(row: Ace) {
  const original = row.access_mask ?? 0;
  const mask = original | (original & 0x10000000 ? 0xf01ff : 0)
    | (original & 0x80000000 ? 0x20094 : 0) | (original & 0x40000000 ? 0x20028 : 0);
  const type = row.object_type?.toLowerCase();
  const labels = (row.rights ?? []).filter((right) => Object.hasOwn(aceLabels, right)
    && (right !== "apply" || !type || type === applyGuid)).map((right) => aceLabels[right]);
  labels.push(...additionalRights.filter(([bit]) => mask & bit).map(([, label]) => label));
  if (type && type !== zeroGuid) {
    if (mask & 0x10) labels.push("reports.gpo.ace_read_selected");
    if (mask & 0x20) labels.push("reports.gpo.ace_write_selected");
  }
  if (mask & 0x100 && type !== applyGuid) labels.push(type && type !== zeroGuid
    ? "reports.gpo.ace_extended_selected" : "reports.gpo.ace_extended_all");
  return [...new Set(labels)].map((label) => t(label)).join(", ");
}

function PolicyPermissions({ aces, permissions, sources, domainSid }: {
  aces: Ace[]; permissions: Permission[]; sources?: Record<string, string | undefined>; domainSid?: string;
}) {
  const aclObserved = aces.length > 0 || sources?.acl === "observed";
  const rows: Ace[] = aclObserved ? aces : permissions;
  const source = aclObserved ? sources?.acl : sources?.permissions;
  const table = <CardTable caption={t("reports.gpo.rights")} rows={rows} showEmptyColumns
    emptyContent={source === "observed" ? t("reports.gpo.permissions_empty") : "—"} columns={[
    { key: "trustee_name", label: t("reports.gpo.trustee"), wrap: true, render: (row) =>
      trusteeName(row.trustee_name, row.trustee_sid) },
    { key: "permission", label: t("reports.gpo.allowed"), wrap: true, render: (row) => {
      const label = row.permission && Object.hasOwn(permissionLabels, row.permission) ? permissionLabels[row.permission] : undefined;
      const permission = aclObserved ? aceRights(row) : label && label !== "reports.gpo.permission_custom" ? t(label) : undefined;
      if (!permission || aclObserved && row.denied == null) return "—";
      return <>{row.denied ? t("reports.gpo.permission_denied", { permission }) : permission}
        {!aclObserved && delegatedEdit(row) && <> <Badge tone="warning">{t("reports.gpo.can_edit")}</Badge></>}
        {row.inherited && <div className="sli-ds-text-muted">{t("reports.gpo.inherited")}</div>}
      </>;
    } },
  ]}/>;
  return source === "observed" && usesDefaultPermissions(rows, aclObserved, domainSid)
    ? <details><summary>{t("reports.gpo.default_permissions")}</summary>{table}</details> : table;
}

function principalCount(principals: string[]) {
  const groups = principals.every((principal) => /^BUILTIN\\/i.test(principal)
    || /^S-1-5-32-\d+$/i.test(principal) || /^(?:S-1-1-0|S-1-5-(?:9|11))$/i.test(principal)
    || /^S-1-5-21-(?:\d+-){3}(?:51[2-9]|52[015-7]|553|57[12])$/i.test(principal)
    || /^(?:Everyone|Authenticated Users|Enterprise Domain Controllers|Domain Admins|Enterprise Admins|Domain Users|Domain Computers|Domain Controllers|Все|Прошедшие проверку|Контроллеры домена предприятия|Администраторы домена|Администраторы предприятия|Пользователи домена|Компьютеры домена|Контроллеры домена)$/i
      .test(principal.split("\\").at(-1) ?? ""));
  return groups ? counted(principals.length, "groups") : t("reports.gpo.principal_count", { count: principals.length });
}

function PolicySettings({ settings, display, changes, item, policy, selectItem }: {
  settings: Setting[]; display: ReturnType<typeof displaySetting>[]; changes: Change[]; item: string | null; policy: PolicyRow;
  selectItem: (id: string | null) => void;
}) {
  const { formatDateTime } = useDateFormatters();
  const [side, setSide] = useState<Side | "">("");
  const [query, setQuery] = useState("");
  const [category, setCategory] = useState("");
  const [pageSize, setPageSize] = useState(50);
  const [page, setPage] = useState<number>();
  const text = query.trim().toLocaleLowerCase();
  const sideSettings = display.filter((row) => !side || row.side === side);
  const matching = sideSettings.filter((row) =>
    [row.setting_name, row.path, row.category, row.value_display, ...row.principals].some((value) => (value ?? "").toLocaleLowerCase().includes(text)));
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
    { key: "value_display", label: t("reports.gpo.value"), width: "39%", wrap: true, render: (row) =>
      row.principals.length ? principalCount(row.principals)
        : row.value_display ? <span className="sli-ds-table__value-preview">{row.value_display}</span> : t("reports.gpo.not_received") },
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
        maxLength={256} value={query} onChange={(event) => { setQuery(event.target.value); setPage(0); }}/></label>
      {categories.length > 1 ? <Select label={t("reports.gpo.category")} value={category}
        onChange={(value) => { setCategory(value); setPage(0); selectItem(null); }}
        options={[{ value: "", label: t("reports.gpo.all_categories") }, ...categories.map((name) => ({ value: name, label: name }))]}/> : null}
    </div>
    {item && !display.some((row) => row.id === item) ? <span role="status">{t("reports.gpo.setting_unavailable")}</span> : null}
    <DataTable pageScroll caption={t("reports.gpo.settings")} rows={visibleRows} columns={columns} rowKey={(row) => row.id}
      total={rows.length} pageSize={{ value: pageSize, options: [25, 50, 100, 200], onChange: (size) => { setPageSize(size); setPage(0); } }}
      pagination={{ start: start + 1, onPrevious: pageIndex > 0 ? () => setPage(pageIndex - 1) : undefined,
        onNext: start + pageSize < rows.length ? () => setPage(pageIndex + 1) : undefined }}
      onRowClick={open} selectedKey={item} emptyContent={t("reports.gpo.settings_empty")} expandedContent={(row) => {
        if (item !== row.id) return null;
        const change = lastChanges.get(row.id);
        const original = settings.find((setting) => setting.id === row.id);
        const before = original && change?.before_value != null && change.after_value === original.value_display
          ? displaySetting({ ...original, value_display: change.before_value }).value_display : undefined;
        const names = row.principals.map((principal) => trusteeName(principal, isSid(principal) ? principal : undefined));
        const raw = row.principals.filter((principal, index) => principal !== names[index]);
        const copy = names.length ? names.join("\n") : row.value_display;
        return <div className="sli-ds-table__row-details">
          <dl>
            <dt>{t("reports.gpo.configured_value")}</dt><dd>{names.length ? <ul>{names.map((name, index) => <li key={index}>{name}</li>)}</ul>
              : row.value_display ?? t("reports.gpo.not_received")}{!names.length && typeof before === "string" && change?.observed_at
              ? <span className="sli-ds-text-muted"> · {t("reports.gpo.previous", { value: before, time: formatDateTime(change.observed_at) })}</span> : null}</dd>
            {row.description ? <><dt>{t("reports.gpo.purpose")}</dt><dd>{row.description}</dd></> : null}
          </dl>
          {copy ? <CopyValue key={copy} value={copy}/> : null}
          {(row.path || row.source_xml_path || raw.length > 0) && <details><summary>{t("reports.gpo.raw_data")}</summary>
            <dl>
              {row.path && <><dt>{t("reports.gpo.path")}</dt><dd>{row.path}</dd></>}
              {row.source_xml_path && <><dt>{t("reports.gpo.source")}</dt><dd>{boundedGpoText(row.source_xml_path)}</dd></>}
              {raw.length > 0 && <><dt>{t("reports.gpo.trustee")}</dt><dd>{raw.join(", ")}</dd></>}
            </dl>
          </details>}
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

function changeSetting(change: Change, byId?: Map<string, Setting>) {
  const setting = byId?.get(change.object_id);
  return { ...setting, setting_name: change.name ?? setting?.setting_name, path: change.path ?? setting?.path };
}

export const visibleChanges = (changes: Change[], byId?: Map<string, Setting>) =>
  changes.filter(change => change.object_type !== "gpo_setting" || !gpoSettingMetadata(changeSetting(change, byId)));

export function PolicyChanges({ changes, settings = [], policyNames }: {
  changes: Change[]; settings?: Setting[]; policyNames?: Map<string, string>;
}) {
  const byId = new Map(settings.map((setting) => [setting.id, setting]));
  const display = new Map(displaySettings(settings).map((setting) => [setting.id, setting]));
  const displayed = visibleChanges(changes, byId).map((change) => {
    const setting = change.object_type === "gpo_setting" ? byId.get(change.object_id) : undefined;
    const row = changeSetting(change, byId);
    const template = change.object_type === "gpo_setting" && isTemplateSetting(row);
    const leaf = template ? undefined : auditLeaf(setting?.setting_name, setting?.path, setting?.category, setting?.extension);
    if (!leaf) {
      const renderValue = (value?: string | null) => {
        const text = boundedGpoText(value);
        if (!text || text === maskedValue || isBinarySetting({ ...row, value_display: text })) return undefined;
        if (template && change.field === "value_display") return templateValue(text);
        if (isSid(text) || isDn(text)) return undefined;
        if (change.object_type === "gpo_setting" && change.field === "value_display" && setting) {
          const formatted = displaySetting({ ...setting, value_display: text });
          return formatted.principals.length ? principalCount(formatted.principals) : formatted.value_display;
        }
        return change.object_type === "gpo_setting" && /^(?:path|category|setting_name)$/.test(change.field) ? undefined : text;
      };
      return { ...change, name: template ? boundedGpoText(row.setting_name) : display.get(change.object_id)?.setting_name
        ?? (change.object_type === "gpo_link" ? boundedGpoText(change.name) : undefined),
      before_value: renderValue(change.before_value), after_value: renderValue(change.after_value) };
    }
    const name = auditLeafLabel(leaf, setting?.value_display);
    if (change.field !== "value_display") return { ...change, name, before_value: undefined, after_value: undefined };
    const before = auditLeafValue(leaf, change.before_value, setting?.side);
    const after = auditLeafValue(leaf, change.after_value, setting?.side);
    return { ...change, name, before_value: typeof before === "string" ? before : undefined,
      after_value: typeof after === "string" ? after : undefined };
  });
  if (displayed.length === 0) return <span role="status">{t("reports.gpo.changes_empty")}</span>;
  return <CardTable caption={t("reports.gpo.changes")} rows={displayed} columns={[
    { key: "observed_at", label: t("reports.gpo.time"), kind: "datetime", width: "13rem" },
    ...(policyNames ? [{ key: "policy", label: t("reports.gpo.policy"), wrap: true, render: (row: Change) => {
      const id = row.object_type === "gpo" ? row.object_id : row.related_object_id;
      return id ? boundedGpoText(policyNames.get(id)) ?? t("reports.gpo.unnamed_policy") : "—";
    } }] : []),
    { key: "name", label: t("reports.gpo.parameter"), render: (row) => {
      const key = [row.field, row.object_type].find((value) => Object.hasOwn(changeLabels, value));
      const subject = row.name || (key ? t(changeLabels[key]) : undefined);
      return subject || t("reports.gpo.change");
    } },
    { key: "change", label: t("reports.gpo.change"), wrap: true, render: (row) => {
      if (row.before_value != null || row.after_value != null) {
        return <>{row.before_value ?? "—"} → <b>{row.after_value ?? "—"}</b></>;
      }
      const kind = t(row.kind === "object_added" ? "reports.gpo.added" : row.kind === "object_removed" ? "reports.gpo.removed" : "reports.gpo.changed");
      return <>{kind}{(row.before_sha256 || row.after_sha256) && <details><summary>{t("reports.gpo.raw_data")}</summary>
        <span className="sli-ds-mono">{boundedGpoText(row.before_sha256) || "—"} → {boundedGpoText(row.after_sha256) || "—"}</span>
      </details>}</>;
    } },
  ]}/>;
}
