import { Select } from "../../design-system/Select";
import { useEffect, useMemo, useState } from "react";
import { useInfiniteQuery, useQueries } from "@tanstack/react-query";
import { api, ApiResponseError } from "../../api/client";
import type { ReportDefinitionDto, ReportResultDto } from "../../api/report-v2-types";
import { DataTable, FactList, Icon, ReportLayout, SeverityBadge, StateView, TabList, Tabs, type TableColumn } from "../../design-system";
import { plural, t, type MessageKey } from "../../i18n";
import { formatNumber, EMPTY_VALUE } from "../../shared/format";
import { useTimeZone } from "../../shared/time-zone";
import { formatDateTime } from "../../shared/date-time";
import { computerRole } from "../../plugins/ad/ComputerChecks";
import { safeInvestigationReturnTo } from "../investigation-context";
import { preserveNavigationView } from "../navigation";
import { useEffectiveAccess } from "../App";
import { adSettingsHref } from "../admin/ad-settings-link";
import { tableColumns } from "./DetailSection";
import { withReturnTo } from "./legacy";
import { ReportDenied } from "./ReportDenied";
import { apiParams, searchFromValues, valuesFromSearch, valuesReady, reportHref, paramOptions } from "./state";

type Row = Record<string, unknown>;
const tabs = ["controls", "changes", "privileged_changes", "spn_collisions", "semantic"] as const;
const categories = ["domain_controllers", "replication", "dns", "policies", "trusts", "other"] as const;
const objectTypes = ["password_policy", "domain_controller", "domain", "replication_link", "domain_trust"] as const;
const category = (row: Row) => categories.find((key) => key === row.category) ?? "other";
const results = ["all", "failed", "not_evaluated", "policy_not_defined", "passed"] as const;
type ParameterFilters = { result: (typeof results)[number]; query: string; category: string; objectType: string };
const copy = (key: string, params?: Record<string, string | number>) => t(`reports.ad.state.${key}` as MessageKey, params);
const id = (row: Row) => String(row.row_id ?? row.id ?? "");
const text = (value: unknown) => typeof value === "string" && value.trim() ? value.trim().slice(0, 512) : undefined;
const controllerName = (value: unknown) => {
  const name = text(value);
  return name?.match(/^CN=(?:NTDS Settings,CN=)?([^,]+),/i)?.[1] ?? name;
};

const observed = (row: Row) => row.actual_value != null
  && !["", "—", "unknown", "unavailable", "timeout", "not_collected", "not_evaluated", "partial"].includes(String(row.actual_value).toLowerCase());
const group = (row: Row) => row.qualification === "failed" || row.qualification === "passed" || row.qualification === "policy_not_defined"
  ? row.qualification : "not_evaluated";
const outcome = (row: Row) => row.qualification === "failed" ? copy("deviation") : row.qualification === "passed" ? copy("passed")
  : row.qualification === "policy_not_defined" ? copy("no_requirement") : copy("filter.not_evaluated");
const label = (row: Row) => row.control_id === "dc.sysvol" || row.control_id === "dc.netlogon"
  ? t(`reports.v2.ad.infrastructure.controls.${row.control_id}.label`) : text(row.label) ?? EMPTY_VALUE;
const objectName = (row: Row) => {
  const name = text(row.entity_type === "password_policy" ? row.domain_name : row.entity_name);
  return name ? name.split(/\s*(?:→|->)\s*/).map(controllerName).join(" → ") : EMPTY_VALUE;
};
const expected = (row: Row) => row.authority === "not_defined" || group(row) === "policy_not_defined" ? copy("no_requirement")
  : text(row.expected_condition)?.replace(/^(?:Правило отчёта|Report rule) v1:\s*/i, "") || undefined;
const entityId = (entity: unknown) => /^[1-9]\d*$/.test(String(entity)) ? String(entity) : null;
const source = (row: Row) => !observed(row) ? "" : typeof row.fact_source === "string" ? text(row.fact_source) ?? ""
  : row.authority === "collector_diagnostic" && row.entity_type === "domain_controller" ? copy("diagnostics")
  : row.source_section === "domain_health" && row.entity_type === "replication_link" ? copy("replication")
  : row.source_section === "domain_posture" || row.source_section === "domain_health" ? copy("directory_source") : "";
const inApp = (path: string) => withReturnTo(path, `${window.location.pathname}${window.location.search}`);

function entityLink(name: string, entity: unknown) {
  return entityId(entity) ? <a href={inApp(`/app/entities/${encodeURIComponent(String(entity))}`)} onClick={(event) => event.stopPropagation()}>{name}</a> : name;
}

function objectLink(row: Row) {
  return entityLink(objectName(row), row.entity_type === "password_policy" ? row.domain_entity_id : row.entity_id);
}

function controllerEvents(row: Row) {
  const host = row.entity_type === "domain_controller" && typeof row.object_context === "object" && row.object_context !== null
    ? (row.object_context as Row).dns_host_name : undefined;
  return typeof host === "string" && host ? <a href={inApp(reportHref("events.journal", { server: host.slice(0, 256), domain: String(row.domain_id ?? "") }))}>{copy("object_events")}</a> : null;
}

function problemLink(row: Row) {
  return /^[1-9]\d*$/.test(String(row.finding_id))
    ? <a href={reportHref("security.problems", { id: String(row.finding_id), domain: String(row.domain_id ?? "") })}>{copy("open_problem")}</a> : null;
}

function Failure({ subject, retry }: { subject: string; retry: () => void }) {
  return <div role="alert">{copy("load_failed", { subject })}{" "}<button type="button" className="sli-ds-button" onClick={retry}>{t("state.retry")}</button></div>;
}

const historyUnavailable = ["error", "denied", "unavailable", "processing"];

function ParameterHistory({ row, reportKey, params }: { row: Row; reportKey: string; params: string }) {
  const history = useInfiniteQuery({ queryKey: ["report-v2", reportKey, "history", id(row), params, row.observed_at_utc],
    initialPageParam: null as string | null,
    getNextPageParam: (last: ReportResultDto, _pages, _cursor, cursors) => last.items.length > 0 && last.has_more
      && last.next_cursor && !cursors.includes(last.next_cursor) ? last.next_cursor : null,
    queryFn: async ({ pageParam }) => {
      const query = new URLSearchParams(params);
      if (pageParam) query.set("cursor", pageParam);
      const page = await api.reportV2Detail(reportKey, id(row), query);
      if (historyUnavailable.includes(page.state)) throw new Error(page.state);
      return page;
    }, retry: false, staleTime: 60_000, refetchOnWindowFocus: false });
  const items = history.data?.pages.flatMap((page) => page.items) ?? [];
  const title = copy("history_title", { parameter: label(row), object: objectName(row) });
  const columns: TableColumn<Row>[] = [
    { key: "observed_at_utc", label: copy("since"), kind: "datetime", width: "var(--sli-field-min-width)" },
    { key: "actual_text", label: copy("value"), width: "var(--sli-field-max-width)", render: (item) => item === items[0] ? <strong>{valueText(item, row)}</strong> : valueText(item, row) },
  ];
  if (!history.isPending && !history.isError && !items.length) return null;
  return <section className="sli-ds-table__detail">
    <h3>{title}</h3>
    {history.isPending ? <StateView state="loading" compact skeleton="table"/>
      : history.isError && !items.length ? <Failure subject={copy("history_subject")} retry={() => void history.refetch()}/>
      : <DataTable caption={title} columns={columns} rows={items}
        rowKey={(item) => String(item.row_id ?? item.observed_at_utc)} stickyHeader={false} showFooter={Boolean(history.hasNextPage) && !history.isFetchNextPageError}
        hasMore={history.hasNextPage && !history.isFetchNextPageError} loadingMore={history.isFetchingNextPage}
        onLoadMore={() => void history.fetchNextPage()} emptyContent={EMPTY_VALUE}/>}
    {history.isFetchNextPageError ? <Failure subject={copy("history_subject")} retry={() => void history.fetchNextPage()}/> : null}
  </section>;
}

function quantity(unit: "characters" | "passwords" | "attempts" | "days" | "minutes", count: number) {
  const form = plural(count, { one: "one", few: "few", many: "many", other: "many" });
  return copy(`${unit}.${form}`, { count: formatNumber(count) });
}

function valueText(item: Row, parameter = item): string {
  const value = item.actual_value;
  if (!observed(item)) return copy("not_collected");
  if (value === "not_required") return copy("not_required");
  if (value === "single_controller") return copy("single_controller");
  const number = typeof value === "number" ? value : typeof value === "string" && /^\d+$/.test(value) ? Number(value) : null;
  switch (parameter.control_id) {
    case "dc.advertising": if (value === "passed") return copy("advertised"); break;
    case "dc.connectivity": if (value === "passed") return copy("responding"); break;
    case "dc.services": if (value === "passed" || value === "failed") return copy(value === "passed" ? "running" : "service_check_failed"); break;
    case "dc.sysvol": case "dc.netlogon": if (value === "passed" || value === "failed") return copy(value === "passed" ? "accessible" : "share_check_failed"); break;
    case "password.minimum_length": return number === null ? EMPTY_VALUE : quantity("characters", number);
    case "password.history_length": return number === null ? EMPTY_VALUE : quantity("passwords", number);
    case "password.lockout_threshold": return number === 0 ? copy("disabled") : number === null ? EMPTY_VALUE : quantity("attempts", number);
    case "password.minimum_age": case "password.maximum_age": case "password.lockout_duration": case "password.lockout_observation_window": {
      const duration = /^(?:(\d+)\.)?(\d{2}):(\d{2}):(\d{2})$/.exec(String(value));
      if (!duration) break;
      const minutes = Number(duration[1] ?? 0) * 1440 + Number(duration[2]) * 60 + Number(duration[3]) + Number(duration[4]) / 60;
      if (minutes === 0 && parameter.control_id === "password.maximum_age") return copy("never_expires");
      if (minutes === 0 && parameter.control_id === "password.lockout_duration") return copy("manual_unlock");
      return minutes % 1440 === 0 && parameter.control_id.toString().endsWith("age") ? quantity("days", minutes / 1440) : quantity("minutes", minutes);
    }
    case "password.properties": return number === null ? EMPTY_VALUE : copy(number % 2 === 1 ? "enabled" : "disabled");
    case "domain.functional_level": case "forest.functional_level": {
      const versions: Record<string, string> = { "0": "2000", "1": "2003", "2": "2003", "3": "2008", "4": "2008 R2", "5": "2012", "6": "2012 R2", "7": "2016", "10": "2025" };
      if (Object.hasOwn(versions, String(value))) return `Windows Server ${versions[String(value)]}`;
    }
  }
  if (value === "passed" || value === "failed") return copy(value === "passed" ? "check_passed" : "check_failed");
  return String(item.actual_text ?? EMPTY_VALUE).slice(0, 512);
}

function CheckFacts({ row, reportKey, params }: { row: Row; reportKey: string; params: string }) {
  const { timeZone } = useTimeZone();
  const context = row.object_context as Row | undefined;
  const timestamp = (value: unknown) => typeof value === "string" && Number.isFinite(Date.parse(value))
    ? formatDateTime(value, timeZone) : undefined;
  const controller = row.entity_type === "domain_controller";
  const roleOwners = row.entity_type === "domain" ? [...new Set([
    "pdc_emulator", "rid_master", "infrastructure_master", "schema_master", "domain_naming_master",
  ].flatMap((key) => controllerName(context?.[key]) ?? []))] : [];
  const safeContext = Array.isArray(row.context) ? row.context.flatMap((item: Row) =>
    row.entity_type === "replication_link" && ["source_dc", "destination_dc"].includes(String(item.code))
      && text(item.label) && controllerName(item.value) ? [{ label: text(item.label)!, value: controllerName(item.value) }] : []) : [];
  const raw = Array.isArray(row.context) ? row.context.flatMap((item: Row) =>
    ["distinguished_name", "naming_context"].includes(String(item.code)) && text(item.label) && text(item.value)
      ? [{ label: text(item.label)!, value: text(item.value) }] : []) : [];
  return <>
    <FactList facts={[
      { label: copy("observed"), value: observed(row) ? timestamp(row.observed_at_utc) : null },
      ...(controller ? [
        { label: t("reports.ad.computers.role"), value: computerRole("domain_controller") },
        { label: copy("site"), value: text(context?.site_name) },
      ] : []),
      ...(roleOwners.length ? [{ label: copy(roleOwners.length === 1 ? "role_owner" : "role_owners"), value: roleOwners.join(", ") }] : []),
      ...safeContext,
      { label: copy("last_attempt"), value: timestamp(context?.last_replication_attempt_utc) },
    ].filter(({ value }) => value != null)}/>
    {controller && entityId(row.entity_id)
      ? <div className="sli-ds-list__actions">{entityLink(objectName(row), row.entity_id)}{controllerEvents(row)}</div> : controllerEvents(row)}
    {observed(row) ? <ParameterHistory row={row} reportKey={reportKey} params={params}/> : null}
    {raw.length ? <details><summary>{t("reports.computers.raw_data")}</summary><FactList facts={raw}/></details> : null}
  </>;
}

function Parameters({ rows, initialOpen, filters, setFilters, reportKey, params }: {
  reportKey: string; params: string; rows: Row[]; initialOpen?: string; filters: ParameterFilters; setFilters: (filters: ParameterFilters) => void;
}) {
  const access = useEffectiveAccess();
  const canEditThreshold = !access?.preview && (access?.platform_owner === true || (access?.subject.coarse_role === "admin"
    && access.capabilities.includes("operations.view") && access.capabilities.includes("access.manage")));
  const [pageSize, setPageSize] = useState(50);
  const [requestedPage, setPage] = useState(0);
  const updateFilters = (next: ParameterFilters) => { setPage(0); setExpanded(undefined); setFilters(next); };
  const [expanded, setExpanded] = useState<string | undefined>(initialOpen);
  const { result, query, category: filterCategory, objectType } = filters;
  const open = (row: Row) => setExpanded((current) => current === id(row) ? undefined : id(row));
  const search = query.trim().toLocaleLowerCase();
  const matching = rows.filter((row) => (!filterCategory || category(row) === filterCategory)
    && (!objectType || row.entity_type === objectType)
    && (!search || [label(row), objectName(row)].some((value) => value.toLocaleLowerCase().includes(search))));
  const count = (status: string) => status === "all" ? matching.length : matching.filter((row) => group(row) === status).length;
  const visible = results.slice(1).filter((status) => result === "all" || status === result)
    .flatMap((status) => matching.filter((row) => group(row) === status)
      .sort((a, b) => objectName(a).localeCompare(objectName(b)) || label(a).localeCompare(label(b)) || id(a).localeCompare(id(b))));
  const columns: TableColumn<Row>[] = [
    { key: "label", label: copy("check"), render: (row) => <button type="button" className="sli-ds-table__disclosure" aria-description={outcome(row)} aria-expanded={expanded === id(row)}
      onClick={(event) => { event.stopPropagation(); open(row); }}>
      <span aria-hidden="true" title={outcome(row)} style={{ color: row.qualification === "failed"
        ? "var(--sli-danger)" : row.qualification === "passed" ? "var(--sli-success)" : "var(--sli-text-muted)" }}>
        {row.qualification === "failed" ? "✕" : row.qualification === "passed" ? "✓" : row.qualification === "policy_not_defined" ? "–" : "?"}</span>{label(row)}</button> },
    { key: "object", label: copy("object"), render: (row) => <span>{objectLink(row)}</span> },
    { key: "actual", label: copy("actual"), render: (row) => <span>{valueText(row)}</span> },
    { key: "expected", label: copy("expected"), render: (row) => <>
      <span>{expected(row) ?? copy("no_requirement")}</span>
      {canEditThreshold && row.control_id === "password.maximum_age" && row.authority === "report_rule_v1" ? <> <a
        href={adSettingsHref("ad.password_max_age_days")} onClick={(event) => event.stopPropagation()}>{copy("edit_threshold")}</a></> : null}
    </> },
    { key: "source", label: copy("source"), render: source },
  ];
  const page = Math.min(requestedPage, Math.max(0, Math.ceil(visible.length / pageSize) - 1));
  const start = page * pageSize;
  const pageRows = visible.slice(start, start + pageSize);
  const all = [{ value: "", label: copy("filter.all") }];
  return <>
    <div className="sli-ds-table__toolbar" role="group" aria-label={copy("result")}>
      {results.map((status) => ({ status, total: count(status) }))
        .filter(({ status, total }) => status === "all" || status === result || total > 0)
        .map(({ status, total }) => <button key={status} type="button" className="sli-ds-chip" aria-pressed={status === result}
          onClick={() => updateFilters({ ...filters, result: status })}>{copy(`filter.${status}`)} <strong>{formatNumber(total)}</strong></button>)}
      <label className="sli-ds-field"><input type="search" maxLength={256} aria-label={copy("search")} placeholder={copy("search")} value={query}
        onChange={(event) => updateFilters({ ...filters, query: event.target.value })}/></label>
      <div className="sli-ds-table__toolbar-choice"><span>{copy("category")}</span><Select label={copy("category")} value={filterCategory} onChange={(value) => updateFilters({ ...filters, category: value })}
        options={all.concat(categories.filter((key) => rows.some((row) => category(row) === key)).map((key) => ({ value: key, label: copy(`category.${key}`) })))}/></div>
      <div className="sli-ds-table__toolbar-choice"><span>{copy("object_type")}</span><Select label={copy("object_type")} value={objectType} onChange={(value) => updateFilters({ ...filters, objectType: value })}
        options={all.concat(objectTypes.filter((key) => rows.some((row) => row.entity_type === key)).map((key) => ({ value: key, label: copy(`area.${key}`) })))}/></div>
    </div>
    <DataTable caption={copy("tab.controls")} columns={columns} rows={pageRows} columnSample={visible} rowKey={id} total={visible.length}
      pageSize={{ value: pageSize, options: [25, 50, 100, 200], onChange: (size) => { setPageSize(size); setPage(0); } }}
      pagination={{ start: start + 1, onPrevious: page > 0 ? () => setPage(page - 1) : undefined,
        onNext: start + pageSize < visible.length ? () => setPage(page + 1) : undefined,
        pageLabel: t("table.range", { from: formatNumber(pageRows.length ? start + 1 : 0), to: formatNumber(start + pageRows.length), total: formatNumber(visible.length) }) }}
      emptyContent={copy("no_checks")} pageScroll wrapCells="all" selectedKey={expanded} onRowClick={open}
      rowDetail={(row) => expanded === id(row) ? <div className="sli-ds-table__detail"><CheckFacts row={row} reportKey={reportKey} params={params}/></div> : null}/>
  </>;
}

export function AdStateReport({ definition: sourceDefinition, initialSearch }: { definition: ReportDefinitionDto; initialSearch?: string }) {
  const { timeZone } = useTimeZone();
  const definition = useMemo(() => ({ ...sourceDefinition,
    params: sourceDefinition.params.filter((param) => param.kind !== "period"),
  }), [sourceDefinition]);
  const [values, setValues] = useState(() => {
    const initial = valuesFromSearch(definition, new URLSearchParams(initialSearch ?? window.location.search));
    if (initial.view === "all") initial.view = "overview";
    return initial;
  });
  const [filters, setFilters] = useState<ParameterFilters>(() => ({
    result: results.find((status) => status === values.qualification) ?? (values.view === "risks" ? "failed" : "all"),
    query: typeof values.q === "string" ? values.q : "",
    objectType: objectTypes.find((type) => type === values.entity_type) ?? "",
    category: categories.find((key) => key === values.view) ?? "",
  }));
  const views = tabs.flatMap((key) => definition.views.filter((view) => view.key === key));
  const [selected, select] = useState(() => new URLSearchParams(initialSearch ?? window.location.search).get("tab") ?? "controls");
  const active = views.find((view) => view.key === selected) ?? views[0];
  const initialOpen = typeof values.row_id === "string" ? values.row_id : undefined;
  const history = active.key === "changes" || active.key === "privileged_changes";
  const [period, setPeriod] = useState(() => new URLSearchParams(initialSearch ?? window.location.search).get("period") ?? "24h");
  const [initialPeriod] = useState(() => new URLSearchParams(initialSearch ?? window.location.search));
  const ready = valuesReady(definition, values, active.key);
  const queryParams = (tab: string) => {
    const params = apiParams(definition, values, { timeZone, view: tab });
    params.set("tab", tab);
    if (tab === "controls") {
      for (const name of ["row_id", "qualification", "entity_type", "q"]) params.delete(name);
      params.set("view", "overview");
    } else {
      for (const name of ["row_id", "view", "qualification", "entity_type", "q"]) params.delete(name);
      if (tab === "changes" || tab === "privileged_changes") {
        params.set("period", period);
        if (period === "custom") for (const key of ["from", "to"]) {
          const bound = initialPeriod.get(key);
          if (bound) params.set(key, bound);
        }
      }
    }
    return params;
  };
  const queries = useQueries({ queries: views.map((view) => {
    const params = queryParams(view.key).toString();
    return { queryKey: ["report-v2", "data", definition.key, params], queryFn: () => api.reportV2Data(definition.key, new URLSearchParams(params)),
      enabled: ready && view.access?.allowed !== false && !["changes", "privileged_changes"].includes(view.key), retry: false, staleTime: 60_000, refetchOnWindowFocus: false };
  }) });
  const byTab = Object.fromEntries(views.map((view, i) => [view.key, queries[i]]));
  const ordinary = byTab[active.key];
  const historyParams = history ? queryParams(active.key).toString() : "";
  const changeHistory = useInfiniteQuery({
    queryKey: ["report-v2", "history", definition.key, historyParams],
    queryFn: ({ pageParam, signal }) => {
      const params = new URLSearchParams(historyParams);
      if (pageParam) params.set("cursor", pageParam);
      return api.reportV2Data(definition.key, params, signal);
    },
    initialPageParam: null as string | null,
    getNextPageParam: (last, _pages, _cursor, cursors) => last.has_more && last.next_cursor && !cursors.includes(last.next_cursor) ? last.next_cursor : null,
    enabled: history && ready && active.access?.allowed !== false,
    retry: false, staleTime: 60_000, refetchOnWindowFocus: false,
  });
  const current = history ? { ...changeHistory, data: changeHistory.data?.pages[0] } : ordinary;
  const controls = (byTab.controls?.data?.items ?? []).filter((row) =>
    !(row.control_id === "domain.ldap_channel_binding" && !observed(row))
    && !(row.control_id === "domain.machine_account_quota" && group(row) === "policy_not_defined"));
  const spns = [...new Map((byTab.spn_collisions?.data?.collections?.spn_collisions ?? []).flatMap((row) => {
    const entity = entityId(row.entity_id);
    const name = row.normalized_spn ?? row.spn;
    return entity && entityId(row.domain_id) && row.run_id && typeof name === "string" && Number(row.owner_count) >= 2
      ? [[JSON.stringify([String(row.domain_id), row.run_id, name, entity]), row] as const] : [];
  })).values()];
  const countFor = (key: string) => {
    const data = byTab[key]?.data;
    if (!data || ["error", "denied", "unavailable", "not_collected", "processing"].includes(data.state)) return undefined;
    if (key === "controls") return controls.length;
    if (key === "spn_collisions") return spns.length || (data.state === "ok" || data.state === "empty" ? 0 : undefined);
    return data.collections?.[key]?.length;
  };
  const displayKey = active.key === "privileged_changes" ? "changes" : active.key;
  const displayViews = views.filter((view) => view.key !== "privileged_changes" && view.access?.allowed !== false
    && (view.key !== "semantic" || view.key === active.key || (countFor(view.key) ?? 0) > 0));
  const title = active.key === "privileged_changes" ? copy("mode.privileged_changes") : copy(`tab.${active.key}`);
  const denied = active.access?.allowed === false || current.data?.state === "denied" || current.error instanceof ApiResponseError && [401, 403].includes(current.error.status);
  const failed = current.isError || current.data?.state === "error";
  const exportParams = queryParams(active.key);
  const detailParams = queryParams("controls");
  for (const key of ["view", "tab", "limit"]) detailParams.delete(key);
  const domain = String(values.domain ?? values.domain_id ?? "") || undefined;
  const domains = paramOptions(sourceDefinition, "domain");
  const domainField = domains.length ? <Select label={copy("domain")} value={domain ?? ""} options={[{ value: "", label: copy("filter.all") }, ...domains]}
    onChange={(value) => setValues((current) => ({ ...current, domain: value || undefined, domain_id: undefined,
      scope: value ? undefined : "all", row_id: undefined }))}/> : null;
  exportParams.delete("limit");
  exportParams.delete("include_previous");
  if (active.key === "controls") {
    if (filters.result !== "all") exportParams.set("qualification", filters.result);
    if (filters.query.trim()) exportParams.set("q", filters.query.trim());
    if (filters.objectType) exportParams.set("entity_type", filters.objectType);
    if (filters.category && filters.category !== "other") exportParams.set("view", filters.category);
  }
  useEffect(() => {
    const search = searchFromValues(definition, { ...values,
      view: filters.category && filters.category !== "other" ? filters.category : "overview",
      qualification: filters.result !== "all" ? filters.result : undefined,
      q: filters.query.trim() || undefined, entity_type: filters.objectType || undefined,
    });
    if (active.key !== "controls") search.set("tab", active.key);
    if (history) {
      search.set("period", period);
      if (period === "custom") for (const key of ["from", "to"]) {
        const bound = initialPeriod.get(key);
        if (bound) search.set(key, bound);
      }
    }
    const currentSearch = window.location.search;
    preserveNavigationView(search, currentSearch);
    const returnTo = safeInvestigationReturnTo(new URLSearchParams(currentSearch).get("return_to"), "");
    if (returnTo) search.set("return_to", returnTo);
    const query = search.toString();
    window.history.replaceState(window.history.state, "", `${window.location.pathname}${query ? `?${query}` : ""}${window.location.hash}`);
  }, [active.key, definition, filters, history, period, initialPeriod, values]);

  let rows = current.data?.collections?.[active.source ?? active.key] ?? current.data?.items ?? [];
  if (history) rows = changeHistory.data?.pages.flatMap((page) => page.collections?.[active.key] ?? page.items) ?? [];
  let columns = tableColumns((active.columns ?? []).filter((column) => !column.key.endsWith("_sha256")), timeZone);
  if (history) columns = columns.map((column) => ["object_id", "entity_id", "group_id"].includes(column.key)
    ? { ...column, render: (row) => {
      const value = column.value?.(row);
      return entityLink(String(value ?? EMPTY_VALUE), value);
    } } : column);
  if (active.key === "spn_collisions") {
    rows = spns;
    columns = [
      { key: "spn", label: "SPN", render: (row) => String(row.spn ?? EMPTY_VALUE) },
      { key: "owner", label: copy("owners"), render: (row) => entityLink(String(row.entity_name ?? EMPTY_VALUE), row.entity_id) },
      { key: "observed_at_utc", label: copy("detected"), kind: "datetime" },
    ];
  } else if (active.key === "semantic") {
    rows = current.data?.collections?.semantic ?? [];
    columns = [
      { key: "severity", label: copy("severity"), render: (row) => <SeverityBadge severity={row.severity}/> },
      { key: "object", label: copy("object"), render: objectLink },
      { key: "title", label: copy("finding") },
      { key: "last_seen_utc", label: copy("time"), kind: "datetime" },
      { key: "action", label: copy("action"), render: problemLink },
    ];
  }
  const resultState = current.data?.state;
  const confirmed = resultState === "ok" || resultState === "empty";
  const collectionTab = active.key === "spn_collisions" || active.key === "semantic" || history;
  const hasCollection = confirmed || (resultState === "partial" || resultState === "stale") &&
    Array.isArray(current.data?.collections?.[active.key]);
  const emptyLine = collectionTab && rows.length === 0 && (hasCollection
    ? copy(history ? resultState === "partial" ? "history_incomplete" : "no_changes" : active.key === "spn_collisions" ? "no_collisions" : "no_linked_findings")
    : history && resultState === "not_collected" ? copy("no_recorded_changes") : EMPTY_VALUE);

  return <Tabs items={displayViews.map((view) => {
    const count = countFor(view.key);
    return { key: view.key, label: <>{copy(`tab.${view.key}`)}{typeof count === "number" && count > 0 ? <> <strong>{formatNumber(count)}</strong></> : null}</> };
  })} active={displayKey} onChange={select}>
    <ReportLayout title={copy("title")} domain={domain} domainPicker={domainField} tabs={<TabList label={t("reports.views.tabs_aria")}/>} tabbed panel
      state={denied ? "denied" : failed ? "error" : current.isLoading ? "loading" : "ok"}
      stateView={denied ? <ReportDenied reportKey={definition.key} title={copy("title")}/> : failed ? <Failure subject={title} retry={() => void current.refetch()}/> : undefined}
      controls={denied ? undefined : {
        onRefresh: ready ? () => {
          if (history) void changeHistory.refetch({ cancelRefetch: false });
          else for (const query of queries) if (query.isEnabled) void query.refetch({ cancelRefetch: false });
        } : undefined,
        refreshing: current.isFetching,
        dataAsOf: !failed && typeof current.data?.coverage.observed_at_utc === "string" ? current.data.coverage.observed_at_utc : undefined,
      }}
      actions={definition.export && ready && !denied && !failed && (active.key !== "controls" || filters.category !== "other") ? <a className="sli-ds-button" href={`/api/v2/reports/${definition.key}/export.csv?${exportParams}`} download><Icon name="download"/>{t("reports.renderer.export_csv")}</a> : null}>
      {active.key === "controls" ? <Parameters key={domain} rows={controls} reportKey={definition.key} params={detailParams.toString()} filters={filters} setFilters={setFilters} initialOpen={initialOpen}/> : <>
        {history ? <div className="sli-ds-table__toolbar">
          <Select label={copy("tab.changes")} value={active.key} onChange={select} options={views
            .filter((view) => ["changes", "privileged_changes"].includes(view.key) && view.access?.allowed !== false)
            .map((view) => ({ value: view.key, label: copy("mode." + view.key) }))}/>
          <Select label={t("period.label")} value={period} onChange={setPeriod} options={["24h", "7d", "30d", ...(period === "custom" ? ["custom"] : [])]
            .map((value) => ({ value, label: copy("period." + value) }))}/>
        </div> : null}
        {emptyLine ? <p role="status">{emptyLine}</p> : <DataTable caption={title} columns={columns} rows={rows} rowKey={(row) => String(row.row_id ?? row.finding_id ?? row.id ?? JSON.stringify(row))}
          showFooter={history && Boolean(changeHistory.hasNextPage)} hasMore={history && changeHistory.hasNextPage}
          loadingMore={history && changeHistory.isFetchingNextPage} onLoadMore={() => void changeHistory.fetchNextPage()}
          emptyContent={EMPTY_VALUE} pageScroll wrapCells="all"/>}
      </>}
    </ReportLayout>
  </Tabs>;
}
