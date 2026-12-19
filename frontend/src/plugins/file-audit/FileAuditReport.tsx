import { useEffect, useMemo, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, ApiResponseError } from "../../api/client";
import type { ReportDefinitionDto } from "../../api/report-v2-types";
import { Button, Checkbox, DataTable, FilterBar, ReportLayout, Select, StateView, Tabs, TabList,
  type FilterValues, type PeriodValue, type ResultState } from "../../design-system";
import { plural, t } from "../../i18n";
import { useEffectiveAccess, useTimeZone } from "../../app/App";
import { defaultValues, searchFromValues, valuesFromSearch } from "../../app/report-v2/state";
import { ReportDenied } from "../../app/report-v2/ReportDenied";
import { selectedDomain, withDomain } from "../../app/domain-navigation";
import { FILE_AUDIT_TABS, appliedFileAuditValues, fileAuditFields, fileAuditFilterValues, fileAuditHref,
  fileAuditPageSize, fileAuditPageSizes, fileAuditParams, fileAuditReturnHref, fileAuditShare, isFileActivityView, tabTitle,
  type FileServerView, type FileAuditTab, type FileAuditRow as Row } from "./report";
import { fileServerColumns } from "./FileAuditCells";
import { actionTotal, FileAuditActivityDetails, fileActivityColumns } from "./FileAuditActivity";
import { FileAuditObjectWorkspace } from "./FileAuditObjectWorkspace";
import { useResourceAuditControls } from "./ResourceAuditControls";
import { ServerSpnAudit } from "./ServerSpnAudit";
import { formatNumber } from "../../shared/format";
import { formatDateTime } from "../../shared/date-time";
import { workingTimeHref } from "../../app/admin/working-time";
import "./file-audit.css";

const minute = () => new Date(Math.floor(Date.now() / 60_000) * 60_000);
const viewOf = (key: string): FileServerView => FILE_AUDIT_TABS.find(tab => tab === key) ?? "overview";
const viewTitle = (key: FileServerView) => key === "actions" || key === "overview" || key === "permissions"
  ? t(`file-audit.screen.${key}`) : tabTitle(key);

export function FileAuditReport({ definition: initial }: { definition: ReportDefinitionDto }) {
  const access = useEffectiveAccess();
  const { timeZone } = useTimeZone();
  const [entrySearch] = useState(() => new URLSearchParams(window.location.search));
  const requested = entrySearch.get("tab") ?? initial.key.slice("file-audit.".length);
  const legacyFilter = requested === "actions" ? entrySearch.get("action_filter") : null;
  const [view, setView] = useState<FileServerView>(() => viewOf(
    legacyFilter === "permission-changes" || legacyFilter === "access-denials" || legacyFilter === "out-of-hours" ? legacyFilter : requested));
  const [objectList, setObjectList] = useState(entrySearch.get("view") === "objects");
  const [compareMode, setCompareMode] = useState(entrySearch.get("mode") === "comparison");
  const [permissionFiltersUsed, setPermissionFiltersUsed] = useState(false);
  const comparingList = view === "permission-changes" && compareMode;
  const tab = comparingList ? "permissions" : view;
  const activity = isFileActivityView(tab);
  const [values, setValues] = useState<FilterValues>(() => ({
    period: { preset: "24h" }, include_nested: "true", ...defaultValues(initial), ...valuesFromSearch(initial, entrySearch),
    source_kind: "server", file_server_domain: selectedDomain(window.location.search) ?? undefined,
    ...Object.fromEntries(["source_instance_id", "device_id", "snapshot_id", "path_search", "account_search", "record_unit", "operation"].flatMap(key =>
      entrySearch.get(key) ? [[key, entrySearch.get(key)!]] : [])),
    ...(legacyFilter === "delete" ? { operation: "delete" } : legacyFilter === "changes" ? { activity: "changes" } : {}),
  }));
  const selectedShares = Array.isArray(values.share) ? values.share : [];
  const selectedShare = selectedShares.length > 1 ? "selected-resources" : selectedShares[0];
  const filterValues = useMemo(() => ({ ...values, share: selectedShare, path_search: values.path_search ?? values.path,
    operation: values.activity === "changes" ? "changes" : values.operation }), [values, selectedShare]);
  const [pages, setPages] = useState<Array<string | null>>([entrySearch.get("cursor")]);
  const [firstPage, setFirstPage] = useState(Math.max(0, Number(entrySearch.get("page_index")) || 0));
  const [selectedId, setSelectedId] = useState<string | null>(entrySearch.get("detail_row"));
  const [anchor, setAnchor] = useState(() => {
    const parsed = Date.parse(entrySearch.get("fa_anchor") ?? "");
    return Number.isFinite(parsed) ? new Date(parsed) : minute();
  });
  const [workspace, setWorkspace] = useState<{ snapshot: string; path: string; params: string; back: string } | null>(null);
  const list = useRef<HTMLDivElement>(null);
  const previousScope = useRef<string>(undefined);
  const listScroll = useRef(0);
  const preference = 'sli.file-audit.page-size:' + (access?.subject.type ?? "unknown") + ':' + (access?.subject.id ?? "unknown");
  const [requestedSize, setRequestedSize] = useState(() => {
    try { return fileAuditPageSize(entrySearch.get("limit") ?? localStorage.getItem(preference)); }
    catch { return 50; }
  });
  const reportKey = 'file-audit.' + tab;
  const session = JSON.stringify([access?.subject.type, access?.subject.id, access?.evaluated_at_utc]);
  const definitionQuery = useQuery({ queryKey: ["report-v2", "file-audit", session, "definition", reportKey],
    queryFn: () => api.reportV2Definition(reportKey), initialData: reportKey === initial.key ? initial : undefined, staleTime: 5 * 60_000, retry: false });
  const definition = definitionQuery.data;
  const pageSize = fileAuditPageSize(requestedSize, definition?.limits.max ?? initial.limits.max);
  const requestValues: FilterValues = { ...values,
    view: tab === "permissions" && (objectList || comparingList) ? "objects" : undefined,
    source_kind: values.source_kind,
    path_search: activity || view === "overview" ? values.path_search : undefined,
    deviations_only: view === "overview" ? values.deviations_only : undefined,
    show_all_resources: view === "overview" ? values.show_all_resources : undefined,
    account_search: activity ? values.account_search : undefined,
    operation: comparingList ? undefined : values.operation,
    activity: view === "actions" ? values.activity : undefined };
  const baseParams = definition ? fileAuditParams(definition, requestValues, timeZone, null, anchor, pageSize) : null;
  const params = definition ? fileAuditParams(definition, requestValues, timeZone, pages.at(-1), anchor, pageSize) : null;
  const opensObject = view === "permissions" && entrySearch.has("object_path") && entrySearch.has("snapshot_id")
    && baseParams?.getAll("share").length === 1;
  const data = useQuery({ queryKey: ["report-v2", "file-audit", session, "data", reportKey, params?.toString()],
    queryFn: () => api.reportV2Data(reportKey, params!), enabled: Boolean(params && !workspace && !opensObject && definition?.access?.allowed !== false && !definitionQuery.error),
    retry: false, refetchOnWindowFocus: false, staleTime: 30_000,
    refetchInterval: query => view === "audit-state" && query.state.data?.items.some(row =>
      row.audit_state === "applying" || row.audit_state === "restoring" || row.check_pending === true) ? 5_000 : false });
  const result = data.data;
  const optionKey = JSON.stringify([session, reportKey, values.file_server_domain, values.source_instance_id]);
  const [lastOptions, setLastOptions] = useState<{ key: string; options: NonNullable<typeof result>["filter_options"] }>();
  useEffect(() => {
    if (result?.filter_options && result.state !== "denied" && result.state !== "error")
      setLastOptions({ key: optionKey, options: result.filter_options });
  }, [result, optionKey]);
  const error = definitionQuery.error ?? data.error;
  const denied = definition?.access?.allowed === false || result?.access?.allowed === false || result?.state === "denied"
    || error instanceof ApiResponseError && [401, 403].includes(error.status);
  const failed = Boolean(error) || result?.state === "error";
  const items = !denied && !failed ? result?.items ?? [] : [];
  const rows = access?.preview && view === "audit-state"
    ? items.map(row => ({ ...row, audit_revision: undefined, check_revision: undefined, audit_management_disabled: undefined })) : items;
  const resources = useResourceAuditControls(view === "audit-state" ? rows : [], session + ":" + view + ":" + baseParams + ":" + pages.at(-1),
    () => void data.refetch());
  const reset = () => { setPages([null]); setFirstPage(0); setSelectedId(null); };
  const pageIndex = firstPage + pages.length - 1;
  const currentKeys = new Set(access?.reports?.filter(report => report.allowed).map(report => report.report_key));
  const canPermissions = currentKeys.has("file-audit.permissions");
  const canRefreshCatalog = access?.platform_owner || access?.capabilities.includes("access.manage");
  const auditLoaded = view === "audit-state" && Boolean(result) && !failed && !denied;
  useEffect(() => {
    if (auditLoaded && canRefreshCatalog && !access?.preview)
      void api.refreshFileAuditCatalogs().catch(() => { /* Agents also refresh the catalog on check-in. */ });
  }, [auditLoaded, session, canRefreshCatalog, access?.preview]);
  const switchView = (next: string) => {
    reset(); setView(next as FileServerView); setCompareMode(false);
    setValues(current => ({ ...current, operation: undefined, activity: undefined, record_unit: undefined }));
  };
  const makeListSearch = () => {
    const search = searchFromValues(definition ?? initial, requestValues);
    search.delete("file_server_domain");
    search.set("tab", view);
    if (comparingList) search.set("mode", "comparison");
    if (view === "permissions" && !objectList) search.set("view", "rows");
    search.set("limit", String(pageSize)); search.set("fa_anchor", anchor.toISOString());
    for (const key of ["source_instance_id", "device_id", "snapshot_id", "path_search", "account_search", "record_unit"])
      if (typeof requestValues[key] === "string" && requestValues[key])
        search.set(key, String(requestValues[key]));
    if (pages.at(-1)) { search.set("cursor", pages.at(-1)!); search.set("page_index", String(pageIndex)); }
    for (const key of ["object_path", "object_tab", "compare_snapshot_id", "return_to"]) {
      const value = entrySearch.get(key);
      if (value) search.set(key, value);
    }
    return search;
  };
  const listHref = withDomain('/app/report/' + reportKey + '?' + makeListSearch(), window.location.search);
  useEffect(() => {
    if (workspace) return;
    const url = new URL(listHref, window.location.origin);
    if (selectedId) url.searchParams.set("detail_row", selectedId);
    window.history.replaceState(window.history.state, "", url.pathname + url.search + window.location.hash);
  }, [listHref, selectedId, workspace]);
  useEffect(() => {
    const scope = session + timeZone;
    if (previousScope.current !== undefined && previousScope.current !== scope) reset();
    previousScope.current = scope;
  }, [session, timeZone]);
  useEffect(() => {
    const scroll = list.current?.querySelector<HTMLElement>(".sli-ds-table__scroll");
    if (!workspace && scroll) scroll.scrollTop = listScroll.current;
  }, [workspace]);
  const hrefFor = (next: FileAuditTab, row: Row, extra: Record<string, string | null> = {}) =>
    withDomain(fileAuditHref(next, baseParams ?? new URLSearchParams(), row, { return_to: listHref,
      ...(view === "overview" && next === "actions" ? { include_nested: "true", path_search: null, record_unit: null } : {}),
      ...(view === "overview" && next === "permission-changes" ? { record_unit: "saved_event_group",
        ...(baseParams?.get("path") ? { path: baseParams.get("path")! } : {}) } : {}), ...extra }), window.location.search);
  const open = (row: Row) => {
    if (!definition) return;
    if (activity) {
      const id = String(row[definition.row_key]);
      setSelectedId(current => current === id ? null : id);
    } else if (canPermissions && typeof row.snapshot_id === "string" && typeof row.path === "string" && fileAuditShare(row)) {
      listScroll.current = list.current?.querySelector<HTMLElement>(".sli-ds-table__scroll")?.scrollTop ?? 0;
      const href = hrefFor("permissions", row, { object_path: row.path,
        ...(comparingList ? { object_tab: "comparison", operation: null } : {}) });
      setWorkspace({ snapshot: row.snapshot_id, path: row.path, params: new URL(href, window.location.origin).searchParams.toString(), back: listHref });
      window.history.replaceState(window.history.state, "", href);
    }
  };
  const directObject = opensObject && baseParams
    ? { snapshot: entrySearch.get("snapshot_id")!, path: entrySearch.get("object_path")!, params: baseParams.toString(),
      back: fileAuditReturnHref(entrySearch.get("return_to")) ?? fileAuditHref("permissions", baseParams, undefined, { object_path: null }) } : null;
  const object = workspace ?? directObject;
  if (object && !denied && !failed) return <FileAuditObjectWorkspace key={session + ':' + object.snapshot + ':' + object.path}
    snapshotId={object.snapshot} objectPath={object.path} params={object.params} backHref={object.back}
    session={session} pageSize={pageSize} onBack={workspace ? () => setWorkspace(null) : undefined}/>;

  const reportAccess = access?.reports?.find(report => report.report_key === reportKey);
  const canExport = access?.capabilities.includes("file-audit.export") && reportAccess?.allowed && reportAccess.allowed_actions.includes("export");
  const exportHref = canExport && definition?.export && baseParams && result && result.state !== "not_collected" && !denied && !failed
    ? '/api/v2/reports/' + encodeURIComponent(reportKey) + '/export.csv?' + new URLSearchParams([...baseParams].filter(([key]) => key !== "limit")) : null;
  const state: ResultState = denied ? "denied" : failed || definition && !params ? "error" : result ? "ok" : "loading";
  const retry = () => void (definitionQuery.error ? definitionQuery.refetch() : data.refetch());
  const period = fileAuditFilterValues(values, timeZone).period as PeriodValue;
  const filterOptions = result?.filter_options ?? (lastOptions?.key === optionKey ? lastOptions.options : undefined);
  const serverOptions = filterOptions?.source_instance_id ?? [];
  const previousOptions = definition?.filter_options?.source_instance_id ?? [];
  const servers = [{ value: "", label: t("file-audit.screen.all_servers") }, ...(result ? serverOptions : previousOptions)];
  const shareOptions = (filterOptions?.share ?? definition?.filter_options?.share ?? []).filter(option => {
    if (!values.source_instance_id) return true;
    try { return JSON.parse(option.value)[1] === values.source_instance_id; } catch { return false; }
  });
  const selectServer = (source: string) => {
    reset();
    setValues(current => ({ ...current, source_instance_id: source || undefined, share: undefined, path: undefined, device_id: undefined, snapshot_id: undefined }));
  };
  const serverSelect = <Select label={t("file-audit.workspace.server")} options={servers}
    value={String(values.source_instance_id ?? "")} onChange={selectServer}/>;
  const shares = [
    { value: "", label: t("file-audit.activity.all_resources") },
    ...(selectedShares.length > 1 ? [{ value: "selected-resources", label: t("file-audit.activity.selected_resources", {
      count: formatNumber(selectedShares.length),
    }) }] : []),
    ...shareOptions,
  ];
  const refresh = () => {
    reset();
    const next = minute();
    if (anchor.getTime() === next.getTime() && !pages.at(-1)) retry();
    setAnchor(next);
  };
  const title = viewTitle(view);
  const reason = result?.coverage.reason;
  const scheduleMissing = reason === "schedule_not_configured";
  const canSetSchedule = access?.platform_owner || access?.capabilities.includes("access.manage");
  const filtered = Boolean(values.path_search || values.account_search || (tab === "permission-changes"
    ? permissionFiltersUsed
    : values.path || values.source_instance_id || values.operation || values.activity || selectedShares.length));
  const latest = typeof result?.coverage.latest_activity_at === "string"
    ? formatDateTime(result.coverage.latest_activity_at, timeZone, { seconds: true }) : null;
  const emptyMessage = scheduleMissing ? "file-audit.activity.no_schedule"
    : result?.state === "not_collected" ? "file-audit.screen.empty_setup"
    : tab === "permissions" && (objectList || comparingList) ? "file-audit.workspace.audit_missing"
    : view === "permissions" ? "file-audit.screen.empty_permissions"
    : view === "overview" && values.deviations_only === "true" ? "file-audit.screen.empty_permissions"
    : view === "overview" && values.show_all_resources !== "true" && values.deviations_only !== "true" ? "file-audit.overview.empty_audited"
    : view === "overview" || view === "audit-state" ? "file-audit.screen.empty_resources"
    : reason === "full_activity_not_collected" ? "file-audit.screen.empty_activity_not_collected"
    : pageIndex > 0 ? "file-audit.screen.empty_page"
    : view === "mass-operations" ? "file-audit.activity.no_mass_operations"
    : tab === "permission-changes" ? "file-audit.screen.empty_permission_changes"
    : tab === "access-denials" ? "file-audit.activity.no_denials"
    : tab === "out-of-hours" ? "file-audit.activity.no_out_of_hours"
    : "file-audit.screen.empty_actions";
  const tabItems = FILE_AUDIT_TABS.filter(key => key !== "out-of-hours" || view === key || canSetSchedule
    || result?.coverage.schedule_configured !== false).map(key => ({ key, label: viewTitle(key) }));
  const count = result?.filtered_count;
  const activityFields = activity ? fileAuditFields(tab, servers, shares) : [];
  const resourceTotals = result?.coverage.audit_resources as { shares?: number; audited?: number } | undefined;
  const showAll = values.show_all_resources === "true";
  const exportControl = exportHref && reason !== "schedule_not_configured" && reason !== "full_activity_not_collected"
    ? <a className="sli-ds-button" href={exportHref} download>
    {(result?.filtered_count ?? 0) > 10_000 && activity
      ? t("file-audit.activity.export_limit", { count: formatNumber(10_000) }) : t("reports.renderer.export_csv")}
  </a> : null;
  const columns = activity ? fileActivityColumns(tab, definition?.columns ?? [], selectedId, definition?.row_key ?? "id", open)
    : fileServerColumns(tab, definition?.columns ?? [], baseParams, canPermissions, open, hrefFor, () => void data.refetch(), currentKeys,
      tab === "permissions" && (objectList || comparingList));
  const optionalColumns: Record<string, ((row: Row) => unknown) | undefined> = view === "audit-state" ? {
    check: row => Number.isSafeInteger(row.check_revision) && fileAuditShare(row) ? true : undefined,
    audit_received_at: row => row.audit_received_at,
    audit_checked_at: columns.find(column => column.key === "audit_checked_at")?.value,
  } : view === "overview" ? {
    top_fact: row => row.top_fact, action_observations: row => row.action_observations || undefined,
    permission_changes: row => row.permission_changes || row.permission_change_count_max || undefined,
    latest_change_at: row => row.latest_change_at,
  } : view === "mass-operations" ? { problem: row => row.problem_id } : {};
  const tableRows = view === "audit-state" ? resources.displayRows : rows;
  const visibleColumns = columns.filter(column => {
    if (column.key !== "check" && (result?.has_more || pageIndex > 0)) return true;
    const value = optionalColumns[column.key];
    return !value || tableRows.some(row => value(row) != null);
  });
  return <div className="sli-file-audit">
    <Tabs items={tabItems} active={view} onChange={switchView}>
      <ReportLayout title={t("file-audit.title")}
        tabbed state={state} busy={data.isFetching && !data.isLoading}
        controls={{
          scope: activity || view === "overview" ? undefined : serverSelect,
          period: view === "permissions" || view === "audit-state" || scheduleMissing ? undefined : { value: period,
            presets: ["24h", "7d", "30d", "custom"], precision: "datetime-local", showPrevious: false, strictRange: true,
            bounds: baseParams ? { from: baseParams.get("from")!, to: baseParams.get("to")! } : undefined,
            onChange: next => { reset(); setAnchor(minute()); setValues(appliedFileAuditValues({ ...values, period: next }, values, timeZone)); } },
          onRefresh: refresh, showRefreshLabel: true, refreshing: data.isFetching,
        }}
        actions={<>
          {exportControl}
          {fileAuditReturnHref(entrySearch.get("return_to")) ? <a className="sli-ds-button" href={fileAuditReturnHref(entrySearch.get("return_to"))!}>{t("file-audit.workspace.back")}</a> : null}
        </>}
        tabs={<>
          <TabList label={t("file-audit.title")} variant="underline"/>
          {view === "permission-changes" && canPermissions && !denied ? <div className="sli-file-audit__segments" role="group" aria-label={title}>
            <Button aria-pressed={!comparingList} onClick={() => { reset(); setCompareMode(false); }}>{t("file-audit.compare.events")}</Button>
            <Button aria-pressed={comparingList} onClick={() => { reset(); setCompareMode(true); }}>{t("file-audit.compare.title")}</Button>
          </div> : null}
          {tab === "permissions" && !denied ? <FilterBar layout="inline" compact fields={[]} values={{}} onApply={() => {}}
            leadingControls={<Select label={t("file-audit.overview.resource")} options={shares}
              value={selectedShare ?? ""}
              onChange={share => {
                reset();
                setValues(current => ({ ...current, share: share ? [share] : undefined, path: undefined, snapshot_id: undefined }));
              }}/>}
            quickFilters={view === "permissions" ? <Checkbox checked={!objectList} onChange={event => {
              reset(); setObjectList(!event.target.checked);
            }}>{t("file-audit.workspace.findings_only")}</Checkbox> : undefined}/> : null}
          {activity && !denied && !scheduleMissing && (rows.length > 0 || filtered) ? <div className="sli-ds-table__toolbar" data-align="start">
            <FilterBar layout="inline" applyInline compact primaryKeys={activityFields.map(field => field.key)}
              fields={activityFields} values={filterValues}
              onApply={next => {
                if (tab === "permission-changes") setPermissionFiltersUsed(true);
                if (next.source_instance_id !== values.source_instance_id) {
                  selectServer(String(next.source_instance_id ?? ""));
                  return;
                }
                reset();
                const samePath = next.path_search === filterValues.path_search;
                setValues({ ...next, share: next.share === selectedShare ? values.share : next.share ? [String(next.share)] : undefined,
                  path: samePath ? values.path : undefined, path_search: samePath ? values.path_search : next.path_search,
                  operation: next.operation === "changes" ? undefined : next.operation,
                  activity: next.operation === "changes" ? "changes" : undefined });
              }}/>
          </div> : null}
        </>}
        stateView={denied ? <ReportDenied reportKey={reportKey}/> : <StateView state="error"
          message={definition && !params ? t("file-audit.invalid_period") : t("file-audit.screen.load_error", { subject: title })}
          onRetry={definition && !params ? undefined : retry}/>}>
        {definition && result ? <div ref={list}>
          {auditLoaded && !access?.preview && values.source_instance_id && !selectedShares.length &&
            <ServerSpnAudit key={String(values.source_instance_id)} source={String(values.source_instance_id)}
              server={servers.find(item => item.value === values.source_instance_id)?.label}
              status={result.coverage.server_spn} refresh={() => void data.refetch()}/>}
          {view === "overview" ? <>
            <FilterBar layout="inline" applyInline compact fields={fileAuditFields(view)}
              primaryKeys={["path_search"]} values={values}
              onApply={next => { reset(); setValues(next); }}
              leadingControls={<>
                {serverSelect}
                <Select label={t("file-audit.overview.resource")}
                  value={Array.isArray(values.share) ? values.share[0] ?? "" : ""}
                  options={[{ value: "", label: t("file-audit.overview.all_resources") }, ...shareOptions]}
                  onChange={share => { reset(); setValues(current => ({ ...current, share: share ? [share] : undefined,
                    path: undefined, snapshot_id: undefined })); }}/>
              </>}
              quickFilters={<>
                <Checkbox checked={values.deviations_only === "true"} onChange={event => {
                  reset();
                  const checked = event.target.checked;
                  setValues(current => ({ ...current, deviations_only: checked ? "true" : undefined }));
                }}>{t("file-audit.overview.deviations")}</Checkbox>
                {values.deviations_only !== "true" && typeof resourceTotals?.shares === "number" && (showAll || resourceTotals.shares > (resourceTotals.audited ?? 0))
                  ? <Button onClick={() => {
                    reset();
                    setValues(current => ({ ...current, show_all_resources: showAll ? undefined : "true" }));
                  }}>{showAll ? t("file-audit.overview.show_audited")
                    : t("file-audit.overview.show_all", { count: formatNumber(resourceTotals.shares) })}</Button> : null}
              </>}/>
            {typeof count === "number" ? <strong>{t(plural(count, {
              one: "file-audit.overview.count_one", few: "file-audit.overview.count_few", many: "file-audit.overview.count_many",
            }) as "file-audit.overview.count_one", { count })}</strong> : null}
          </> : null}
          {auditLoaded && rows.length > 0 ? <>
            {result.coverage.supported_collection_mode === "server_permissions_only"
              ? <p role="status">{t("file-audit.audit.permissionsOnly")}</p> : null}
            <details>
              <summary>{t("file-audit.audit.limits")}</summary>
              <p>{t("file-audit.audit.evidence")}</p>
              <p>{t("file-audit.audit.smbScope")}</p>
            </details>
          </> : null}
          {view === "audit-state" ? resources.errors.map(error => <p key={error} role="alert">{error}</p>) : null}
          {rows.length === 0 && pageIndex === 0 ? <>
            <p role="status">{t(emptyMessage)}</p>
            {latest ? <p>{t("file-audit.activity.latest", { time: latest })}</p> : null}
            {scheduleMissing && canSetSchedule ? <a href={workingTimeHref}>{t("pluginPage.setHours")}</a> : null}
          </> : !tableRows.length && !result.has_more && pageIndex === 0 ? resources.toolbar
            : <DataTable caption={title} compact density="compact" columns={[
            ...(view === "audit-state" && resources.column ? [resources.column] : []),
            ...visibleColumns,
          ]}
            rows={tableRows} rowKey={row => String(row[definition.row_key])} selectedKey={selectedId}
            emptyContent={<p role="status">{t(emptyMessage)}</p>}
            onRowClick={activity ? open : undefined}
            renderExpandedRow={activity ? row => <FileAuditActivityDetails view={tab} row={row} declared={definition.columns}
              params={baseParams} session={session} canPermissions={canPermissions}
              back={listHref + "&detail_row=" + encodeURIComponent(String(row[definition.row_key]))}/> : undefined}
            toolbar={view === "audit-state" ? resources.toolbar : view === "actions" ? actionTotal(result.coverage.action_observation_count) : undefined}
            total={result.filtered_count}
            pageSize={{ value: pageSize, options: fileAuditPageSizes(definition.limits.max), onChange: size => {
              reset(); setRequestedSize(size); try { localStorage.setItem(preference, String(size)); } catch { /* optional preference */ }
            } }}
            pagination={{ start: pageIndex * pageSize + 1, busy: data.isFetching,
              pageLabel: activity ? rows.length ? t("file-audit.activity.range", {
                from: formatNumber(pageIndex * pageSize + 1), to: formatNumber(pageIndex * pageSize + rows.length),
              }) + " · " + t(result.has_more ? "file-audit.activity.more_records" : "file-audit.activity.end_of_list")
                : t("file-audit.activity.no_records") : undefined,
              onPrevious: pages.length > 1 ? () => { setSelectedId(null); setPages(current => current.slice(0, -1)); } : undefined,
              onNext: result.has_more && result.next_cursor ? () => { setSelectedId(null); setPages(current => [...current, result.next_cursor]); } : undefined }}/>}
        </div> : null}
      </ReportLayout>
    </Tabs>
  </div>;
}
