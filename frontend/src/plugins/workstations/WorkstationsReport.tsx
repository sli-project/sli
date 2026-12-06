import { useEffect, useMemo, useRef, useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, ApiResponseError } from "../../api/client";
import type { ReportDefinitionDto } from "../../api/report-v2-types";
import { useEffectiveAccess, useTimeZone } from "../../app/App";
import { ReportDenied } from "../../app/report-v2/ReportDenied";
import { DataTable, FilterBar, ReportLayout, StateView, type FilterField, type FilterValues, type ResultState, type TableColumn } from "../../design-system";
import { useDateFormatters } from "../../design-system/useDateFormatters";
import { plural, t } from "../../i18n";
import { formatNumber } from "../../shared/format";
import { appliedFilters, closeStation, filterValues, fleetReturnHref, initialSearch, localHref, PAGE_SIZES, pageSize, paging,
  patchedSearch, requestParams, resetEvents, stationOS, stationRows, WORKSTATIONS_KEY, type Station } from "./model";
import { CollectionIndicator, WorkstationWorkspace } from "./WorkstationWorkspace";
import { hardwareValue } from "./hardware-model";
import "./workstations.css";

export const periodField = (): FilterField => ({ key: "period", label: t("workstations.workspace.event_period"), kind: "period",
  presets: ["24h", "7d", "30d", "custom"], precision: "datetime-local", step: "any" });

export function WorkstationsReport({ definition, initialSearch: providedSearch }: { definition: ReportDefinitionDto; initialSearch?: string }) {
  const [periodTarget, setPeriodTarget] = useState<HTMLDivElement | null>(null);
  const access = useEffectiveAccess();
  const canInstall = Boolean(access?.platform_owner || access?.capabilities.includes("access.manage"));
  const { timeZone } = useTimeZone();
  const { formatDateTime } = useDateFormatters();
  const session = JSON.stringify([access?.subject.type, access?.subject.id, access?.evaluated_at_utc]);
  const preference = `sli.workstations.page-size:${access?.subject.type ?? "unknown"}:${access?.subject.id ?? "unknown"}`;
  const softwarePagePreference = `sli.workstations.software.page-size:${access?.subject.type ?? "unknown"}:${access?.subject.id ?? "unknown"}`;
  const [search, setSearch] = useState(() => {
    const value = initialSearch(providedSearch ?? window.location.search);
    let stored: string | null = null;
    try { stored = localStorage.getItem(preference); } catch { /* Optional preference. */ }
    value.set("limit", String(pageSize(value.get("limit") ?? stored, definition.limits.max)));
    return value;
  });
  const [routeSearch, setRouteSearch] = useState(providedSearch);
  const [opened, setOpened] = useState<{ station: Station; session: string }>();
  const previousScope = useRef({ session, timeZone });
  const changedSession = previousScope.current.session !== session;
  const changedScope = changedSession || previousScope.current.timeZone !== timeZone;
  const activeSearch = changedScope ? patchedSearch(search, { ...resetEvents, cursor: null,
    ...(changedSession ? { ...closeStation, selected_station: null } : {}) }) : search;
  const stationId = activeSearch.get("station");
  const list = useRef<HTMLDivElement>(null);
  const scroll = useRef(0);
  const lastStation = useRef<string | null>(stationId);
  const update = (patch: Record<string, string | null>, replace = false) => {
    const next = patchedSearch(activeSearch, patch);
    const href = `${localHref(next)}${window.location.hash}`;
    if (replace) window.history.replaceState(window.history.state, "", href);
    else window.history.pushState(window.history.state, "", href);
    setSearch(next);
  };
  useEffect(() => {
    const pop = () => setSearch(initialSearch(window.location.search));
    window.addEventListener("popstate", pop);
    return () => window.removeEventListener("popstate", pop);
  }, []);
  useEffect(() => {
    if (providedSearch !== routeSearch) { setRouteSearch(providedSearch); if (providedSearch !== undefined) setSearch(initialSearch(providedSearch)); }
  }, [providedSearch, routeSearch]);
  useEffect(() => {
    if (changedScope) {
      previousScope.current = { session, timeZone };
      update({ ...resetEvents, cursor: null, ...(changedSession ? { ...closeStation, selected_station: null } : {}) }, true);
    }
  }, [session, timeZone]);
  useEffect(() => {
    const href = `${localHref(search)}${window.location.hash}`;
    if (href !== `${window.location.pathname}${window.location.search}${window.location.hash}`) window.history.replaceState(window.history.state, "", href);
  }, [search]);

  const allowed = definition.access?.allowed !== false && access?.reports?.find(report => report.report_key === WORKSTATIONS_KEY)?.allowed !== false;
  const params = requestParams(activeSearch, timeZone, definition);
  const query = useQuery({ queryKey: [WORKSTATIONS_KEY, session, "fleet", params?.toString()],
    queryFn: () => api.reportV2Data(WORKSTATIONS_KEY, params!), enabled: allowed && !stationId && Boolean(params),
    retry: false, refetchOnWindowFocus: false, staleTime: 30_000 });
  const denied = !allowed || !query.isFetching && (query.data?.access?.allowed === false || query.data?.state === "denied"
    || query.error instanceof ApiResponseError && [401, 403].includes(query.error.status));
  const result = !denied && !query.error && !query.isFetching ? query.data : undefined;
  let rows: Station[] = [], invalid = false;
  try { rows = result ? stationRows(result.items) : []; } catch { invalid = true; }
  const state: ResultState = denied ? "denied" : !params ? "empty" : query.isPending || query.isFetching ? "loading"
    : query.error || invalid || result?.state === "error" ? "error" : result?.state ?? "loading";
  useEffect(() => {
    if (lastStation.current && !stationId && list.current) {
      const viewport = list.current.querySelector<HTMLElement>(".sli-ds-table__scroll");
      if (viewport) viewport.scrollTop = scroll.current;
    }
    if (!stationId && state !== "loading") lastStation.current = null;
  }, [stationId, state]);

  const values = useMemo(() => filterValues(activeSearch, timeZone), [activeSearch.toString(), timeZone]);
  const fleetValues = useMemo(() => ({ ...values, collection: values.collection === "all" ? "" : values.collection }), [values]);
  const apply = (draft: FilterValues) => update({ ...appliedFilters(draft, activeSearch, timeZone), cursor: null, ...closeStation, selected_station: null }, true);
  const size = pageSize(activeSearch.get("limit"), definition.limits.max);
  const sizes = PAGE_SIZES.filter(value => value <= definition.limits.max);
  const selectSize = (value: number) => {
    try { localStorage.setItem(preference, String(value)); } catch { /* Optional preference. */ }
    update({ limit: String(value), cursor: null, ...closeStation, selected_station: null });
  };
  const open = (row: Station) => {
    setOpened({ station: row, session });
    scroll.current = list.current?.querySelector<HTMLElement>(".sli-ds-table__scroll")?.scrollTop ?? 0;
    lastStation.current = row.station_id;
    const back = localHref(patchedSearch(activeSearch, { ...closeStation, selected_station: row.station_id }));
    update({ station: row.station_id, selected_station: row.station_id, station_tab: "important", program: null, failed_logons: null, station_return: back, ...resetEvents });
  };
  const stationHref = (row: Station) => localHref(patchedSearch(activeSearch, { station: row.station_id, selected_station: row.station_id,
    station_tab: "important", program: null, failed_logons: null,
    station_return: localHref(patchedSearch(activeSearch, { ...closeStation, selected_station: row.station_id })), ...resetEvents }));
  const openStation = (event: React.MouseEvent<HTMLAnchorElement>, row: Station) => {
    event.stopPropagation();
    if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return;
    event.preventDefault();
    open(row);
  };
  const columns: TableColumn<Station>[] = [
    { key: "station", label: t("workstations.overview.station"), width: "32%", minWidth: "20rem", render: row => {
      const name = row.display_name ?? row.host_name ?? t("workstations.overview.unnamed");
      const subtitleId = `station-domain-${row.station_id}`;
      return <span className="sli-workstations__station-cell">{row.agent_key && <CollectionIndicator station={row}/>}
        <a className="sli-ds-table__link" title={row.host_name ?? row.display_name ?? undefined}
          aria-label={name} aria-describedby={row.domain_name ? subtitleId : undefined}
          href={stationHref(row)} onClick={event => openStation(event, row)}>
          <span className="sli-workstations__cell"><span>{name}</span>{row.domain_name ? <small id={subtitleId}>{row.domain_name}</small> : null}</span>
        </a></span>;
    } },
    { key: "os", label: t("workstations.overview.os"), render: row => {
      const os = stationOS(row.operating_system, row.operating_system_version);
      return <span className="sli-workstations__cell">{os.name}<small>{os.version}</small></span>;
    } },
    { key: "model", label: t("workstations.hardware.model"), value: row => hardwareValue(row.model, "model", "computer"), hiddenByDefault: true },
    { key: "last_logon_utc", label: t("reports.v2.ad.computers.v6.columns.last_logon_utc.label"), kind: "datetime",
      render: row => <span>{row.last_logon_utc ? formatDateTime(row.last_logon_utc) : "—"}</span> },
    { key: "agent_version", label: t("workstations.overview.agent"), width: "25%", minWidth: "16rem", render: row => row.agent_key
      ? row.agent_version ?? "—"
      : <>{t("workstations.overview.agent_missing")}
        {canInstall ? <> · <a className="sli-ds-table__link"
          href="/app/agents?register=1" onClick={event => event.stopPropagation()}>{t("workstations.overview.install_agent")}</a></> : null}</> },
    { key: "high_count", label: t("workstations.overview.high_count"), kind: "number", width: "9%",
      render: row => row.high_count ? <a className="sli-ds-table__link" href={stationHref(row)} onClick={event => openStation(event, row)}>
        {t(`workstations.activity.count_high_${plural(row.high_count, { one: "one", few: "few", other: "other" }) as "one" | "few" | "other"}`,
          { count: formatNumber(row.high_count) })}</a> : row.high_count === 0 ? formatNumber(0) : "—" },
    { key: "hardware_changed", label: t("workstations.overview.hardware_changed"),
      render: row => <span>{row.hardware_changed === null ? "—" : t(row.hardware_changed ? "workstations.hardware.changed" : "workstations.overview.hardware_unchanged")}</span> },
  ];
  const page = paging(result?.collections?.paging);
  const refresh = () => {
    const current = filterValues(activeSearch, timeZone);
    const patch = appliedFilters(current, activeSearch, timeZone);
    const next = patchedSearch(activeSearch, { ...patch, cursor: null });
    if (next.toString() === activeSearch.toString()) void query.refetch();
    else update({ ...patch, cursor: null });
  };
  if (stationId && allowed) return <WorkstationWorkspace key={`${session}:${stationId}`} definition={definition} stationId={stationId}
    initialStation={opened?.session === session && opened.station.station_id === stationId ? opened.station : undefined}
    search={activeSearch} session={session} timeZone={timeZone} canInstall={canInstall} softwarePagePreference={softwarePagePreference} update={update} onBack={() => {
      const href = fleetReturnHref(activeSearch);
      window.history.pushState(window.history.state, "", href);
      setSearch(new URL(href, window.location.origin).searchParams);
    }}/>;

  const emptyMessage = !params ? "workstations.workspace.invalid_period"
    : activeSearch.get("cursor") ? "workstations.workspace.fleet_empty_page"
    : params.has("search") || params.has("domain") || params.has("source_instance_id") || values.collection && values.collection !== "all"
      ? "workstations.workspace.fleet_empty_filtered"
    : "workstations.workspace.fleet_empty";
  return <div className="sli-workstations"><ReportLayout title={t("workstations.overview.title")} state={state} metrics={<></>}
    periodPicker={!denied ? <div ref={setPeriodTarget}/> : undefined}
    actions={!denied ? <button type="button" className="sli-ds-button" disabled={query.isFetching} onClick={refresh}>{t("workstations.workspace.refresh")}</button> : null}
    filters={!denied ? <FilterBar periodTarget={periodTarget} align="start" layout="inline" applyInline compact primaryKeys={["search", "collection", "period"]}
      fields={[{ key: "search", label: t("workstations.workspace.search"), kind: "text", immediate: true, placeholder: t("workstations.workspace.search_placeholder") },
        { key: "collection", label: t("workstations.overview.collection_status"), kind: "select", options: [
          { value: "", label: t("filters.any") }, { value: "enabled", label: t("workstations.workspace.filter_collection_enabled") },
          { value: "disabled", label: t("workstations.workspace.filter_collection_disabled") }, { value: "unbound", label: t("workstations.workspace.filter_collection_unbound") },
        ] }, periodField()]} values={fleetValues} defaults={{ search: "", collection: "", period: { preset: "7d" } }} onApply={apply}/> : null}
    stateView={state === "denied" ? <ReportDenied reportKey={WORKSTATIONS_KEY}/>
      : state === "partial" || state === "stale" || state === "processing" ? <></>
      : state === "empty" || state === "not_collected" ? <p className="sli-workstations__local-state" role="status">{t(emptyMessage)}</p>
      : <StateView state={state} onRetry={() => activeSearch.get("cursor") ? update({ cursor: null }) : void query.refetch()}/> }>
    {result && !invalid ? <div ref={list} className="sli-workstations__fleet"><DataTable caption={t("workstations.overview.stations")} preferenceKey={WORKSTATIONS_KEY} columns={columns} rows={rows}
      rowKey={row => row.station_id} compact density="compact" sort={{ field: "high_count", direction: "desc" }}
      onRowClick={open} selectedKey={activeSearch.get("selected_station")}
      total={result.filtered_count} pageSize={{ value: size, options: sizes, onChange: selectSize }}
      emptyContent={<p>{t(emptyMessage)}</p>}
      pagination={{ start: page.start, busy: query.isFetching,
        onPrevious: page.hasPrevious ? () => update({ cursor: page.previousCursor, selected_station: null }) : undefined,
        onNext: result.has_more && result.next_cursor ? () => update({ cursor: result.next_cursor, selected_station: null }) : undefined }}/></div> : null}
  </ReportLayout></div>;
}
