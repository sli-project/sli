import { useEffect, useMemo, useRef, useState } from "react";
import { useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiResponseError } from "../../api/client";
import type { ReportDefinitionDto } from "../../api/report-v2-types";
import { ReportDenied } from "../../app/report-v2/ReportDenied";
import { Button, DataTable, FactList, FilterBar, ReportLayout, SeverityBadge, StateView, TabList, Tabs, type FilterValues, type PeriodValue, type ResultState, type TableColumn } from "../../design-system";
import { useDateFormatters } from "../../design-system/useDateFormatters";
import { plural, t, type MessageKey } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";
import { formatNumber } from "../../shared/format";
import { ActivityTable, deviceClassLabel, EventResult, notableHardware, stationLogonTypeLabel, type ActivityPaging } from "./StationActivity";
import { StationHardware } from "./StationHardware";
import { StationSoftware } from "./StationSoftware";
import { initialSoftwareView, stationSoftwareKey } from "./software-model";
import { ACTIVITY_TABS, appliedFilters, EVENT_VIEWS, eventHistory, eventPage, eventRows, evidenceHref, exactWindow, filterValues, fleetReturnHref,
  findingHref, journalHref, localHref, PAGE_SIZES, pageSize, patchedSearch, requestParams, resetEvents,
  shortPath, sourceText, stationOS, stationRows, stationTab, WORKSTATIONS_KEY, type ActivityPageTab,
  type Station, type StationDetailResult, type StationEvent } from "./model";

export function CollectionIndicator({ station, decorative = false }: { station: Station; decorative?: boolean }) {
  const label = t(`workstations.workspace.collection_${station.collection_state}`);
  return <span className="sli-workstations__dot" data-state={station.collection_state} title={label}
    role={decorative ? undefined : "img"} aria-label={decorative ? undefined : label} aria-hidden={decorative || undefined}/>;
}

export function CollectionStatus({ station }: { station: Station }) {
  return <span className="sli-workstations__status"><CollectionIndicator station={station} decorative/>
    {t(`workstations.workspace.collection_${station.collection_state}`)}
  </span>;
}

function EventInterval({ row, timeZone }: { row: StationEvent; timeZone: string }) {
  const format = (value: string | null) => formatDateTime(value, timeZone, { seconds: true });
  return <span className="sli-workstations__cell"><span>{format(row.first)}</span>
    {row.last && row.last !== row.first ? <small>— {format(row.last)}</small> : null}</span>;
}

function FindingLink({ row, station, back }: { row: StationEvent; station: Station; back: string }) {
  const href = findingHref(row, station, back);
  return href ? <a href={href} onClick={event => event.stopPropagation()} className="sli-workstations__finding">
    {row.severity ? <SeverityBadge severity={row.severity}/> : null}<span>{t("workstations.workspace.finding", { id: row.findingId! })}</span>
  </a> : <>—</>;
}

const profileChannel: Record<number, string> = {
  4697: "Security", 4699: "Security", 4700: "Security", 4701: "Security", 4702: "Security",
  4720: "Security", 4722: "Security", 4725: "Security", 4726: "Security", 4781: "Security",
  5004: "Microsoft-Windows-Windows Defender/Operational",
  4624: "Security", 4625: "Security", 1102: "Security", 4688: "Security", 4698: "Security", 4732: "Security", 4733: "Security", 6416: "Security", 4778: "Security", 4779: "Security",
  1116: "Microsoft-Windows-Windows Defender/Operational", 1117: "Microsoft-Windows-Windows Defender/Operational", 1118: "Microsoft-Windows-Windows Defender/Operational", 1119: "Microsoft-Windows-Windows Defender/Operational", 5007: "Microsoft-Windows-Windows Defender/Operational", 5013: "Microsoft-Windows-Windows Defender/Operational",
  8002: "Microsoft-Windows-AppLocker/EXE and DLL", 8003: "Microsoft-Windows-AppLocker/EXE and DLL", 8004: "Microsoft-Windows-AppLocker/EXE and DLL",
  8005: "Microsoft-Windows-AppLocker/MSI and Script", 8006: "Microsoft-Windows-AppLocker/MSI and Script", 8007: "Microsoft-Windows-AppLocker/MSI and Script", 8028: "Microsoft-Windows-AppLocker/MSI and Script", 8029: "Microsoft-Windows-AppLocker/MSI and Script",
  8021: "Microsoft-Windows-AppLocker/Packaged app-Execution", 8022: "Microsoft-Windows-AppLocker/Packaged app-Execution",
  8023: "Microsoft-Windows-AppLocker/Packaged app-Deployment", 8024: "Microsoft-Windows-AppLocker/Packaged app-Deployment", 8025: "Microsoft-Windows-AppLocker/Packaged app-Deployment",
  3076: "Microsoft-Windows-CodeIntegrity/Operational", 3077: "Microsoft-Windows-CodeIntegrity/Operational", 3089: "Microsoft-Windows-CodeIntegrity/Operational",
  5001: "Microsoft-Windows-Windows Defender/Operational", 5010: "Microsoft-Windows-Windows Defender/Operational", 5012: "Microsoft-Windows-Windows Defender/Operational",
  7036: "System", 7040: "System", 7045: "System",
};

function eventTitle(row: StationEvent): string {
  if (row.code === "5007" && row.channel === profileChannel[5007]) {
    if (row.object?.startsWith("+ Exclusions\\")) return t("workstations.workspace.exclusion_added");
    if (row.object?.startsWith("− Exclusions\\")) return t("workstations.workspace.exclusion_removed");
    if (/\\DisableRealtimeMonitoring\s*=\s*(?:0x0*1|1|true)$/i.test(row.object ?? "")) return t("workstations.workspace.realtime_disabled");
  }
  return row.code && Object.hasOwn(profileChannel, row.code) && row.channel === profileChannel[Number(row.code)]
    ? t(`workstations.workspace.event_${row.code}` as MessageKey) : row.title ?? t("workstations.workspace.unknown_event");
}

function fileName(path: string | null): string | null {
  return path?.split(/[\\/]/).pop() || null;
}

function CollectionDetails({ station }: { station: Station }) {
  const { formatDateTime: format } = useDateFormatters();
  const events = station.profile.event_ids.map(code => ({ code, channel: profileChannel[code] ?? "—" }));
  const status = ["active", "revoked", "pending", "disabled"].includes(station.agent_status ?? "")
    ? t(`workstations.workspace.agent_${station.agent_status}` as MessageKey) : station.agent_status ?? "—";
  return <div className="sli-workstations__collection">
    <section><h2>{t("workstations.workspace.binding")}</h2><FactList facts={[
      { label: t("workstations.workspace.collection"), value: <CollectionStatus station={station}/> },
      { label: t("workstations.workspace.registration"), value: status },
      { label: t("workstations.workspace.last_contact"), value: format(station.last_seen) },
      { label: t("workstations.workspace.assigned_revision"), value: station.policy_revision ?? "—" },
      { label: t("workstations.workspace.applied_revision"), value: station.applied_policy_revision ?? "—" },
      { label: t("workstations.overview.os"), value: [station.operating_system, station.operating_system_version].filter(Boolean).join(" · ") || "—" },
      { label: t("workstations.workspace.metadata_at"), value: format(station.metadata_observed_at) },
      { label: t("workstations.workspace.source_id"), value: station.source_instance_id ?? "—" },
    ]}/></section>
    <section><h2>{t("workstations.workspace.profile")}</h2>
      {station.profile.state !== "supported" ? <p className="sli-workstations__local-state">{t(`workstations.workspace.profile_${station.profile.state}`)}</p> : null}
      {events.length ? <DataTable caption={t("workstations.workspace.profile_events")} rows={events} rowKey={row => String(row.code)} compact density="compact" stickyHeader={false} showFooter={false}
        columns={[{ key: "operation", label: t("workstations.workspace.operation"), value: row => Object.hasOwn(profileChannel, row.code)
            ? t(`workstations.workspace.event_${row.code}` as MessageKey) : t("workstations.workspace.unknown_event") },
          { key: "channel", label: t("workstations.workspace.channel"), value: row => row.channel }]}/> : null}
      {station.profile.channels.length ? <p className="sli-workstations__local-state">{t("workstations.workspace.channels")}: {station.profile.channels.join(" · ")}</p> : null}
    </section>
    <details className="sli-workstations__technical"><summary>{t("workstations.workspace.identifiers")}</summary><FactList facts={[
      { label: t("workstations.workspace.agent_id"), value: station.agent_key },
      { label: t("workstations.workspace.transport_id"), value: station.transport_agent_id ?? "—" },
      { label: t("workstations.workspace.server_id"), value: station.server_id ?? "—" },
      { label: t("workstations.workspace.domain_id"), value: station.domain_id ?? "—" },
    ]}/></details>
  </div>;
}

function EventFacts({ row, station, detail, search, timeZone }: { row: StationEvent; station: Station; detail: StationDetailResult["detail"]; search: URLSearchParams; timeZone: string }) {
  const back = localHref(search), evidence = evidenceHref(row, station, back), journal = journalHref(detail, back, row);
  const source = row.sourceLocal ? t("workstations.workspace.source_local") : row.source;
  const logonType = stationLogonTypeLabel(row.logonType);
  const period = exactWindow(search, timeZone);
  const crossesBoundary = row.group && period && (row.first && Date.parse(row.first) < Date.parse(period.from) || row.last && Date.parse(row.last) >= Date.parse(period.to));
  return <section className="sli-workstations__event" aria-label={t("workstations.workspace.event_facts")}>
    <div className="sli-workstations__event-heading"><h2 title={row.title ?? undefined}>{eventTitle(row)}</h2>
      {row.findingId ? <FindingLink row={row} station={station} back={back}/> : null}
    </div>
    <FactList facts={[
      { label: t("workstations.workspace.event_code"), value: row.code ?? "—" },
      { label: t("workstations.workspace.interval"), value: <EventInterval row={row} timeZone={timeZone}/> },
      { label: t("workstations.workspace.observations"), value: row.count === null ? "—" : formatNumber(row.count) },
      { label: t("workstations.workspace.account"), value: row.account ?? "—" },
      ...(row.object ? [{ label: t("workstations.activity.object"), value: row.object }] : []),
      ...(row.file ? [
        { label: t("workstations.workspace.file_action"), value: row.file.action ?? "—" },
        { label: t("workstations.workspace.file_path"), value: row.file.path ?? "—" },
        ...(row.file.handle ? [{ label: t("workstations.workspace.file_handle"), value: row.file.handle }] : []),
      ] : []),
      ...(row.initiator ? [{ label: t("workstations.workspace.initiator"), value: row.initiator }] : []),
      ...(row.sourceFile ? [{ label: t("workstations.workspace.source_file"), value: row.sourceFile }] : []),
      ...(row.threat ? [{ label: t("workstations.workspace.threat"), value: row.threat }] : []),
      ...(row.imagePath ? [{ label: t("workstations.workspace.process_path"), value: row.imagePath }] : []),
      ...(row.parentImagePath ? [{ label: t("workstations.workspace.parent_process"), value: fileName(row.parentImagePath) }] : []),
      ...(row.commandLine ? [{ label: t("workstations.workspace.command_line"), value: row.commandLine }] : []),
      ...(row.deviceName ? [{ label: t("workstations.workspace.device_name"), value: row.deviceName }] : []),
      ...(row.deviceClass ? [{ label: t("workstations.workspace.device_class"), value: deviceClassLabel(row.deviceClass) }] : []),
      { label: t("workstations.workspace.result"), value: <EventResult value={row.result} reason={row.failureReason}/> },
      ...(row.failureStatus ? [{ label: t("workstations.workspace.failure_status"), value: row.failureStatus }] : []),
      ...(row.sessionKind ? [{ label: t("workstations.workspace.session_kind"), value: t(`workstations.workspace.session_${row.sessionKind}`) }] : []),
      ...(logonType ? [{ label: t("workstations.workspace.logon_type"), value: logonType }] : []),
      ...(source ? [{ label: t("workstations.workspace.source"), value: source }] : []),
      { label: t("workstations.workspace.channel"), value: row.channel ?? "—" },
      ...(row.computer ? [{ label: t("workstations.workspace.event_computer"), value: row.computer }] : []),
    ]}/>
    {crossesBoundary ? <p className="sli-workstations__local-state">{t("workstations.workspace.group_boundary")}</p> : null}
    <div className="sli-ds-header__actions">{evidence ? <a className="sli-ds-button" href={evidence}>{t("workstations.workspace.original")}</a> : null}
      {journal ? <a className="sli-ds-button" href={journal}>{t(row.expandable && row.id ? "workstations.workspace.group_journal" : "workstations.workspace.open_journal")}</a> : null}</div>
  </section>;
}

export function WorkstationWorkspace({ definition, stationId, initialStation, search, session, timeZone, canInstall, softwarePagePreference, update, onBack }: {
  definition: ReportDefinitionDto; stationId: string; initialStation?: Station; search: URLSearchParams; session: string; timeZone: string;
  canInstall: boolean;
  softwarePagePreference: string;
  update: (patch: Record<string, string | null>, replace?: boolean) => void; onBack: () => void;
}) {
  const { formatDateTime: format } = useDateFormatters();
  const tab = stationTab(search);
  const client = useQueryClient();
  const [softwareView, setSoftwareView] = useState(() => {
    try { return { ...initialSoftwareView, limit: pageSize(localStorage.getItem(softwarePagePreference)) }; }
    catch { return initialSoftwareView; }
  });
  useEffect(() => {
    if (tab === "software") {
      try { localStorage.setItem(softwarePagePreference, String(softwareView.limit)); } catch { /* Optional preference. */ }
    }
  }, [tab, softwarePagePreference, softwareView.limit]);
  const params = requestParams(search, timeZone, definition, "activity");
  const activityScope = params?.toString();
  const activityTab = tab !== "events" && tab !== "collection" && tab !== "software" ? tab : null;
  const [activityPage, setActivityPage] = useState<{ scope: string | undefined; tab: ActivityPageTab; offset: number; size: number }>();
  const currentPage = activityPage && activityPage.scope === activityScope && activityPage.tab === activityTab ? activityPage : null;
  const activityOffset = currentPage?.offset ?? 0;
  const activitySize = currentPage?.size ?? pageSize("50", definition.limits.max);
  if (params && definition.params.some(param => param.key === "activity_page")) {
    params.set("activity_page", activityTab && activityOffset ? `${activityTab}:${activityOffset}` : "0");
    params.set("activity_limit", String(activitySize));
  }
  const eventParams = requestParams(search, timeZone, definition, "events");
  const query = useQuery({ queryKey: [WORKSTATIONS_KEY, session, "station", stationId, params?.toString()],
    queryFn: ({ signal }) => api.reportV2Detail(WORKSTATIONS_KEY, stationId, params!, signal) as Promise<StationDetailResult>,
    enabled: tab !== "events" && Boolean(params), retry: false, refetchOnWindowFocus: false, staleTime: 30_000 });
  const eventsQuery = useQuery({ queryKey: [WORKSTATIONS_KEY, session, "events", stationId, eventParams?.toString()],
    queryFn: ({ signal }) => api.reportV2Detail(WORKSTATIONS_KEY, stationId, eventParams!, signal) as Promise<StationDetailResult>,
    enabled: tab === "events" && Boolean(eventParams), retry: false, refetchOnWindowFocus: false, staleTime: 30_000 });
  const primary = tab === "events" ? eventsQuery : query;
  const denied = primary.data?.access?.allowed === false || primary.data?.state === "denied"
    || primary.error instanceof ApiResponseError && [401, 403].includes(primary.error.status);
  const failed = !primary.isFetching && (Boolean(primary.error) || primary.data?.state === "error");
  const detail = !denied && !failed ? primary.data?.detail : undefined;
  let station: Station | undefined, rows: StationEvent[] = [], invalid = false;
  const eventResult = eventsQuery.data;
  const eventsDenied = eventResult?.access?.allowed === false || eventResult?.state === "denied" ||
    eventsQuery.error instanceof ApiResponseError && [401, 403].includes(eventsQuery.error.status);
  let eventDetail = tab === "events" && !eventsDenied && !eventsQuery.error && eventResult?.state !== "error"
    ? eventResult?.detail : undefined;
  let eventsState = tab === "events" ? eventsDenied ? "denied" : eventDetail?.events?.state ??
    (eventsQuery.isPending ? "loading" : "error") : detail?.events?.state;
  try {
    if (primary.data && !denied && !failed) {
      station = stationRows(detail?.station ? [detail.station] : [])[0];
      if (station?.station_id !== stationId || !detail?.events) throw new Error("workstation_detail_invalid");
    }
  } catch { station = undefined; invalid = true; }
  try {
    if (eventDetail && !["denied", "error", "not_collected"].includes(eventsState ?? ""))
      rows = eventRows(eventDetail.events.items);
  } catch { rows = []; eventDetail = undefined; eventsState = "error"; }
  const state: ResultState = denied ? "denied" : !params ? "empty"
    : !station && primary.isFetching ? "loading" : failed || invalid ? "error" : station ? "ok" : "not_collected";
  const activityDetail = !denied && query.data?.access?.allowed !== false && query.data?.state === "ok" ? query.data.detail : undefined;
  const activity = activityDetail && ["ok", "empty"].includes(activityDetail.events?.state) ? activityDetail.activity : null;
  const hardware = activityDetail?.hardware;
  const failedParts = activityDetail?.failed_parts;
  const failedTab = activityTab && failedParts?.includes(activityTab) ? activityTab : null;
  const hardwareChanges = activityDetail?.important_hardware_changes ?? hardware?.changes;
  const hardwareFacts = useMemo(() => notableHardware(hardwareChanges ?? []), [hardwareChanges]);
  const activityTotals = activityDetail?.activity_totals;
  const activityTotal = activityTab ? activityTotals?.[activityTab] : undefined;
  const moveActivityPage = (offset: number, size: number) => {
    if (activityTab) setActivityPage({ scope: activityScope, tab: activityTab, offset, size });
  };
  const activityPaging: ActivityPaging | undefined = activityTotal == null ? undefined : {
    total: activityTotal,
    pageSize: { value: activitySize, options: PAGE_SIZES.filter(value => value <= definition.limits.max),
      onChange: size => moveActivityPage(0, size) },
    pagination: { start: activityOffset + 1, busy: query.isFetching,
      onPrevious: activityOffset ? () => moveActivityPage(Math.max(0, activityOffset - activitySize), activitySize) : undefined,
      onNext: activityOffset + activitySize < activityTotal ? () => moveActivityPage(activityOffset + activitySize, activitySize) : undefined },
  };
  const program = sourceText(search.get("program"));
  const failures = search.get("failed_logons");
  const selected = tab === "events" ? search.get("event") : null;
  const row = selected ? rows.find(event => event.key === selected) : undefined;
  const eventList = useRef<HTMLDivElement>(null), scroll = useRef(0);
  const previousSelection = useRef(selected);
  useEffect(() => {
    if (previousSelection.current && !selected && eventList.current) {
      const viewport = eventList.current.querySelector<HTMLElement>(".sli-ds-table__scroll");
      if (viewport) viewport.scrollTop = scroll.current;
    }
    previousSelection.current = selected;
  }, [selected]);
  const backHref = fleetReturnHref(search);
  const values = useMemo(() => filterValues(search, timeZone), [search.toString(), timeZone]);
  const eventFilters = useMemo<FilterValues>(() => ({ view: values.view }), [values.view]);
  const apply = (draft: FilterValues) => update({ ...appliedFilters(draft, search, timeZone), ...resetEvents, cursor: null });
  const size = pageSize(search.get("event_limit") ?? search.get("limit"), definition.limits.max);
  const page = eventPage(search), trail = eventHistory(search);
  const eventTotal = eventDetail?.events.filtered_count;
  const eventCursor = search.get("event_cursor");
  const showEventPager = Boolean(eventCursor || eventDetail?.events.has_more) || (eventTotal ?? 0) > size;
  const unknownPageLabel = eventCursor && page === 0 ? t("table.shown", { count: rows.length })
    : t("workstations.workspace.page_number", { page: formatNumber(page + 1) });
  const nextPage = () => {
    const cursor = eventDetail?.events.next_cursor;
    if (!cursor) return;
    update({ event_cursor: cursor, event_history: JSON.stringify([...trail, search.get("event_cursor")]), event_page: String(page + 1), event: null });
  };
  const previousPage = () => {
    const previous = trail.at(-1) ?? null;
    update({ event_cursor: previous, event_history: trail.length > 1 ? JSON.stringify(trail.slice(0, -1)) : null,
      event_page: trail.length ? String(Math.max(0, page - 1)) : null, event: null });
  };
  const select = (event: StationEvent) => {
    scroll.current = eventList.current?.querySelector<HTMLElement>(".sli-ds-table__scroll")?.scrollTop ?? 0;
    update({ event: event.key });
  };
  const back = localHref(search);
  const columns: TableColumn<StationEvent>[] = [
    { key: "interval", label: t("workstations.workspace.interval"), width: "15%", minWidth: "12rem",
      render: event => <EventInterval row={event} timeZone={timeZone}/> },
    { key: "importance", label: t("workstations.activity.importance"), width: "10%",
      hiddenByDefault: !rows.some(row => row.importance), render: event => <SeverityBadge severity={event.importance}/> },
    { key: "operation", label: t("workstations.workspace.operation"), width: "20%", minWidth: "15rem", render: event => <span className="sli-workstations__cell">
      <a className="sli-ds-table__link" title={event.title ?? undefined} href={localHref(patchedSearch(search, { event: event.key }))} onClick={click => {
        click.stopPropagation(); if (click.ctrlKey || click.metaKey || click.shiftKey || click.altKey) return; click.preventDefault(); select(event);
      }}>{[eventTitle(event), event.threat ?? fileName(event.sourceFile ?? event.imagePath) ?? event.deviceName].filter(Boolean).join(" · ")}</a>
      {event.file ? <small title={event.file.path ?? undefined}>{[
        event.code !== "4663" && event.file.action, event.file.path ?? "—",
        !event.file.path && event.file.handle && t("workstations.workspace.file_handle") + " " + event.file.handle,
      ].filter(Boolean).join(" · ")}</small>
        : <small>{[event.object, event.deviceClass && deviceClassLabel(event.deviceClass), event.parentImagePath && t("workstations.workspace.parent_process_value", {
        name: fileName(event.parentImagePath) ?? event.parentImagePath,
      })].filter(Boolean).join(" · ")}</small>}
      {event.commandLine ? <span className="sli-ds-table__cell-line"><small title={event.commandLine}>{event.commandLine}</small></span> : null}</span> },
    { key: "account", label: t("workstations.workspace.account"), width: "18%", value: event => event.account ?? "—" },
    { key: "initiator", label: t("workstations.workspace.initiator"), value: event => event.initiator ?? "—", hiddenByDefault: !rows.some(event => event.initiator) },
    { key: "address", label: t("workstations.workspace.source"), value: event => event.sourceLocal
      ? t("workstations.workspace.source_local") : event.source ?? "—" },
    { key: "logon_type", label: t("workstations.workspace.logon_type"), value: event => stationLogonTypeLabel(event.logonType) ?? "—" },
    { key: "result", label: t("workstations.workspace.result"), width: "16%", render: event => <EventResult value={event.result} reason={event.failureReason}/>,
      hiddenByDefault: !rows.some(event => event.result) },
    { key: "count", label: t("workstations.workspace.observations"), kind: "number", value: event => event.count },
    { key: "finding", label: t("workstations.workspace.related_finding"), render: event => station ? <FindingLink row={event} station={station} back={back}/> : "—", hiddenByDefault: !rows.some(event => event.findingId) },
    { key: "channel", label: t("workstations.workspace.channel"), value: event => event.channel ?? "—", hiddenByDefault: true },
  ];
  const journal = station && !program && !failures ? journalHref(detail, back) : null;
  let cachedStation: Station | undefined;
  try { cachedStation = stationRows(activityDetail?.station ? [activityDetail.station] : [])[0]; } catch { /* Ignore invalid cached metadata. */ }
  const header = station ?? (denied ? undefined : cachedStation ?? initialStation);
  const name = header?.display_name ?? header?.host_name;
  const title = name ?? t("workstations.overview.station");
  const os = stationOS(header?.operating_system ?? null, header?.operating_system_version ?? null);
  const agentMissing = header?.agent_key === null;
  const tabbed = Boolean(header) && !agentMissing && !denied && tab !== "collection";
  const counts = { important: station?.high_count ?? cachedStation?.high_count,
    programs: activityTotals?.programs ?? activity?.programs.length,
    logons: activityTotals?.logons ?? activity?.logons.length, devices: activityTotals?.devices ?? activity?.devices.length };
  const retryEvents = () => search.get("event_cursor") ? update(resetEvents) : void eventsQuery.refetch();
  const refresh = () => {
    if (tab === "events") retryEvents();
    else if (tab === "software" && state === "ok") void client.invalidateQueries({ queryKey: stationSoftwareKey(session, stationId) });
    else void query.refetch();
  };
  const changeTab = (value: string) => {
    setActivityPage(undefined);
    update({ station_tab: value, program: null, failed_logons: null, ...resetEvents });
  };
  const showFilters = tabbed && !selected && tab !== "software";
  const showCategory = tab === "events" && !program && !failures;
  const activityTabs = ACTIVITY_TABS.map(key => ({ key, label: t(`workstations.activity.${key}`),
    count: failedParts?.includes(key) || counts[key] == null ? undefined : key === "important"
      ? t(`workstations.activity.count_high_${plural(counts[key], { one: "one", few: "few", other: "other" }) as "one" | "few" | "other"}`, { count: formatNumber(counts[key]) })
      : formatNumber(counts[key]) }));
  return <div className="sli-workstations sli-workstations--station"><Tabs items={[
    activityTabs[0],
    { key: "software", label: t("workstations.software.tab") },
    ...activityTabs.slice(2),
    { key: "hardware", label: t("workstations.hardware.tab") },
    { key: "events", label: t("workstations.workspace.events") },
    activityTabs[1],
  ]} active={tab === "collection" ? "important" : tab} onChange={changeTab}>
    <ReportLayout title={title} tabbed={tabbed} state={state} busy={primary.isFetching && Boolean(station)}
      controls={showFilters ? { period: { value: values.period as PeriodValue, presets: ["24h", "7d", "30d", "custom"], precision: "datetime-local",
        showPrevious: false, strictRange: true, onChange: period => apply({ period }) } } : {}}
      meta={header ? <>
        {header.domain_name ? <span>{header.domain_name}</span> : null}
        {os.name || os.version ? <span>{[os.name, os.version].filter(Boolean).join(" ")}</span> : null}
        {header.last_seen && tab !== "software" ? <span>{t("workstations.workspace.last_contact")}: {format(header.last_seen)}</span> : null}
      </> : null}
      actions={<><a className="sli-ds-button" href={backHref} onClick={event => {
        if (event.ctrlKey || event.metaKey || event.shiftKey || event.altKey) return; event.preventDefault(); onBack();
      }}>{t("workstations.workspace.back_fleet")}</a>
        {selected && tabbed ? <Button onClick={() => update({ event: null })}>{t("workstations.workspace.back_events")}</Button> : null}
        {station && !agentMissing ? <Button onClick={() => changeTab(tab === "collection" ? "important" : "collection")}>
          {t(tab === "collection" ? "workstations.activity.important" : "workstations.workspace.collection_tab")}</Button> : null}
        {!denied && !agentMissing ? <Button disabled={primary.isFetching} onClick={refresh}>
          {t("workstations.workspace.refresh")}</Button> : null}</>}
      tabs={tabbed ? <TabList label={title} variant="underline"/> : undefined}
      filters={showFilters && showCategory ? <FilterBar align="start" layout="inline" compact applyInline primaryKeys={["view"]}
        fields={[{ key: "view", label: t("workstations.workspace.event_view"), kind: "select",
          options: EVENT_VIEWS.map(value => ({ value, label: t(`workstations.workspace.view_${value}`) })) }]}
        values={eventFilters} defaults={{ view: "all" }} onApply={apply}/> : null}
      stateView={denied ? <ReportDenied reportKey={WORKSTATIONS_KEY}/>
        : !params ? <p role="status" className="sli-workstations__local-state">{t("workstations.workspace.invalid_period")}</p>
        : state === "error" ? <div role="alert">
          {tab === "events" && name ? t("workstations.workspace.station_events_error", { name })
            : name ? t("workstations.workspace.card_error_named", { name }) : t("workstations.workspace.card_error")}{" "}
          <Button onClick={refresh}>{t("state.retry")}</Button>
        </div> : <StateView state={state} skeleton="table"/> }>
      {station && detail ? agentMissing ? <div className="sli-ds-header__actions">
        <p role="status">{t("workstations.workspace.agent_missing_on_station", { name: title })}</p>
        {canInstall ? <a className="sli-ds-button" href="/app/agents?register=1">{t("workstations.overview.install_agent")}</a> : null}
      </div> : tab === "collection" ? <CollectionDetails station={station}/>
        : failedTab ? <div role="alert">
          {t(`workstations.workspace.${failedTab}_error`, { name: title })}{" "}
          <Button disabled={query.isFetching} onClick={refresh}>{t("state.retry")}</Button>
        </div>
        : tab === "hardware" ? <StationHardware hardware={hardware} timeZone={timeZone} paging={activityPaging}/>
        : tab === "software" ? <StationSoftware station={stationId} name={title} session={session} timeZone={timeZone}
          view={softwareView} setView={setSoftwareView}/>
        : <>
          {tab === "events" && !selected && (journal || program || failures) ? <div className="sli-workstations__context">
            {journal && !selected ? <a href={journal}>{t("workstations.workspace.open_journal")}</a> : null}
            {program && !selected ? <Button onClick={() => update({ program: null, ...resetEvents })}>
              {t("workstations.activity.clear_program", { program: shortPath(program) })}</Button> : null}
            {failures && !selected ? <Button onClick={() => update({ failed_logons: null, view: "all", ...resetEvents })}>
              {t("workstations.activity.clear_failures")}</Button> : null}</div> : null}
          {tab === "important" && (activity || hardwareFacts.length > 0)
            ? <ActivityTable tab={tab} activity={activity} hardware={hardwareFacts} search={search} timeZone={timeZone} stationName={title} update={update} paging={activityPaging}/>
            : eventsState === "denied" ? <p role="status" className="sli-workstations__local-state">{t("workstations.workspace.events_denied")}</p>
            : eventsState === "error" && tab === "events" ? <div role="alert">
              {program ? t("workstations.workspace.program_events_error", { program: shortPath(program), name: title })
                : t("workstations.workspace.station_events_error", { name: title })}{" "}
              <Button onClick={retryEvents}>{t("state.retry")}</Button>
            </div>
            : eventsState === "error" || eventsState === "loading" ? <StateView state={eventsState} onRetry={refresh}/>
            : eventsState === "not_collected" ? <p role="status" className="sli-workstations__local-state">{t("workstations.workspace.events_unavailable")}</p>
            : tab !== "events" ? activity ? <ActivityTable key={tab} tab={tab} activity={activity} search={search} timeZone={timeZone} stationName={title} update={update} paging={activityPaging}/>
              : <StateView state="error" onRetry={() => void query.refetch()}/>
            : selected ? row ? <EventFacts row={row} station={station} detail={eventDetail ?? detail} search={search} timeZone={timeZone}/>
              : <p role="status" className="sli-workstations__local-state">{t("workstations.workspace.event_missing")}</p>
            : <div ref={eventList}><DataTable caption={t("workstations.workspace.station_events")} preferenceKey={`${definition.key}.station-events`} rows={rows} columns={columns} rowKey={event => event.key}
              onRowClick={select} compact density="compact" total={eventTotal} showFooter={showEventPager}
              emptyContent={<p>{t("workstations.workspace.events_empty")}</p>}
              pageSize={{ value: size, options: PAGE_SIZES.filter(value => value <= definition.limits.max), onChange: value => update({ event_limit: String(value), ...resetEvents }) }}
              pagination={{ start: page * size + 1, busy: eventsQuery.isFetching,
                pageLabel: eventTotal == null ? unknownPageLabel : undefined,
                onPrevious: trail.length || eventCursor ? previousPage : undefined,
                onNext: eventDetail?.events.has_more && eventDetail.events.next_cursor ? nextPage : undefined }}/></div>}
        </> : null}
    </ReportLayout>
  </Tabs></div>;
}
