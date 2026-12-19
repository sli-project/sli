import { useState } from "react";
import { useInfiniteQuery, useQuery } from "@tanstack/react-query";
import { api, ApiResponseError } from "../../api/client";
import type { ReportColumnDto } from "../../api/report-v2-types";
import { Button, DataTable, DetailDrawer, FactList, Icon, SeverityBadge, type TableColumn } from "../../design-system";
import { useDateFormatters } from "../../design-system/useDateFormatters";
import { t, type MessageKey } from "../../i18n";
import { formatDateTime as formatZonedDateTime } from "../../shared/date-time";
import { formatNumber } from "../../shared/format";
import { useEffectiveAccess } from "../App";
import { objectTypeLabel } from "../report-labels";
import { tableColumns } from "./DetailSection";
import { withReturnTo } from "./legacy";
import { ReportState } from "./ReportState";
import { DeviationList, userObjects } from "../../plugins/ad/UserChecks";
import { computerRole } from "../../plugins/ad/ComputerChecks";
import { AgentStatus, formatAgentStatus } from "../../plugins/ad/ReportAdditions";
import { useEntityOpenProblems, useEntityReportAccess } from "../../plugins/ad/EntityCardReports";

type Row = Record<string, unknown>;
type ObservationRow = Row & { observationKey: string };
type StoredLogonRow = {
  user_display_name: string | undefined;
  event_ids: string[];
  row_id: string;
  observed_at_utc: string | undefined;
  first_seen_utc: string | undefined;
  user_name: string | undefined;
  logon_type: string | undefined;
  source: string | undefined;
  logon_count: number;
  repeat_count: number;
  source_event_id: string | undefined;
};
const text = (value: unknown) => typeof value === "string" && value.trim() ? value.trim().slice(0, 512) : undefined;
const id = (value: unknown) => /^[1-9][0-9]*$/.test(String(value)) ? String(value) : undefined;
const record = (value: unknown) => (value && typeof value === "object" ? value : {}) as Row;
const dash = () => t("table.noValue");
const severities = ["critical", "high", "medium", "low", "info"] as const;
const path = (report: string, filters: Record<string, string>) => `/app/report/${report}?${new URLSearchParams(filters)}`;
export function LogonComputerName({ row }: { row: Row }) {
  const name = text(row.display_name) ?? dash();
  const type = row.computer_type;
  const icon = type === "domain_controller" ? "shield" : type === "server" ? "database" : type === "workstation" ? "computer" : undefined;
  if (!icon) return name;
  const role = computerRole(type);
  return <span className="sli-ds-cell-with-icon">
    <span role="img" aria-label={role} title={role}><Icon name={icon}/></span>{name}
  </span>;
}

export function ComputerLogonsEmpty({ state }: { state: unknown }) {
  switch (state) {
    case "not_collected": return <p role="status">{t("reports.computers.logons_not_collected")}</p>;
    case "partial": return <p role="status">{t("reports.computers.logons_partial")}</p>;
    case "available": case "empty_unverified": case "empty": case "ok":
      return <p role="status">{t("reports.computers.logons_empty")}</p>;
    default: return null;
  }
}

export function computerLogonsLink(row: Row, period?: URLSearchParams) {
  const domain = id(row.domain_id);
  const station = id(row.entity_id);
  return path("ad.computer-logons", { ...Object.fromEntries(period ?? []), ...(domain ? { domain } : {}),
    ...(station ? { station } : {}), q: text(row.dns_host_name) ?? text(row.display_name) ?? "" });
}

function eventHref(value: unknown) {
  const event = id(value);
  return event ? withReturnTo(`/app/events/${event}`, `${window.location.pathname}${window.location.search}`) : null;
}

function matchText(value: string, query: string) {
  const match = query ? value.toLocaleLowerCase().indexOf(query.toLocaleLowerCase()) : -1;
  if (match < 0) return value;
  return <>{value.slice(0, match)}<mark>{value.slice(match, match + query.length)}</mark>{value.slice(match + query.length)}</>;
}

export function computerEntityHref(value: unknown, returnTo = currentReportUrl()) {
  const entity = id(value);
  return entity ? withReturnTo("/app/entities/" + entity + "?computer=true", returnTo) : null;
}

function currentReportUrl() {
  return window.location.pathname + window.location.search;
}

export function computerInventoryColumns(columns: ReportColumnDto[], timeZone: string, select: (row: Row) => void, query = "", canOpenEntity = false, returnTo?: string): TableColumn<Row>[] {
  const displayed = ["display_name", "computer_type", "operating_system", "enabled", "ou_path", "last_logon_utc", "ip_addresses", "laps_state", "sli_agent", "reason"];
  const q = query.trim();
  return tableColumns(columns, timeZone)
    .filter(({ key }) => displayed.includes(key))
    .sort((a, b) => displayed.indexOf(a.key) - displayed.indexOf(b.key))
    .map((column) => {
      const overrides: Record<string, Partial<TableColumn<Row>>> = {
        display_name: { minWidth: "calc(var(--sli-field-min-width) * .6)", render: (row) => {
          const name = text(row.display_name) ?? dash();
          const dns = text(row.dns_host_name);
          const matchesDns = dns && q && dns.toLocaleLowerCase().includes(q.toLocaleLowerCase()) && !name.toLocaleLowerCase().includes(q.toLocaleLowerCase());
          const href = canOpenEntity ? computerEntityHref(row.entity_id, returnTo) : null;
          const label = <>{typeof row.enabled === "boolean" ? <span role="img"
            aria-label={t(row.enabled ? "reports.computers.enabled" : "reports.computers.disabled")}>{row.enabled ? "✓" : "−"} </span> : null}{matchText(name, q)}</>;
          return <>{href ? <a href={href} onClick={(event) => event.stopPropagation()}>{label}</a>
            : <button type="button" className="sli-ds-table__link" onClick={(event) => {
              event.stopPropagation(); select(row);
            }}>{label}</button>}
            {matchesDns && dns ? <small className="sli-ds-muted">{matchText(dns, q)}</small> : null}</>;
        } },
        computer_type: { label: t("reports.ad.computers.role"), render: (row) => computerRole(row.computer_type) },
        operating_system: { render: (row) => computerOs(row) ?? dash() },
        last_logon_utc: { label: t("reports.computers.last_logon"),
          render: (row) => computerLastLogon(row, (stamp) => formatZonedDateTime(stamp, timeZone)) },
        ip_addresses: { label: t("reports.computers.dns"), render: (row) => {
          const observed = text(record(row.dns_ip).observed_at_utc);
          const addresses = addressText(row);
          return addresses && observed ? <>{matchText(addresses, q)} <small className="sli-ds-muted">
            {formatZonedDateTime(observed, timeZone, { withYear: false })}</small></> : dnsStatus(row);
        } },
        laps_state: { label: t("reports.computers.laps"), render: (row) => lapsExpiration(row, (stamp) => formatZonedDateTime(stamp, timeZone)) },
        sli_agent: { label: t("reports.computers.agent"), render: (row) => computerAgentStatus(row, timeZone) },
        reason: { render: (row) => computerReasons(row).map((reason) => text(reason.label)).filter(Boolean).join(", ") || dash() },
      };
      return { ...column, ...overrides[column.key], hiddenByDefault: column.key === "display_name" ? undefined : false };
    });
}

const computerOs = (row: Row) => typeof row.operating_system === "string" && !/^(unknown|none|null|неизвестно)$/i.test(row.operating_system)
  ? text(row.operating_system) : undefined;
function computerAgentStatus(row: Row, timeZone: string) {
  return record(row.sli_agent).state === "absent"
    ? row.computer_type === "domain_controller" ? t("reports.ad.additions.agent.absent") : ""
    : formatAgentStatus(row, timeZone, true).slice(0, 512);
}

function computerReasons(row: Row) {
  return (Array.isArray(row.reasons) ? row.reasons : []).map(record)
    .filter((reason) => !reason.code || ["unsupported_os", "unconstrained_delegation", "laps_expired", "stale_activity"].includes(String(reason.code)));
}

function computerLastLogon(row: Row, formatDateTime: (stamp: string) => string, withSource = false) {
  const stamp = (row.last_logon_source === "agent_heartbeat" ? undefined : text(row.last_logon_utc)) ?? text(row.ad_last_logon_utc);
  if (stamp) {
    const source = row.last_logon_source;
    const date = formatDateTime(stamp);
    return withSource && (source === "windows_event" || source === "domain_controllers" || source === "active_directory")
      ? `${date} · ${t(`reports.computers.last_logon_source.${source}`)}` : date;
  }
  return row.last_logon_state === "never" ? t("reports.v2.ad.computers.v6.params.activity.options.never") : dash();
}

function addressText(row: Row) {
  const values = record(row.dns_ip).addresses;
  return Array.isArray(values) ? text(values.slice(0, 16).flatMap((value) => text(value) ?? []).join(", ")) : undefined;
}

function ComputerImportant({ row }: { row: Row }) {
  const entity = id(row.entity_id);
  const domain = id(row.domain_id);
  const access = useEffectiveAccess();
  const allowProblems = useEntityReportAccess("security.problems");
  const allowed = allowProblems || Boolean(access?.reports.some((report) => report.allowed && report.report_key === "security.queue"));
  const { query: problems, count, params } = useEntityOpenProblems(entity && domain ? { entity_id: entity, domain } : null, allowed);
  const counts = problems.data?.coverage.open_by_severity;
  const review = userObjects(row.review_reasons);
  const reasons = (review.length ? review : userObjects(row.reasons)).flatMap((reason, index) => {
    const label = text(reason.label);
    return label ? [{ key: text(reason.key) ?? text(reason.code) ?? String(index), label, severity: reason.severity }] : [];
  });
  return <>
    {reasons.length ? <DeviationList reasons={reasons}/> : null}
    {allowed && counts && count !== null && count > 0 ? <FactList facts={[{ label: t("reports.computers.open_problems"),
      value: <a href={withReturnTo(`/app/report/security.problems?${params}`, currentReportUrl())}>
          {severities.filter((level) => counts[level]).map((level, index) => <span key={level}>
            {index ? " · " : ""}<SeverityBadge severity={level} label={`${level === "info" ? `● ${t("reports.computers.info")}`
              : level === "critical" ? t("reports.computers.critical") : t(`shell.severity.${level}`)} ${formatNumber(counts[level] ?? 0)}`}/>
          </span>)}
        </a> }]}/> : null}
    {problems.isError || problems.data?.state === "error"
      ? <ReportState state="error" subject={t("reports.computers.open_problems")} onRetry={() => void problems.refetch()}/> : null}
  </>;
}

function dnsStatus(row: Row) {
  switch (record(row.dns_ip).state) {
    case "failed": case "error": return t("reports.computers.dns_error");
    case "denied": case "forbidden": return t("reports.computers.access_denied");
    default: return dash();
  }
}

function lapsExpiration(row: Row, formatDateTime: (stamp: string) => string) {
  const laps = record(row.laps);
  const expiration = text(laps.expiration_utc);
  if (expiration) return [formatDateTime(expiration), laps.state === "expired"
    ? t("reports.v2.ad.computers.v6.columns.laps_state.labels.expired") : null].filter(Boolean).join(" · ");
  const states = [row.laps_password_expiration_status, row.legacy_laps_password_expiration_status];
  if (states.some((state) => state === "denied" || state === "forbidden")) return t("reports.computers.access_denied");
  return states.some((state) => state === "error" || state === "failed") ? t("reports.computers.laps_error") : dash();
}

export function ComputerFacts({ row }: { row: Row }) {
  const { formatDateTime } = useDateFormatters();
  const canReadJournal = useEntityReportAccess("events.journal");
  const domain = id(row.domain_id);
  const host = text(row.dns_host_name)?.slice(0, 256);
  const latest = useQuery({
    queryKey: ["report-v2", "computer-last-logon", domain, host],
    enabled: canReadJournal && row.computer_type === "domain_controller" && Boolean(domain && host),
    queryFn: ({ signal }) => api.reportV2Data("events.journal", new URLSearchParams({
      domain: domain!, computer: host!, event_code: "4624", period: "30d", limit: "1", collapse: "off", journal_part: "rows",
    }), signal),
    staleTime: 60_000,
    retry: false,
  });
  const event = latest.data?.items[0];
  const eventTime = event && Number(event.event_id) === 4624 ? text(event.time_created_utc) : undefined;
  const adTime = row.last_logon_source === "windows_event" ? text(row.last_logon_utc) : undefined;
  const activity = eventTime && Date.parse(eventTime) >= (adTime ? Date.parse(adTime) : 0)
    ? { ...row, last_logon_utc: eventTime, last_logon_source: "windows_event" } : row;
  const dns = record(row.dns_ip);
  const agent = record(row.sli_agent);
  const address = addressText(row);
  const os = computerOs(row);
  const version = text(row.operating_system_version);
  const build = text(row.operating_system_build) ?? (typeof row.operating_system_build === "number" ? String(row.operating_system_build) : undefined)
    ?? version?.match(/\((\d+)\)/)?.[1];
  const revision = build && /^\d{1,8}$/.test(build) ? build : version;
  const platform = os && revision && !os.endsWith(`(${revision})`) ? `${os} (${revision})` : os;
  const visible = (value: string) => value === dash() ? null : value;
  const role = visible(computerRole(row.computer_type));
  const facts = [
    { label: t("reports.computers.account"), value: typeof row.enabled === "boolean" ? t(row.enabled ? "reports.computers.enabled" : "reports.computers.disabled") : null },
    { label: t("reports.computers.ou"), value: text(row.ou_path) },
    { label: t("reports.computers.dns_host"), value: text(row.dns_host_name) },
    { label: t("reports.ad.computers.role"), value: role },
    { label: t("reports.ad.state.object_type"), value: !role && row.object_class === "computer" ? objectTypeLabel("ad_computer") : null },
    { label: t("reports.computers.os"), value: platform },
    { label: t("reports.computers.last_logon"), value: visible(computerLastLogon(activity, formatDateTime, true)) },
    { label: t("reports.computers.dns"), value: address ?? visible(dnsStatus(row)) },
    { label: t("reports.computers.observed"), value: address && text(dns.observed_at_utc) ? formatDateTime(text(dns.observed_at_utc)) : null },
    { label: t("reports.computers.laps"), value: visible(lapsExpiration(row, formatDateTime)) },
    agent.state === "installed" && text(agent.last_seen_utc)
      ? { label: t("reports.computers.agentOnline"), value: [text(agent.version), formatDateTime(text(agent.last_seen_utc)!)].filter(Boolean).join(" · ") }
      : { label: t("reports.computers.agent"), value: agent.state === "installed" || agent.state === "silent"
        ? <AgentStatus row={row}/> : computerAgentStatus(row, "UTC") || null },
  ].filter(({ value }) => value != null && value !== dash());
  const raw = [ { label: t("reports.computers.distinguished_name"), value: text(row.distinguished_name) },
    { label: t("reports.computers.attribute"), value: text(record(row.laps).source_attribute) } ].filter(({ value }) => value);
  return <>
    {facts.length ? <FactList facts={facts}/> : <p>{t("reports.computers.no_facts")}</p>}
    {raw.length ? <details><summary>{t("reports.computers.raw_data")}</summary><FactList facts={raw}/></details> : null}
  </>;
}

function ComputerChangesLink({ entity, domain, period, timeZone }: { entity: string; domain: string; period: URLSearchParams; timeZone: string }) {
  const report = "security.events.chains";
  const filters = { ...Object.fromEntries(period), domain, entity_id: entity, changes_view: "all", repeat_mode: "collapsed" };
  const { data } = useQuery({
    queryKey: ["report-v2", "computer-domain-changes", filters, timeZone],
    queryFn: () => api.reportV2Data(report, new URLSearchParams({ ...filters, tz: timeZone, limit: "1" })),
    retry: false,
  });
  const total = data?.state === "ok" || data?.state === "empty" ? data.filtered_count : null;
  return <a className="sli-ds-button" href={path(report, filters)}>
    {total == null ? t("reports.computers.domain_changes") : t("reports.computers.domain_changes_count", { count: formatNumber(total) })} →
  </a>;
}

function Observations({ row, params }: { row: Row; params: string }) {
  const entity = id(row.entity_id);
  const domain = id(row.domain_id);
  const { formatDateTime } = useDateFormatters();
  const [selectedKey, selectObservation] = useState<string>();
  const query = useInfiniteQuery({
    queryKey: ["report-v2", "computer-observations", entity, domain, params],
    queryFn: ({ pageParam }) => {
      const url = new URLSearchParams(params);
      url.delete("sort");
      url.delete("direction");
      if (domain && !url.has("domain") && !url.has("domain_id")) url.set("domain", domain);
      url.set("limit", "50");
      if (pageParam) url.set("cursor", pageParam);
      return api.reportV2Detail("ad.computer-logons", entity!, url);
    },
    enabled: Boolean(entity),
    initialPageParam: null as string | null,
    getNextPageParam: (page) => page.has_more ? page.next_cursor : null,
    retry: false,
  });
  const result = query.data?.pages[0];
  const rows = query.data?.pages.flatMap((page) => page.items) ?? [];
  const summary = result?.computer_logon_activity;
  // Older responses can omit row_id. Distinguish their duplicate observations
  // only within the current result, without using the evidence link as identity.
  const legacyCounts = new Map<string, number>();
  const observations = rows.map((observation): ObservationRow => {
    const rowId = id(observation.row_id);
    if (rowId) return { ...observation, observationKey: rowId };
    const fields = JSON.stringify([observation.observed_at_utc, observation.user_name, observation.source_event_id]);
    const occurrence = (legacyCounts.get(fields) ?? 0) + 1;
    legacyCounts.set(fields, occurrence);
    return { ...observation, observationKey: `legacy:${fields}:${occurrence}` };
  });
  const opened = observations.find((observation) => observation.observationKey === selectedKey) ?? observations[0];
  const href = eventHref(opened?.source_event_id);
  const columns: TableColumn<ObservationRow>[] = [
    { key: "observed_at_utc", label: t("reports.computers.time"), kind: "datetime" },
    ...(rows.some((observation) => observation.user_display_name) ? [{ key: "user_display_name", label: t("reports.computers.user") }] : []),
    { key: "user_name", label: t("reports.computers.account") },
  ];
  if (query.isLoading) return <ReportState state="loading"/>;
  if (result?.state === "denied" || query.error instanceof ApiResponseError && query.error.status === 403) return <ReportState state="denied"/>;
  if (query.isError || result?.state === "error") return <ReportState state="error" subject={t("reports.computers.logons")} onRetry={() => void query.refetch()}/>;
  return <>
    {summary?.top ? <FactList facts={[{ label: t("reports.computers.top_account"),
      value: t("reports.computers.account_count", { account: summary.top.account, count: formatNumber(summary.top.count) }) }]}/> : null}
    {observations.length ? <DataTable caption={t("reports.computers.observations")} columns={columns} rows={observations}
      rowKey={(observation) => observation.observationKey} compact
      onRowClick={(observation) => selectObservation(observation.observationKey)} selectedKey={opened?.observationKey}
      hasMore={query.hasNextPage} loadingMore={query.isFetchingNextPage}
      onLoadMore={() => void query.fetchNextPage()} showFooter={query.hasNextPage}/>
      : <ComputerLogonsEmpty state={result?.coverage.observation_state ?? result?.state}/>}
    {href && opened ? <div className="sli-ds-header__row">
      <span>{formatDateTime(text(opened.observed_at_utc))} · {text(opened.user_name) ?? dash()}</span>
      <div className="sli-ds-header__actions"><a className="sli-ds-button" data-variant="primary" href={href}>{t("reports.computers.open_event")}</a></div>
    </div> : null}
  </>;
}

function StoredLogons({ computer, params, timeZone, outsideAd }: { computer: string; params: string; timeZone: string; outsideAd: boolean }) {
  const [pageSize, setPageSize] = useState(50);
  const [index, setIndex] = useState(0);
  const [selected, setSelected] = useState<string | null>(null);
  const [group, setGroup] = useState<string | null>(null);
  const query = useInfiniteQuery({
    queryKey: ["report-v2", "computer-stored-logons", computer, params, pageSize],
    queryFn: ({ pageParam }) => {
      const url = new URLSearchParams(params);
      url.set("limit", String(pageSize));
      if (pageParam) url.set("cursor", pageParam);
      return api.reportV2Detail("ad.computer-logons", computer, url);
    },
    initialPageParam: null as string | null,
    getNextPageParam: (page) => page.has_more ? page.next_cursor : null,
    retry: false,
    staleTime: 60_000,
    refetchOnWindowFocus: false,
  });
  const page = query.data?.pages[index];
  const subject = t("reports.v2.ad.computer-logons.detail.title");
  if (query.isLoading) return <ReportState state="loading"/>;
  if (page?.state === "denied" || query.error instanceof ApiResponseError && query.error.status === 403) return <ReportState state="denied"/>;
  if (query.isError || page?.state === "error") return <ReportState state="error" subject={subject} onRetry={() => void query.refetch()}/>;
  if (!page?.items.length) return <ComputerLogonsEmpty state={page?.coverage.observation_state ?? page?.state}/>;

  const rows: StoredLogonRow[] = page.items.map((row) => ({
    row_id: String(row.row_id), observed_at_utc: text(row.observed_at_utc), first_seen_utc: text(row.first_seen_utc), user_name: text(row.user_name),
    user_display_name: text(row.user_display_name), logon_type: text(row.logon_type), source: text(row.source),
    logon_count: Number(row.logon_count ?? row.repeat_count ?? 1),
    repeat_count: Number(row.repeat_count ?? 1), source_event_id: id(row.source_event_id),
    event_ids: Array.isArray(row.source_event_ids) ? [...new Set(row.source_event_ids.map(id).filter((value): value is string => Boolean(value)))] : [],
  }));
  const opened = rows.find((row) => row.row_id === selected) ?? rows[0];
  const href = opened.repeat_count === 1 ? eventHref(opened.source_event_id) : null;
  const formatTime = (at: string | undefined) => formatZonedDateTime(at, timeZone, { seconds: true });
  const eventCell = (row: StoredLogonRow) => {
    if (row.repeat_count > 1) return row.event_ids.length === row.repeat_count
      ? <Button variant="ghost" aria-expanded={group === row.row_id} onClick={(event) => {
        event.stopPropagation();
        setSelected(row.row_id); setGroup(group === row.row_id ? null : row.row_id);
      }}>{t("reports.computers.open_events", { count: formatNumber(row.repeat_count) })}</Button> : dash();
    const link = eventHref(row.source_event_id);
    return link ? <a href={link} onClick={(event) => event.stopPropagation()}>#{row.source_event_id}</a> : dash();
  };
  const account: TableColumn<StoredLogonRow> = { key: "user_name",
    label: t(outsideAd ? "reports.v2.ad.computer-logons.detail.columns.user.label" : "reports.computers.account"), render: (row) => <>
      {row.user_name ?? dash()}{row.logon_count > 1 ? " ×" + formatNumber(row.logon_count) : null}</> };
  const columns: TableColumn<StoredLogonRow>[] = [
    { key: "observed_at_utc", label: t("reports.v2.ad.computer-logons.detail.columns.time.label"), render: (row) =>
      row.first_seen_utc && row.first_seen_utc !== row.observed_at_utc
        ? `${formatTime(row.first_seen_utc)} – ${formatTime(row.observed_at_utc)}` : formatTime(row.observed_at_utc) },
    ...(outsideAd ? [] : [{ key: "user_display_name", label: t("reports.v2.ad.computer-logons.detail.columns.user.label") }]),
    account,
    { key: "source_event_id", label: t("reports.computers.source_event"), render: eventCell },
  ];
  if (new Set(rows.map((row) => row.logon_type)).size > 1) columns.push({
    key: "logon_type", label: t("reports.v2.ad.computer-logons.detail.columns.type.label"), render: (row) => {
      if (!row.logon_type) return dash();
      const key = ("reports.v2.ad.computer-logons.detail.types." + row.logon_type) as MessageKey;
      const label = t(key);
      return label === key ? dash() : label;
    },
  });
  if (new Set(rows.map((row) => row.source)).size > 1)
    columns.push({ key: "source", label: t("reports.v2.ad.computer-logons.detail.columns.source.label") });
  const move = (position: number) => { setIndex(position); setSelected(null); setGroup(null); };
  return <>
    <DataTable caption={subject} columns={columns} rows={rows} rowKey={(row) => row.row_id} compact
      onRowClick={(row) => { setSelected(row.row_id); setGroup(null); }} selectedKey={opened.row_id}
      afterRow={(row) => group === row.row_id ? <ul>{row.event_ids.map((eventId) =>
        <li key={eventId}><a href={eventHref(eventId)!}>#{eventId}</a></li>)}</ul> : null}
      pageSize={{ value: pageSize, options: [25, 50, 100, 200], onChange: (size) => { move(0); setPageSize(size); } }}
      total={page.filtered_count}
      pagination={{ start: index * pageSize + 1, busy: query.isFetchingNextPage,
        onPrevious: index > 0 ? () => move(index - 1) : undefined,
        onNext: page.has_more ? async () => {
          if (!query.data?.pages[index + 1] && (await query.fetchNextPage()).isError) return;
          move(index + 1);
        } : undefined }}/>
    <div className="sli-ds-header__row">
      <span>{formatTime(opened.observed_at_utc)} · {opened.user_name ?? dash()}{href ? " · #" + opened.source_event_id : null}</span>
      {href ? <a className="sli-ds-button" data-variant="primary" href={href}>{t("reports.computers.open_event")}</a> : null}
    </div>
  </>;
}

export function ComputerPanel({ row, logons, logonParams, period, onClose, timeZone, returnTo }: {
  row: Row; logons: boolean; logonParams: string; period?: URLSearchParams; onClose: () => void; timeZone: string; returnTo?: string;
}) {
  const access = useEffectiveAccess();
  const canSee = (key: string) => access?.reports.some((report) => report.allowed && report.report_key === key);
  const logonsAllowed = row.computer_type === "workstation" && Boolean(id(row.entity_id)) && canSee("ad.computer-logons");
  const entity = id(row.entity_id);
  const entityHref = access?.capabilities.includes("objects.computers") ? computerEntityHref(entity, returnTo) : null;
  const domain = id(row.domain_id);
  const name = text(row.display_name) ?? text(row.name) ?? dash();
  const computer = logons ? text(row.computer_key) : undefined;
  if (computer) return <DetailDrawer open inline inlineKeyboard={false} title={name} onClose={onClose}
    headerActions={entityHref ? <a className="sli-ds-button" data-variant="ghost" aria-label={t("reports.computers.expand")} href={entityHref}>↗</a> : undefined}>
    <StoredLogons key={JSON.stringify([computer, logonParams])} computer={computer} params={logonParams} timeZone={timeZone} outsideAd={row.outside_ad === true}/>
  </DetailDrawer>;
  const changesPeriod = new URLSearchParams(logonParams);
  changesPeriod.delete("tz");
  const footer = !logons ? <>
    {logonsAllowed ? <a href={computerLogonsLink(row, period)} className="sli-ds-button">{t("reports.computers.logons_link")}</a> : null}
    {entity && canSee("events.explorer") ? <a href={path("events.journal", { q: text(row.dns_host_name) ?? name })} className="sli-ds-button">{t("reports.computers.journal")}</a> : null}
    {entity && domain && canSee("security.events.chains") ?
      <ComputerChangesLink entity={entity} domain={domain} period={changesPeriod} timeZone={timeZone}/> : null}
  </> : undefined;
  return <DetailDrawer open inline={logons} title={name} subtitle={logons ? t("reports.computers.observations") : text(row.dns_host_name)}
    onClose={onClose} footer={footer}
    inlineKeyboard={false} headerActions={entityHref ? <a className="sli-ds-button" data-variant="ghost" aria-label={t("reports.computers.expand")} href={entityHref}>↗</a> : undefined}>
    {logons ? <Observations key={JSON.stringify([entity, logonParams])} row={row} params={logonParams}/>
      : <><ComputerImportant row={row}/><ComputerFacts row={row}/></>}
  </DetailDrawer>;
}
