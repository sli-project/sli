import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, ApiResponseError } from "../../api/client";
import type { ReportColumnDto } from "../../api/report-v2-types";
import { withDomain } from "../../app/domain-navigation";
import { columnValue, readPath } from "../../app/report-v2/state";
import { Button, DataTable, DetailDrawer, FactList, StateView, type TableColumn } from "../../design-system";
import { useEffectiveAccess } from "../../app/App";
import { ReportDenied } from "../../app/report-v2/ReportDenied";
import { plural, t } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";
import { formatNumber } from "../../shared/format";
import { useTimeZone } from "../../shared/time-zone";
import { FileAuditInterval, fileAuditOperation, hostText, problemNumber } from "./FileAuditCells";
import { fileAuditHref, fileAuditShare, type FileActivityView, type FileAuditRow as Row } from "./report";

type Evidence = { path?: string; role?: string; reference?: string };

const evidenceOf = (row: Row): Evidence[] =>
  Array.isArray(row.evidence) ? row.evidence.filter(item => item && typeof item === "object") : [];
const account = (row: Row) => hostText(row.subject_name, 256);
const resource = (row: Row) => [hostText(row.source_name, 256), hostText(row.share_name, 256)].filter(Boolean).join(" · ");
const observedSource = (row: Row) => row.journal === "Security" || typeof row.event_code === "number"
  ? t("file-audit.activity.security_journal") : undefined;
const seriesPaths = (row: Row) => Array.isArray(row.series_paths) ? row.series_paths.flatMap(path => hostText(path) || []) : [];
const object = (row: Row) => [row.operation === "rename" ? hostText(row.old_path) : undefined, hostText(row.path)].filter(Boolean).join(" → ");
const unobserved = () => t("file-audit.activity.unobserved");
const isBurst = (row: Row) => row.record_unit === "file_burst";
export const actionTotal = (value: unknown) => typeof value === "number"
  ? t("file-audit.activity.total", { count: formatNumber(value) }) : undefined;

function operationCounts(row: Row) {
  const counts = readPath(row, "burst.operation_counts");
  return counts && typeof counts === "object" ? Object.entries(counts).flatMap(([operation, count]) => {
    const label = fileAuditOperation({ operation });
    return label && typeof count === "number" && count > 0 ? [{ label, count }] : [];
  }) : [];
}

function burstFiles(row: Row): Row[] {
  const files = readPath(row, "burst.files");
  if (Array.isArray(files)) return files.filter(file => file && typeof file === "object" && hostText(file.path));
  const paths = [...new Set(evidenceOf(row).flatMap(item => hostText(item.path) || []))];
  return paths.map(path => ({ path }));
}

function observations(row: Row) {
  const count = row.count ?? readPath(row, "aggregate.count");
  if (typeof count !== "number") return unobserved();
  const formatted = formatNumber(count);
  return readPath(row, "aggregate.boundary") === "overlap" ? t("file-audit.activity.in_group", { count: formatted }) : formatted;
}

function intervalRow(view: FileActivityView, row: Row): Row {
  return view === "mass-operations" ? { observed_at: row.observed_at, first_seen_utc: readPath(row, "details.window_start"),
    last_seen_utc: readPath(row, "details.window_end") } : row;
}

function condition(details: unknown) {
  if (!details || typeof details !== "object") return undefined;
  const threshold = readPath(details as Row, "threshold"), seconds = readPath(details as Row, "window_seconds");
  return typeof threshold === "number" && typeof seconds === "number"
    ? t("file-audit.activity.condition_value", { count: formatNumber(threshold), seconds: formatNumber(seconds) }) : undefined;
}

function ProblemLink({ row }: { row: Row }) {
  const id = problemNumber(row);
  return id ? <a href={withDomain('/app/report/security.problems?id=' + id, window.location.search)}
    onClick={event => event.stopPropagation()}>{t("file-audit.screen.problem_number", { id })}</a> : null;
}

export function fileActivityColumns(view: FileActivityView, declared: ReportColumnDto[], selected: string | null,
  rowKey: string, open: (row: Row) => void): TableColumn<Row>[] {
  const time: TableColumn<Row> = { key: "observed_at", label: t("file-audit.workspace.interval"), width: view === "mass-operations" ? "17%" : "21%", render: row => {
    const expanded = selected === String(row[rowKey]);
    return <span className="sli-file-audit__interval">
      <Button icon={expanded ? "chevron-down" : "chevron-right"} aria-expanded={expanded}
        aria-label={t(expanded ? "file-audit.activity.collapse" : "file-audit.activity.expand")}
        onClick={event => { event.stopPropagation(); open(row); }}/>
      <FileAuditInterval row={intervalRow(view, row)}/>
    </span>;
  } };
  const actor: TableColumn<Row> = { key: "employee", label: t("file-audit.activity.account"), wrap: true, render: row => {
    const name = account(row);
    const id = row.subject_entity_id;
    return Number.isSafeInteger(id) && Number(id) > 0 && name
      ? <a href={withDomain("/app/entities/" + id, window.location.search)} onClick={event => event.stopPropagation()}>{name}</a> : name;
  } };
  const operation: TableColumn<Row> = { key: "operation", label: t("file-audit.activity.operation"), wrap: true,
    value: row => operationCounts(row).map(item => item.label).join(" / ")
      || fileAuditOperation(row, declared.find(column => column.key === "operation")) };
  const path: TableColumn<Row> = { key: "path", label: t("file-audit.activity.object"), width: "34%", wrap: true,
    render: row => {
      const path = object(row) || unobserved();
      const count = seriesPaths(row).length;
      return count > 1 ? <span className="sli-file-audit__resource">{path}
        <small>{t("file-audit.activity.path_count", { count: formatNumber(count) })}</small></span> : path;
    } };
  const source: TableColumn<Row> = { key: "event_code", label: t("file-audit.activity.source"), render: row => observedSource(row) || unobserved() };
  const scope: TableColumn<Row> = { key: "resource", label: t("file-audit.activity.server_resource"), value: resource, wrap: true };
  if (view === "mass-operations") return [
    time, { ...scope, width: "16%" }, { ...actor, width: "15%" }, { ...operation, width: "16%" },
    { key: "distinct_files", kind: "number", width: "9%", label: t("file-audit.activity.distinct_paths"), value: row => readPath(row, "details.distinct_files") },
    { key: "observation_count", kind: "number", width: "9%", label: t("file-audit.activity.observations") },
    { key: "problem", label: t("file-audit.screen.problem"), render: row => problemNumber(row) ? <ProblemLink row={row}/> : "—" },
  ];
  if (view === "access-denials") return [
    time, actor,
    { key: "client_ip", label: t("file-audit.activity.client"), value: row => hostText(row.client_ip, 64) },
    scope, path,
    { key: "access_mask", label: t("file-audit.activity.requested_access"), render: row =>
      typeof row.access_mask === "number" ? "0x" + row.access_mask.toString(16).toUpperCase() : unobserved() },
    { key: "denial_layer", label: t("file-audit.activity.layer"), value: row =>
      row.denial_layer === "smb" ? "SMB" : row.denial_layer === "ntfs" ? "NTFS" : unobserved() },
    { key: "outcome", label: t("file-audit.activity.outcome"), value: () => t("file-audit.screen.access_denied") },
    source,
  ];
  if (view === "out-of-hours") return [
    time, actor, operation, scope, path,
    { key: "local_time", label: t("file-audit.activity.local_time"), value: row => {
      const zone = hostText(readPath(row, "details.timezone"), 128);
      const at = hostText(row.observed_at, 64);
      return at && zone ? formatDateTime(at, zone, { seconds: true }) : unobserved();
    } },
    { key: "schedule", label: t("file-audit.activity.schedule"), value: schedule },
  ];
  return [
    time, { ...actor, width: "18%" }, { ...operation, width: "18%" }, { ...path, width: "31%" },
    { key: "count", label: t("file-audit.activity.count"), align: "end", width: "12%", render: row =>
      isBurst(row) && typeof row.count === "number"
        ? t(plural(row.count, {
          one: "file-audit.activity.file_count_one", few: "file-audit.activity.file_count_few", many: "file-audit.activity.file_count_many",
        }) as "file-audit.activity.file_count_one", { count: formatNumber(row.count) }) : observations(row) },
  ];
}

function schedule(row: Row) {
  const zone = hostText(readPath(row, "details.timezone") ?? readPath(row, "details.calendar.timezone"), 128);
  return zone ? t("file-audit.activity.working_hours", { zone }) : unobserved();
}

function FileAuditActionLinks({ row, params, session, canPermissions, back }: {
  row: Row; params: URLSearchParams; session: string; canPermissions: boolean; back: string;
}) {
  const evidence = evidenceOf(row);
  const reference = (evidence.find(item => item.role === "primary") ?? evidence[0])?.reference;
  const eventId = typeof reference === "string" ? /^event_cold_facts:([1-9]\d{0,18})$/.exec(reference)?.[1] : undefined;
  const saved = useQuery({ queryKey: ["file-audit", "saved-record", session, eventId], queryFn: () => api.eventAvailable(eventId!),
    enabled: Boolean(eventId), retry: false });
  const share = fileAuditShare(row);
  const path = hostText(row.path);
  const scope = new URLSearchParams([...params].filter(([key]) =>
    ["period", "from", "to", "tz", "source_kind", "file_server_domain", "limit"].includes(key)));
  if (share && path) {
    scope.set("share", share);
    scope.set("path", path);
    scope.set("include_nested", "false");
    scope.set("view", "objects");
  }
  const permissions = useQuery({
    queryKey: ["file-audit", "object-links", session, scope.toString()],
    queryFn: async () => {
      const page = await api.reportV2Data("file-audit.permissions", scope);
      const snapshot = page.items.find(item => item.path === path || hostText(item.path)?.toLowerCase() === path?.toLowerCase())?.snapshot_id;
      if (typeof snapshot !== "string") return null;
      const detail = await api.reportV2Detail("file-audit.permissions", snapshot, scope).catch(() => undefined);
      if (!detail || detail.state === "denied" || detail.state === "error") return null;
      const prior = detail.collections?.snapshots?.find(item => item.id !== snapshot)?.id;
      return { snapshot, prior: typeof prior === "string" ? prior : undefined };
    },
    enabled: Boolean(canPermissions && share && path), retry: false,
  });
  const target = (snapshot: string, prior?: string) => withDomain(fileAuditHref("permissions", scope,
    { ...row, snapshot_id: snapshot }, { object_path: path!, return_to: back,
      ...(prior ? { object_tab: "comparison", compare_snapshot_id: prior } : {}) }), window.location.search);
  if (!saved.data && !permissions.data && !problemNumber(row)) return null;
  return <div className="sli-file-audit__segments">
    {saved.data ? <a href={withDomain("/app/events/" + eventId, window.location.search)}>{t("file-audit.activity.saved_record")}</a> : null}
    {permissions.data ? <a href={target(permissions.data.snapshot)}>{t("file-audit.activity.object_permissions")}</a> : null}
    {permissions.data?.prior ? <a href={target(permissions.data.snapshot, permissions.data.prior)}>{t("file-audit.activity.compare")}</a> : null}
    <ProblemLink row={row}/>
  </div>;
}

export function FileAuditActivityDetails({ view, row, declared, params, session, canPermissions, back }: {
  view: FileActivityView; row: Row; declared: ReportColumnDto[]; params: URLSearchParams | null;
  session: string; canPermissions: boolean; back: string;
}) {
  if (view === "mass-operations") {
    const files = burstFiles(row);
    const folder = hostText(readPath(row, "burst.folder")) ?? hostText(files[0]?.path)?.replace(/[\\/][^\\/]*$/, "");
    const counts = operationCounts(row);
    const conditions = readPath(row, "burst.conditions");
    const rules = (Array.isArray(conditions) ? conditions : [row.details]).map(condition).filter(Boolean);
    return <div className="sli-file-audit__ace-details">
      <FactList facts={[
        ...(folder ? [{ label: t("file-audit.activity.folder"), value: folder }] : []),
        ...(counts.length ? [{ label: t("file-audit.activity.operations"), value: counts.map(({ label, count }) =>
          label + " · " + formatNumber(count)).join(", ") }] : []),
        ...(rules.length ? [{ label: t("file-audit.activity.condition"), value: rules.join(" · ") }] : []),
      ]}/>
      <BurstFileList row={row} preview/>
    </div>;
  }
  if (isBurst(row)) return <><ProblemLink row={row}/><BurstFileList row={row}/></>;
  const name = account(row), sid = hostText(row.subject_sid, 256);
  const paths = seriesPaths(row);
  const server = [hostText(row.source_name, 256), observedSource(row)].filter(Boolean).join(" · ");
  return <div className="sli-file-audit__ace-details" data-layout="columns">
    <FactList facts={[
      { label: t("file-audit.activity.subject"), value: name || unobserved() },
      { label: t("file-audit.screen.path"), value: object(row) || unobserved() },
      { label: t("file-audit.workspace.interval"), value: <><FileAuditInterval row={row}/>
        {typeof (row.count ?? readPath(row, "aggregate.count")) === "number" ? <> · {t("file-audit.activity.observation_value", { count: observations(row) })}</> : null}</> },
      { label: t("file-audit.workspace.server"), value: server || unobserved() },
      ...(paths.length > 1 ? [{ label: t("file-audit.activity.paths"), value: <ul>{paths.map(path => <li key={path}>{path}</li>)}</ul> }] : []),
      ...declared.filter(column => view === "access-denials" && column.key === "denial_layer")
        .map(column => ({ label: column.label, value: String(columnValue(column, row) ?? unobserved()) })),
    ]}/>
    <TechnicalDetails sid={sid}/>
    {params ? <FileAuditActionLinks row={row} params={params} session={session} canPermissions={canPermissions} back={back}/> : <ProblemLink row={row}/>}
  </div>;
}

export function FileAuditObjectActivity({ tab, params, session, pageSize }: {
  tab: "permission-changes" | "actions"; params: string; session: string; pageSize: number;
}) {
  const access = useEffectiveAccess();
  const { timeZone } = useTimeZone();
  const key = "file-audit." + tab;
  const allowed = access?.reports?.some(report => report.report_key === key && report.allowed) ?? false;
  const [selected, setSelected] = useState<string | null>(null);
  const [cursors, setCursors] = useState<string[]>([]);
  const scope = new URLSearchParams(params);
  scope.delete("employee"); scope.delete("operation");
  scope.set("include_nested", "true");
  scope.set("limit", String(pageSize));
  const request = new URLSearchParams(scope);
  if (cursors.length) request.set("cursor", cursors.at(-1)!);
  const query = useQuery({ queryKey: ["report-v2", "file-audit", session, "data", key, request.toString()],
    queryFn: () => api.reportV2Data(key, request), enabled: allowed, retry: false, staleTime: 30_000, refetchOnWindowFocus: false });
  const title = t(tab === "actions" ? "file-audit.screen.actions" : "file-audit.compare.events");
  if (!allowed || query.data?.access?.allowed === false || query.data?.state === "denied"
      || query.error instanceof ApiResponseError && [401, 403].includes(query.error.status)) return <ReportDenied reportKey={key}/>;
  if (query.isError || query.data?.state === "error") return <StateView state="error"
    message={t("file-audit.screen.load_error", { subject: title })} onRetry={() => void query.refetch()}/>;
  if (query.isPending) return <StateView state="loading"/>;
  const result = query.data;
  const rowId = (row: Row) => String(row.id);
  const open = (row: Row) => setSelected(current => current === rowId(row) ? null : rowId(row));
  const empty = t(tab === "permission-changes" ? "file-audit.screen.empty_permission_changes" : "file-audit.screen.empty_actions");
  if (!result.items.length && !cursors.length) return <p role="status">{empty}
    {typeof result.coverage.latest_activity_at === "string" ? <> {t("file-audit.activity.latest", {
      time: formatDateTime(result.coverage.latest_activity_at, timeZone, { seconds: true }),
    })}</> : null}</p>;
  const page = (next: string[]) => { setSelected(null); setCursors(next); };
  return <DataTable caption={title} columns={fileActivityColumns(tab, [], selected, "id", open)} rows={result.items} rowKey={rowId} compact density="compact"
    emptyContent={<p role="status">{empty}</p>} total={result.filtered_count} selectedKey={selected}
    toolbar={tab === "actions" ? actionTotal(result.coverage.action_observation_count) : undefined}
    onRowClick={open}
    renderExpandedRow={row => <FileAuditActivityDetails view={tab} row={row}
      declared={[]} params={scope} session={session} canPermissions back={window.location.pathname + window.location.search}/>}
    pagination={{ start: cursors.length * pageSize + 1,
      onPrevious: cursors.length ? () => page(cursors.slice(0, -1)) : undefined,
      onNext: result.has_more && result.next_cursor ? () => page([...cursors, result.next_cursor!]) : undefined }}/>;
}

const filePageSize = 25;

function BurstFileList({ row, preview = false }: { row: Row; preview?: boolean }) {
  const [expanded, setExpanded] = useState(false);
  const [page, setPage] = useState(0);
  const files = burstFiles(row);
  const start = page * filePageSize;
  if (!files.length) return null;
  const table = <DataTable caption={t("file-audit.activity.paths")} compact density="compact"
    columns={[
      { key: "path", label: t("file-audit.activity.object"), wrap: true, value: object },
      { key: "operation", label: t("file-audit.activity.operation"), value: file => fileAuditOperation(file) },
      ...(!preview ? [{ key: "interval", label: t("file-audit.workspace.interval"), render: (file: Row) => <FileAuditInterval row={file}/> }] : []),
    ]}
    rows={files.slice(start, start + filePageSize)} rowKey={file => object(file)} total={files.length}
    showFooter={files.length > filePageSize}
    pagination={{ start: start + 1, onPrevious: page > 0 ? () => setPage(page - 1) : undefined,
      onNext: start + filePageSize < files.length ? () => setPage(page + 1) : undefined }}/>;
  if (!preview) return table;
  return <>
    <Button aria-haspopup="dialog" onClick={() => { setPage(0); setExpanded(true); }}>
      {t("file-audit.activity.show_all_paths", { count: formatNumber(files.length) })}
    </Button>
    <DetailDrawer open={expanded} title={t("file-audit.activity.paths")} subtitle={hostText(readPath(row, "burst.folder"))}
      onClose={() => setExpanded(false)}>{table}</DetailDrawer>
  </>;
}

function TechnicalDetails({ sid }: { sid?: string }) {
  const [expanded, setExpanded] = useState(false);
  if (!sid) return null;
  return <div>
    <Button aria-expanded={expanded} onClick={() => setExpanded(!expanded)}>{t("agents.technicalDetails")}</Button>
    {expanded ? <FactList facts={[
      { label: t("file-audit.activity.sid"), value: sid },
    ]}/> : null}
  </div>;
}
