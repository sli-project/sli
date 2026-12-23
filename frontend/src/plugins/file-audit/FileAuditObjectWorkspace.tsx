import { useState } from "react";
import { useQuery } from "@tanstack/react-query";
import { api, ApiResponseError } from "../../api/client";
import { Button, FilterBar, ReportLayout, StateView, Tabs, TabList, type ResultState } from "../../design-system";
import { formatDateTime } from "../../shared/date-time";
import { useTimeZone } from "../../shared/time-zone";
import { t, type MessageKey } from "../../i18n";
import { useEffectiveAccess } from "../../app/App";
import { ReportDenied } from "../../app/report-v2/ReportDenied";
import { FileAuditAclTable } from "./FileAuditAclTable";
import { equalObservations, FileAuditComparison } from "./FileAuditComparison";
import { FileAuditObjectActivity } from "./FileAuditActivity";
import { hostText } from "./FileAuditCells";
import { fileAuditHref } from "./report";
import { withDomain } from "../../app/domain-navigation";
import type { FileAuditDetailResult } from "./acl";

const objectTabs = ["permissions", "changes", "actions", "audit-state"] as const;
type ObjectTab = typeof objectTabs[number];
const knownReasons = new Set(["snapshot_unavailable", "object_unavailable", "policy_incompatible", "source_generation_mismatch", "object_replaced", "object_type_mismatch", "path_mismatch", "same_snapshot", "acl_unavailable"]);
// A browser handoff also carries navigation/domain context, which the detail API rejects.
const detailQueryKeys = new Set(["file_server_domain", "period", "from", "to", "source_kind", "path", "include_nested", "employee", "share",
  "operation", "show_service", "source_instance_id", "device_id", "tz", "limit"]);
const foldedPath = (path: string) => path.replace(/\//g, "\\").replace(/\\+$/, "").toLowerCase();
const baseName = (path: string) => path.split(/[\\/]/).filter(Boolean).at(-1) ?? path;

export function FileAuditObjectWorkspace({ snapshotId: initialSnapshot, objectPath: initialPath, params: initialParams, backHref,
  session, pageSize, onBack }: { snapshotId: string; objectPath: string; params: string; backHref: string;
  session: string; pageSize: number; onBack?: () => void }) {
  const access = useEffectiveAccess();
  const { timeZone } = useTimeZone();
  const initial = new URLSearchParams(window.location.search);
  const [snapshotId, setSnapshotId] = useState(initialSnapshot);
  const [path, setPath] = useState(initialPath);
  const initialTab = initial.get("object_tab");
  const [active, setActive] = useState<ObjectTab>(
    initialTab === "comparison" ? "changes" : objectTabs.find(tab => tab === initialTab) ?? "permissions");
  const [comparing, setComparing] = useState(initialTab === "comparison");
  const [expandedNodes, setExpandedNodes] = useState<Record<string, boolean>>({});
  const [showRootFiles, setShowRootFiles] = useState<boolean>();
  const [compareId, setCompareId] = useState(initial.get("compare_snapshot_id") ?? "");
  const [copied, setCopied] = useState<"idle" | "path" | "unc" | "failed">("idle");
  const params = new URLSearchParams([...new URLSearchParams(initialParams)].filter(([key]) => detailQueryKeys.has(key)));
  params.set("path", path); params.set("include_nested", "false");
  const paramsKey = params.toString();
  const canView = access?.reports?.some(report => report.report_key === "file-audit.permissions" && report.allowed) ?? false;
  const query = useQuery({ queryKey: ["report-v2", "file-audit", session, "acl", snapshotId, paramsKey],
    queryFn: async () => await api.reportV2Detail("file-audit.permissions", snapshotId, params) as FileAuditDetailResult,
    enabled: canView && Boolean(snapshotId && path && params.getAll("share").length === 1), staleTime: 60_000,
    retry: false, refetchOnWindowFocus: false });
  const denied = !canView || query.data?.access?.allowed === false || query.data?.state === "denied"
    || query.error instanceof ApiResponseError && [401, 403].includes(query.error.status);
  const failed = Boolean(query.error) || query.data?.state === "error";
  const result = !denied && !failed ? query.data : undefined;
  const detail = result?.detail;
  const object = detail?.object;
  const snapshots = result?.collections?.snapshots ?? [];
  const objects = result?.collections?.objects ?? [];
  const idOf = (row: Record<string, unknown>) => String(row.id ?? row.snapshot_id ?? "");
  const observedSnapshot = detail?.snapshot.id ?? snapshotId;
  const ordered = [...snapshots].sort((a, b) => Date.parse(String(a.observed_at)) - Date.parse(String(b.observed_at)));
  const scanKey = (row: Record<string, unknown>) => String(row.scan_id || idOf(row));
  const selections = [...new Map(ordered.map(row => [scanKey(row), row])).values()].reverse();
  const stamp = (value: unknown) => typeof value === "string" ? formatDateTime(value, timeZone, { seconds: true }) : "—";
  const observedAt = Date.parse(detail?.snapshot.observed_at ?? "");
  const options = selections.filter(row => idOf(row) !== observedSnapshot && scanKey(row) !== detail?.snapshot.scan_id
    && Date.parse(String(row.observed_at)) < observedAt);
  const beforeId = options.some(row => idOf(row) === compareId) ? compareId : options[0] ? idOf(options[0]) : "";
  const comparisonQuery = useQuery({
    queryKey: ["report-v2", "file-audit", session, "comparison", observedSnapshot, paramsKey, beforeId],
    meta: { refetchOnReturn: false },
    queryFn: async () => {
      const request = new URLSearchParams(paramsKey);
      request.set("compare_snapshot_id", beforeId);
      return await api.reportV2Detail("file-audit.permissions", observedSnapshot, request) as FileAuditDetailResult;
    },
    enabled: canView && Boolean(detail && beforeId && active === "changes" && comparing),
    retry: false, refetchOnWindowFocus: false,
  });
  const updateAddress = (changes: Record<string, string | null>) => {
    const url = new URL(window.location.href);
    for (const [key, value] of Object.entries(changes)) value ? url.searchParams.set(key, value) : url.searchParams.delete(key);
    window.history.replaceState(window.history.state, "", url);
  };
  const selectObject = (nextPath: string) => {
    const selected = objects.find(row => row.path === nextPath);
    const pageId = typeof selected?.snapshot_id === "string" ? selected.snapshot_id : observedSnapshot;
    setPath(nextPath); setSnapshotId(pageId); setCompareId(""); setCopied("idle");
    updateAddress({ object_path: nextPath, snapshot_id: pageId, compare_snapshot_id: null });
  };
  const changeTab = (tab: ObjectTab, compare = false) => {
    setActive(tab); setComparing(compare);
    updateAddress({ object_tab: compare ? "comparison" : tab === "permissions" ? null : tab,
      compare_snapshot_id: compare ? beforeId : null });
  };
  const state: ResultState = denied ? "denied" : failed ? "error" : query.isPending ? "loading"
    : !detail ? "not_collected" : "ok";
  const stateView = denied ? <ReportDenied reportKey="file-audit.permissions"/> : failed
    ? <StateView state="error" detail={t("file-audit.screen.load_error", { subject: t("file-audit.workspace.snapshot") })} onRetry={() => void query.refetch()}/> : <StateView state="not_collected" detail={t("file-audit.workspace.snapshot_missing")}/>;
  const comparisonDenied = comparisonQuery.data?.access?.allowed === false || comparisonQuery.data?.state === "denied"
    || comparisonQuery.error instanceof ApiResponseError && [401, 403].includes(comparisonQuery.error.status);
  const comparison = !comparisonDenied && comparisonQuery.data?.state !== "error" ? comparisonQuery.data?.detail?.comparison : undefined;
  const unchanged = comparison?.state === "available" && equalObservations(comparison.before, comparison.after);
  const failure = comparisonQuery.isError || comparisonQuery.data?.state === "error";
  const missingObject = t("file-audit.workspace.object_missing", { path, time: stamp(detail?.snapshot.observed_at) });
  const events = new URLSearchParams(params);
  events.delete("employee"); events.delete("operation");
  const eventHref = withDomain(fileAuditHref("permission-changes", events, undefined, { return_to: window.location.pathname + window.location.search }), window.location.search);
  const canChanges = access?.reports?.some(report => report.report_key === "file-audit.permission-changes" && report.allowed) ?? false;
  const unavailable = comparison?.reason && knownReasons.has(comparison.reason)
    ? t(`file-audit.compare.reason.${comparison.reason}` as MessageKey) : t("file-audit.compare.missing");
  const server = hostText(detail?.resource?.source_name, 256);
  const share = hostText(detail?.share.name, 256);
  const root = detail?.share.path;
  const title = denied ? t("file-audit.title") : share || baseName(root ?? path);
  const unc = server && share && root ? "\\\\" + server + "\\" + share + path.slice(root.replace(/\\+$/, "").length) : null;
  const copy = async (kind: "path" | "unc") => {
    try {
      await navigator.clipboard.writeText(kind === "unc" && unc ? unc : path);
      setCopied(kind);
    } catch { setCopied("failed"); }
  };
  const nodes = new Map(objects.flatMap(row => {
    const objectPath = hostText(row.path);
    return objectPath ? [[foldedPath(objectPath), { path: objectPath, directory: row.object_type === "directory" }] as const] : [];
  }));
  const objectTabItems = [
    { key: "permissions", label: t("file-audit.screen.permissions") },
    { key: "changes", label: t("file-audit.workspace.changes") },
    { key: "actions", label: t("file-audit.screen.actions") },
    { key: "audit-state", label: t("file-audit.screen.audit") },
  ];
  const byParent = new Map<string, string[]>();
  for (const key of nodes.keys()) {
    let parent = key.slice(0, Math.max(0, key.lastIndexOf("\\")));
    while (parent && !nodes.get(parent)?.directory) parent = parent.slice(0, Math.max(0, parent.lastIndexOf("\\")));
    const siblings = byParent.get(parent);
    if (siblings) siblings.push(key); else byParent.set(parent, [key]);
  }
  const selectedPath = foldedPath(path);
  const rootKey = foldedPath(root ?? "");
  const rootFiles = (byParent.get(rootKey) ?? []).filter(key => !nodes.get(key)!.directory);
  const groupRootFiles = Boolean(rootKey && rootFiles.length > 10);
  const rootFilesVisible = showRootFiles ?? rootFiles.includes(selectedPath);
  const folderList = (parent = "", onlyFiles = false) => <ul>{byParent.get(parent)?.filter(key =>
    parent !== rootKey || !groupRootFiles || nodes.get(key)!.directory !== onlyFiles).sort((left, right) =>
      Number(nodes.get(right)!.directory) - Number(nodes.get(left)!.directory) || left.localeCompare(right, undefined, { numeric: true })
    ).map(key => {
    const node = nodes.get(key)!;
    const children = byParent.get(key) ?? [];
    const expanded = expandedNodes[key] ?? (key === rootKey || selectedPath.startsWith(key + "\\")
      || children.filter(child => !nodes.get(child)!.directory).length <= 10);
    return <li key={key}>
      {children.length ? <Button icon={expanded ? "chevron-down" : "chevron-right"} variant="ghost"
        aria-label={t(expanded ? "file-audit.screen.collapse_folder" : "file-audit.screen.expand_folder", { path: node.path })}
        aria-expanded={expanded} onClick={() => setExpandedNodes(current => ({ ...current, [key]: !expanded }))}/> : null}
      <Button variant="ghost" aria-current={key === selectedPath ? "page" : undefined} title={node.path}
        onClick={() => selectObject(node.path)}>{baseName(node.path)}</Button>
      {children.length && expanded ? folderList(key) : null}
    </li>;
  })}{parent === rootKey && groupRootFiles && !onlyFiles ? <li>
    <Button icon={rootFilesVisible ? "chevron-down" : "chevron-right"} variant="ghost" aria-expanded={rootFilesVisible}
      onClick={() => setShowRootFiles(!rootFilesVisible)}>{t("file-audit.workspace.files", { count: rootFiles.length })}</Button>
    {rootFilesVisible ? folderList(rootKey, true) : null}
  </li> : null}</ul>;
  return <div className="sli-file-audit sli-file-audit--object">
    <Tabs items={objectTabItems} active={active} onChange={tab => changeTab(tab as ObjectTab)}>
    <ReportLayout title={title.slice(0, 256)} subtitle={denied ? undefined : <span className="sli-file-audit__path">
      {hostText(path)}</span>}
      state={state} stateView={stateView} controls={{ showBreadcrumbs: true }} tabbed
      tabs={detail ? <TabList label={t("file-audit.workspace.object_tabs")} variant="underline"/> : undefined}
      crumbs={[{ label: t("file-audit.title"), href: backHref }, ...(server ? [{ label: server }] : [])]}
      meta={detail ? <>{detail.snapshot.observed_at ? <span>{t("file-audit.workspace.snapshot")} · {stamp(detail.snapshot.observed_at)}</span> : null}
        {object?.owner_sid ? <span>{t("file-audit.workspace.owner")} · {hostText(object.owner_name ?? object.owner_sid, 256)}</span> : null}</> : null}
      actions={<><a className="sli-ds-button" href={backHref} onClick={onBack ? event => { event.preventDefault(); onBack(); } : undefined}>{t("file-audit.workspace.back")}</a>
        {!denied && detail && active !== "changes" ? <Button onClick={() => changeTab("changes", true)}>{t("file-audit.compare.title")}</Button> : null}
        {!denied && object && navigator.clipboard ? <Button onClick={() => void copy("path")}>{t(copied === "path" ? "file-audit.workspace.copied" : "file-audit.workspace.copy_path")}</Button> : null}
        {!denied && unc && navigator.clipboard ? <Button onClick={() => void copy("unc")}>{t(copied === "unc" ? "file-audit.workspace.copied" : "file-audit.overview.copy_unc")}</Button> : null}</>}>
      {copied === "failed" ? <p role="alert">{t("file-audit.workspace.copy_error")}</p> : null}
      {detail && active === "permissions" ? <div className="sli-file-audit__object-grid">
        {nodes.size ? <nav className="sli-file-audit__object-tree" aria-label={t("file-audit.workspace.retained_objects")}>
          {folderList()}
        </nav> : null}
        <div className="sli-file-audit__acl-content" key={`${snapshotId}:${path}`}>
          <FileAuditAclTable acl={detail.share.dacl} title={t("file-audit.acl.smb")} initialPageSize={pageSize} shareLevel/>
          {object ? <FileAuditAclTable acl={object.dacl} title={t("file-audit.acl.ntfs")} initialPageSize={pageSize}/>
            : <p className="sli-file-audit__local-state">{missingObject}</p>}
        </div>
      </div> : null}
      {detail && active === "audit-state" ? object
        ? <FileAuditAclTable acl={object.sacl} title={t("file-audit.acl.sacl")} initialPageSize={pageSize} auditLevel/>
        : <p role="status">{missingObject}</p> : null}
      {detail && active === "actions" ? <FileAuditObjectActivity key={path} tab="actions" params={paramsKey} session={session} pageSize={pageSize}/> : null}
      {detail && active === "changes" ? <div className="sli-file-audit__segments" role="group" aria-label={t("file-audit.workspace.changes")}>
        <Button aria-pressed={!comparing} onClick={() => changeTab("changes")}>{t("file-audit.compare.events")}</Button>
        <Button aria-pressed={comparing} onClick={() => changeTab("changes", true)}>{t("file-audit.compare.title")}</Button>
      </div> : null}
      {detail && active === "changes" && !comparing ? <FileAuditObjectActivity key={path} tab="permission-changes" params={paramsKey} session={session} pageSize={pageSize}/> : null}
      {detail && active === "changes" && comparing ? unchanged ? <p role="status">{t("file-audit.compare.no_differences")}</p> : <>
        <FilterBar layout="inline" applyInline compact primaryKeys={["before", "after"]}
          fields={[
            { key: "before", kind: "select", label: t("file-audit.compare.before"), options: options.map(row =>
              ({ value: idOf(row), label: stamp(row.observed_at) })) },
            { key: "after", kind: "select", label: t("file-audit.compare.after"), options: [
              { value: observedSnapshot, label: stamp(detail.snapshot.observed_at) },
              ...selections.filter(row => idOf(row) !== observedSnapshot && scanKey(row) !== detail.snapshot.scan_id)
                .map(row => ({ value: idOf(row), label: stamp(row.observed_at) })),
            ] },
          ]}
          values={{ before: beforeId, after: observedSnapshot }}
          onApply={next => {
            if (typeof next.after === "string" && next.after !== observedSnapshot) {
              setSnapshotId(next.after); setCompareId(""); updateAddress({ snapshot_id: next.after, compare_snapshot_id: null });
            } else {
              const before = typeof next.before === "string" ? next.before : "";
              setCompareId(before); updateAddress({ compare_snapshot_id: before });
            }
          }}/>
        {comparisonDenied ? <ReportDenied reportKey="file-audit.permissions"/>
          : failure ? <StateView state="error" message={t("file-audit.screen.load_error", { subject: t("file-audit.compare.title") })}
            onRetry={() => void comparisonQuery.refetch()}/>
          : comparisonQuery.isFetching ? <StateView state="loading"/>
          : comparison?.state === "available" ? <FileAuditComparison key={observedSnapshot + ":" + beforeId + ":" + path}
            comparison={comparison} pageSize={pageSize} eventsHref={canChanges ? eventHref : undefined}/>
          : <p role="status">{unavailable}</p>}
      </> : null}
    </ReportLayout>
    </Tabs>
  </div>;
}
