import { currentSmtpFailure } from "./channel-test";
import { Fragment, useCallback, useEffect, useLayoutEffect, useRef, useState, useSyncExternalStore, type ReactNode } from "react";
import { useMutation, useQueries, useQuery, useQueryClient, type QueryClient } from "@tanstack/react-query";
import { api, ApiResponseError } from "../../api/client";
import { Button, DataTable, DetailDrawer, FactList, LoadingRegion, PageHeader, TableSkeleton, useOverlays, type TableColumn } from "../../design-system";
import { t } from "../../i18n";
import { resolveMessage } from "../../i18n/messages";
import { EMPTY_VALUE, formatNumber } from "../../shared/format";
import { formatDate, formatDateTime } from "../../shared/date-time";
import { useEffectiveAccess, useTimeZone } from "../App";
import { downloadOperationsExport } from "../operations-actions";
import { overdueSnapshots, statusAdDcImportIssue, statusAdPublicationIssues, statusAuditChecks, statusPasswordRules, statusServices, statusSourceHosts, statusSources } from "./status-view";
import { auditEnableFlags } from "./agent-audit-plan";
import { RestoreAgentAction } from "./agent-restore-action";
import { agentCounts } from "./agent-state";
import { securityEventAgeFacts, securityEventStatus } from "./agent-event-age-view";
import "./status.css";
import { daysLabel } from "./disk-forecast";
import { formatByteSize } from "../../shared/byte-size";
import { diagnosticsQuery, installedReleaseVersion } from "../installed-release";

const updateRoute = "/api/v1/operations/system-update";
const updateSteps = ["download", "signature", "backup", "stop", "install", "database", "start", "verify"] as const;
type UpdateStep = typeof updateSteps[number];
type Attempt = {
  when: string; who: string | null; previous: string; target: string; step: UpdateStep;
  result: "success" | "rollback" | "failed"; duration: number;
};
type UpdateStatus = {
  installed: string | null; available: string | null; candidate: string | null; checked: string | null;
  checking: boolean; checkError: string | null; pending: boolean; running: boolean;
  notes: string[] | null; requested: string | null; steps: Partial<Record<UpdateStep, string>> | null;
  step: UpdateStep | null; result: Attempt["result"] | null; duration: number | null; reason: string | null;
  log: Array<{ event: UpdateStep | "recovering" | Attempt["result"]; at: string }> | null;
  history: Attempt[] | null;
};

function duration(seconds: number) {
  return t("systemUpdate.duration", { minutes: Math.floor(seconds / 60), seconds: String(seconds % 60).padStart(2, "0") });
}

function ReleaseNotes({ notes }: { notes: string[] }) {
  const [all, setAll] = useState(false);
  return <div>
    <h3>{t("systemUpdate.news", { count: notes.length })}</h3>
    <ul>{notes.slice(0, all ? notes.length : 10).map((line, index) => <li key={index}>{line}</li>)}</ul>
    {!all && notes.length > 10 && <Button onClick={() => setAll(true)}>{t("systemUpdate.more", { count: notes.length - 10 })}</Button>}
  </div>;
}

function UpdateHistory({ rows }: { rows: Attempt[] }) {
  const { timeZone } = useTimeZone();
  if (!rows.length) return null;
  const columns: TableColumn<Attempt>[] = [
    { key: "when", label: t("systemUpdate.when"), render: row => formatDateTime(row.when, timeZone) },
    { key: "who", label: t("systemUpdate.who"), render: row => row.who ?? t("systemUpdate.console") },
    { key: "versions", label: t("systemUpdate.versions"), wrap: true, render: row => `${row.previous} → ${row.target}` },
    { key: "result", label: t("systemUpdate.result"), wrap: true, render: row =>
      t(`systemUpdate.${row.result}`, { step: t(`systemUpdate.${row.step}`) }) },
    { key: "duration", label: t("systemUpdate.elapsed"), render: row => duration(row.duration) },
  ];
  return <details className="sli-ds-home-section">
    <summary className="sli-ds-section-title" id="update-history">{t("systemUpdate.history", { count: rows.length })}</summary>
    <DataTable labelledBy="update-history" columns={columns} rows={rows} rowKey={row => row.when} showFooter={false}/>
  </details>;
}

function updateReason(state: UpdateStatus) {
  switch (state.reason) {
    case "migration": case "readiness": case "checkpoint":
    case "busy": case "changed": case "missing": case "repository": case "space": case "metadata": case "transaction":
      return t(`systemUpdate.${state.reason}`);
    case "signature": return t("systemUpdate.signatureError");
    default: return t(state.step === "backup" ? "systemUpdate.backupError" : "systemUpdate.command");
  }
}

function SystemUpdate({ versionLine, installedAt }: { versionLine: ReactNode; installedAt?: string | null }) {
  const { openModal, closeModal } = useOverlays();
  const { timeZone } = useTimeZone();
  const client = useQueryClient();
  const status = useQuery({
    queryKey: ["system-update"],
    queryFn: async ({ signal }): Promise<UpdateStatus> => {
      const response = await fetch(updateRoute, { signal, cache: "no-store", credentials: "same-origin" });
      if (!response.ok) throw new Error("update_status_unavailable");
      return response.json();
    },
    retry: false,
    refetchInterval: query => {
      const data = query.state.data;
      return data?.pending || data?.running || data?.checking || query.state.error ? 1500 : 30_000;
    },
  });
  const submit = useMutation({
    mutationFn: async (expected: string | null) => {
      const response = await fetch(updateRoute, { method: "POST", credentials: "same-origin",
        headers: { "Content-Type": "application/json" }, body: JSON.stringify({ expected }) });
      if (!response.ok) throw new Error("update_request_failed");
    },
    onSettled: () => status.refetch(),
  });
  const state = status.data;
  const installed = state?.installed;
  useEffect(() => {
    if (installed) void client.invalidateQueries({ queryKey: diagnosticsQuery.queryKey });
  }, [installed, client]);
  const candidate = state?.candidate;
  const notes = state?.notes ?? [];
  function confirm() {
    if (!candidate || !installed || !state?.available) return;
    openModal({
      title: t("systemUpdate.confirm", { version: state.available }),
      body: <>
        <strong>{installed} → {state.available}</strong>
        {notes.length > 0 && <ReleaseNotes notes={notes}/>}
        <ul><li>{t("systemUpdate.backupFact")}</li><li>{t("systemUpdate.downtime")}</li>
          <li>{t("systemUpdate.restore", { version: installed })}</li></ul>
      </>,
      footer: <><Button type="submit" variant="primary">{t("systemUpdate.apply")}</Button>
        <Button onClick={closeModal}>{t("agents.cancel")}</Button></>,
      onSubmit: event => { event.preventDefault(); closeModal(); submit.mutate(candidate); },
    });
  }
  const failed = state?.result === "failed" || state?.result === "rollback";
  const busy = submit.isPending || state?.pending || state?.checking;
  const clock = (step: UpdateStep) => formatDateTime(state?.steps?.[step], timeZone, { timeOnly: true, seconds: true });
  const failure = failed && state?.step ? t("systemUpdate.failure", {
    step: t(`systemUpdate.${state.step}`), reason: updateReason(state),
  }) + (state.result === "rollback" ? " " + t("systemUpdate.restored", { version: state.history?.[0]?.previous ?? installed ?? "" }) : "") : "";
  function showLog() {
    const entries = state?.log?.map(({ event, at }) => {
      const description = event === "rollback" || event === "failed" ? failure : t(`systemUpdate.${event}`);
      return `${formatDateTime(at, timeZone, { seconds: true, withYear: false })}  ${description}`;
    });
    openModal({ title: t("systemUpdate.log"), body: <pre style={{ whiteSpace: "pre-wrap" }}>{entries?.join("\n") || failure}</pre>,
      footer: <Button onClick={closeModal}>{t("drawer.close")}</Button> });
  }
  return <section className="sli-ds-home-section">
    {state?.running ? <>
      <strong>{t("systemUpdate.running", { version: state.requested ?? "" })}</strong>
      <ol style={{ listStyle: "none", margin: 0, padding: 0 }}>
        {updateSteps.map(step => <li key={step} aria-current={step === state.step ? "step" : undefined}
          style={{ display: "grid", gridTemplateColumns: "var(--sli-space-5) 1fr auto", alignItems: "center",
            paddingBlock: "var(--sli-space-1)", borderBottom: "1px solid var(--sli-row-separator)", maxWidth: "var(--sli-field-max-width)" }}>
          {step === state.step ? <span className="sli-ds-spinner"/> : <span>{state.steps?.[step] ? "✓" : ""}</span>}
          <span>{t(`systemUpdate.${step}`)}</span><time>{clock(step)}</time>
        </li>)}
      </ol>
      {status.isError && <span role="status">{t("systemUpdate.reconnect")}</span>}
    </> : <>
      <div className="sli-ds-header__row">
        <span>{installed ? t(installedAt ? "systemStatus.version" : "systemStatus.versionOnly", {
          version: installed, date: formatDateTime(installedAt, timeZone, { withYear: false }),
        }) : versionLine}</span>
        {state?.available && <strong>· {t("systemUpdate.available", { version: state.available })}</strong>}
        {state?.checked && <span>· {t("systemUpdate.checked", { date: formatDateTime(state.checked, timeZone, { withYear: false }) })}</span>}
        <div className="sli-ds-header__actions">
          {candidate && notes.length > 0 && <Button variant="ghost" onClick={confirm}>{t("systemUpdate.news", { count: notes.length })}</Button>}
          {candidate ? <Button variant="primary" disabled={busy || status.isError} onClick={confirm}>{t("systemUpdate.apply")}</Button>
            : state && !status.isError && <Button disabled={busy} onClick={() => submit.mutate(null)}>
              {t(busy ? "systemUpdate.checking" : "systemUpdate.check")}</Button>}
        </div>
      </div>
      {status.isError && <div role="status">{t("systemUpdate.unavailable")} <Button onClick={() => void status.refetch()}>{t("systemStatus.retry")}</Button></div>}
      {submit.isError && <span role="alert">{t("systemUpdate.refused")}</span>}
      {state?.checkError && <span role="alert">{state.checkError === "busy" || state.checkError === "changed"
        ? t("systemUpdate.refused") : t("systemUpdate.checkError")}</span>}
      {state?.result === "success" && state.duration != null && <strong role="status">
        {t("systemUpdate.done", { version: state.requested ?? "", duration: duration(state.duration) })}</strong>}
      {failure && <div className="sli-ds-header__row"><span role="alert">{failure}</span>
        <Button onClick={showLog}>{t("systemUpdate.log")}</Button></div>}
    </>}
    <UpdateHistory rows={state?.history ?? []}/>
  </section>;
}

const adSections = {
  users_v2: "systemStatus.adSection.users", computers_v6: "systemStatus.adSection.computers",
  directory: "systemStatus.adSection.directory", group_graph: "systemStatus.adSection.groups",
  exact_last_logon: "systemStatus.adSection.lastLogon", password_expiry: "systemStatus.adSection.expiry",
  manager_resolution: "systemStatus.adSection.manager", ad: "systemStatus.adSection.ad",
  dns: "systemStatus.adSection.dns", site: "systemStatus.adSection.site",
} as const;

function weeklyFailureCause(step: string, reason: string) {
  if (reason === "binding_file_unavailable") return t("systemStatus.weekly.botFile");
  if (reason === "telegram_unavailable") return t("systemStatus.weekly.telegram");
  if (reason === "connection_failed") return t("systemStatus.weekly.database");
  if (reason === "invalid_configuration" && (step === "schedule" || step === "delivery"))
    return t("systemStatus.weekly.settings");
  return t("systemStatus.weekly.failed");
}

type StatusRow = {
  id: string;
  name: string;
  nameDetails?: ReactNode;
  state: ReactNode;
  stateDetails?: ReactNode;
  checked?: string;
  facts?: Array<{ label: string; value: ReactNode }>;
  action?: ReactNode;
};

function StatusArea({ id, title, rows, pending, retry, empty, nameLabel, timeLabel, showDetails, inlinePanel }: {
  id: string; title: string; rows: StatusRow[]; pending?: boolean; retry?: () => unknown;
  empty?: string; nameLabel?: string; timeLabel?: string; showDetails?: boolean;
  inlinePanel?: (id: string) => ReactNode;
}) {
  const [selectedId, setSelectedId] = useState<string>();
  const selected = rows.find((row) => row.id === selectedId);
  useEffect(() => {
    if (selectedId && (!selected || retry)) setSelectedId(undefined);
  }, [selectedId, selected, retry]);
  const panelId = id + "-panel";
  function activate(row: StatusRow) {
    setSelectedId(inlinePanel && selectedId === row.id ? undefined : row.id);
    if (inlinePanel) document.getElementById(id + "-" + row.id)?.focus();
  }
  useEffect(() => {
    if (!inlinePanel || !selectedId) return;
    function close(event: KeyboardEvent) {
      if (event.key !== "Escape") return;
      document.getElementById(id + "-" + selectedId)?.focus();
      setSelectedId(undefined);
    }
    document.addEventListener("keydown", close);
    return () => document.removeEventListener("keydown", close);
  }, [id, inlinePanel, selectedId]);
  const checkedLabel = timeLabel ?? t("systemStatus.lastCheck");
  const missingCheck = EMPTY_VALUE;
  const columns: TableColumn<StatusRow>[] = [
    { key: "name", label: nameLabel ?? t("systemStatus.component"), wrap: true,
      render: (row) => row.nameDetails ? <><span>{row.name}</span>{row.nameDetails}</> : row.name },
    { key: "state", label: t("systemStatus.state"), wrap: true,
      render: (row) => row.stateDetails ? <>
        <span>{row.state}</span>
        {row.stateDetails}
      </> : row.state },
    { key: "checked", label: checkedLabel, render: (row) => row.checked || missingCheck },
  ];
  if (inlinePanel) columns.push({
    key: "action", label: t("systemStatus.action"), align: "end",
    render: row => <Button id={id + "-" + row.id} aria-expanded={selectedId === row.id} aria-controls={panelId}
      onClick={event => { event.stopPropagation(); activate(row); }}>{t("systemStatus.audit.toggle")}</Button>,
  });
  else if (showDetails) columns.push({
    key: "details", label: t("systemStatus.details"),
    renderHeader: () => <span className="sli-ds-sr-only">{t("systemStatus.details")}</span>,
    align: "end",
    render: (row) => <Button variant="ghost" aria-haspopup="dialog" aria-label={t("systemStatus.detailsFor", { name: row.name })}
      onClick={(event) => { event.stopPropagation(); setSelectedId(row.id); }}>{t("systemStatus.details")}</Button>,
  });
  else if (rows.some((row) => Boolean(row.action))) columns.push({
    key: "action", label: t("systemStatus.action"), align: "end",
    render: (row) => row.action ? <span onClick={(event) => event.stopPropagation()}>{row.action}</span> : EMPTY_VALUE,
  });
  return <section className="sli-ds-home-section" aria-labelledby={id}>
    <h2 id={id} className="sli-ds-section-title">{title}</h2>
    {pending ? <LoadingRegion><TableSkeleton columns={columns.length}/></LoadingRegion>
      : retry ? <p role="status">{t("systemStatus.failed", { table: title })} <Button onClick={() => void retry()}>{t("systemStatus.retry")}</Button></p>
      : rows.length ? <DataTable wrapCells columns={columns} rows={rows} rowKey={(row) => row.id} labelledBy={id} showFooter={false}
        onRowClick={activate} selectedKey={selectedId}/>
      : empty ? <p>{empty}</p> : null}
    {inlinePanel ? <div id={panelId} hidden={!selected}>{selected && inlinePanel(selected.id)}</div>
      : selected && !retry ? <DetailDrawer open title={selected.name} onClose={() => setSelectedId(undefined)} footer={selected.action}>
      <FactList facts={[
        { label: t("systemStatus.state"), value: selected.state },
        { label: checkedLabel, value: selected.checked || missingCheck },
        ...(selected.facts ?? []),
      ]}/>
    </DetailDrawer> : null}
  </section>;
}

type AuditCheck = ReturnType<typeof statusAuditChecks>[number];
type AuditSetting = AuditCheck["agent"][number];

export function AuditChecks({ checks, checked, canManage }: { checks: AuditCheck[]; checked?: string; canManage: boolean }) {
  if (!checks.length) return null;
  return <StatusArea id="status-audit-checks" title={t("systemStatus.auditChecks")} nameLabel={t("systemStatus.computer")}
    rows={checks.map(check => ({ ...check, checked }))}
    inlinePanel={id => <AuditPanel check={checks.find(check => check.id === id)!} canManage={canManage}/>}/>;
}

function AuditPanel({ check, canManage }: { check: AuditCheck; canManage: boolean }) {
  const { policy, agent, other, detections } = check;
  const numbered = policy.length > 0 && agent.length > 0;
  const policies = [...new Set(policy.flatMap(row => row.policyName ? [row.policyName] : []))];
  const flags = auditEnableFlags(agent.map(row => row.key));
  const setting: TableColumn<AuditSetting> = { key: "setting", label: t("systemStatus.audit.setting"), wrap: true, value: row => row.name };
  const affected: TableColumn<AuditSetting> = { key: "detections", label: t("systemStatus.audit.detections"), wrap: true,
    render: row => row.detections.join("; ") || EMPTY_VALUE };
  return <aside aria-label={check.name}>
    <strong>{check.name}</strong>
    {detections.length > 0 && <>
      <h3>{t("systemStatus.audit.list", { count: detections.length })}</h3>
      <ul>{detections.map((name, index) => <li key={index}>{name}</li>)}</ul>
    </>}
    {policy.length > 0 && <>
      <h3 id="audit-policy">{numbered && "1. "}{t("systemStatus.audit.gpo")}</h3>
      <small>{policies.map(name => t("systemStatus.audit.policyName", { name }) + " ")}{t("systemStatus.audit.path")}</small>
      <DataTable compact density="compact" labelledBy="audit-policy" rows={policy} rowKey={row => row.key} showFooter={false} wrapCells
        columns={[setting, { key: "mask", label: t("reports.gpo.audit.mode"), wrap: true, render: row =>
          row.success ? t(row.failure ? "reports.gpo.audit.both" : "reports.gpo.audit.success")
            : row.failure ? t("reports.gpo.audit.failure") : EMPTY_VALUE }, affected]}/>
      <pre><code>{"gpupdate /force\nauditpol /get /category:*"}</code></pre>
    </>}
    {agent.length > 0 && <>
      <h3 id="audit-agent">{numbered && "2. "}{t("systemStatus.audit.sli")}</h3>
      <DataTable compact density="compact" labelledBy="audit-agent" rows={agent} rowKey={row => row.key} showFooter={false} wrapCells columns={[setting, affected]}/>
      {canManage && <div className="sli-ds-form__actions">
        {flags.length > 0 && <a className="sli-ds-button" data-variant="primary" href={check.href + "&enable=" + flags.map(encodeURIComponent).join(",")}>
          {t("systemStatus.audit.enable", { name: check.name })}</a>}
        <a className="sli-ds-button" href={check.href}>{t("systemStatus.auditOpen")}</a>
      </div>}
    </>}
    {other.length > 0 && <>
      <h3 id="audit-other">{t("systemStatus.audit.other")}</h3>
      <DataTable compact density="compact" labelledBy="audit-other" rows={other} rowKey={row => row.key} showFooter={false} wrapCells
        columns={[setting, { key: "cause", label: t("systemStatus.state"), wrap: true, value: row => row.cause }, affected]}/>
    </>}
  </aside>;
}

function agentLink(href: string) {
  return <a className="sli-ds-button" href={href}>{t("systemStatus.openAgent")}</a>;
}

function checkedAt(time: string | undefined | null, timeZone: string, options: { withYear?: boolean } = { withYear: false }) {
  const formatted = formatDateTime(time, timeZone, options);
  return formatted === EMPTY_VALUE ? undefined : formatted;
}

function AcceptFileAudit({ agentId, name, revision, status }: {
  agentId: string; name: string; revision: number; status: Awaited<ReturnType<typeof api.fileAuditStatus>>;
}) {
  const client = useQueryClient();
  const { openModal, closeModal } = useOverlays();
  const accept = useMutation({
    mutationFn: (body: Record<string, unknown>) => api.agentAction("file-audit", body),
    onSettled: () => {
      void client.invalidateQueries({ queryKey: ["setup-status"] });
      void client.invalidateQueries({ queryKey: ["file-audit-status", agentId] });
    },
  });
  const label = t("file-audit.resources.acceptCurrent");
  return <>
    <Button disabled={accept.isPending || accept.isSuccess} onClick={() => openModal({
      title: label,
      body: <><p>{t("file-audit.resources.confirmCurrent", { server: name })}</p>
        <ul>{Object.entries(status.folders).map(([scope, path]) => <li key={scope}>{path}</li>)}</ul></>,
      footer: <><Button onClick={closeModal}>{t("agents.cancel")}</Button>
        <Button type="submit" variant="primary">{label}</Button></>,
      onSubmit: event => {
        event.preventDefault();
        closeModal();
        accept.mutate({ agent_id: agentId, expected_revision: revision,
          action: "accept_current", command_id: status.command.command_id, confirm: true });
      },
    })}>{label}</Button>
    {accept.isError ? <span role="alert">{t("file-audit.resources.commandFailed", {
      server: name, reason: t("file-audit.screen.audit_failed"),
    })}</span> : null}
  </>;
}

// The shell keeps its client and access decision across navigation. Keep only the
// current decision's denial flags per client. Payloads still leave with the page.
type StatusDecision = { key: string; setup?: true; age?: true };
const statusDecisions = new WeakMap<QueryClient, StatusDecision>();

async function statusResource<T>(client: QueryClient, key: string, resource: "setup" | "age",
  queryKey: readonly unknown[], read: () => Promise<T>):
  Promise<{ denied: true; value?: never } | { denied: false; value: T }> {
  let decision = statusDecisions.get(client);
  if (decision?.key !== key) {
    decision = { key };
    statusDecisions.set(client, decision);
  }
  if (decision.setup || decision[resource]) return { denied: true };
  try {
    const value = await read();
    // A superseded request can finish after the denial or a change of subject.
    if (decision.setup || decision[resource] || statusDecisions.get(client) !== decision) return { denied: true };
    return { denied: false, value };
  } catch (error) {
    if (!(error instanceof ApiResponseError && error.status === 403)) throw error;
    decision[resource] = true;
    // A superseded fetch no longer notifies the observer. Replace only this page's
    // matching cached result, even if its replacement request is still in flight.
    if (statusDecisions.get(client) === decision) {
      client.setQueriesData({ queryKey, exact: true }, { denied: true });
    }
    return { denied: true };
  }
}

/** Each area keeps its health result independent of the other requests. */
export function SystemStatusPage() {
  const access = useEffectiveAccess();
  const canViewOperations = Boolean(access?.platform_owner || access?.capabilities.includes("operations.view"));
  const canViewAgents = Boolean(access?.platform_owner || access?.capabilities.includes("access.manage"));
  const { timeZone } = useTimeZone();
  const [exportError, setExportError] = useState(false);
  const [exporting, setExporting] = useState(false);
  const options = { retry: false, refetchInterval: 30_000 } as const;
  const grant = ["system-status", access?.subject?.type, access?.subject?.id, access?.evaluated_at_utc] as const;
  const client = useQueryClient();
  const decisionKey = JSON.stringify(grant);
  // Query observers batch view updates. A denial must revoke access synchronously,
  // including when the request producing it has already lost its observer.
  const subscribe = useCallback((notify: () => void) => client.getQueryCache().subscribe(notify), [client]);
  const denied = useSyncExternalStore(subscribe, () => {
    const current = statusDecisions.get(client);
    if (current?.key !== decisionKey) return;
    return current.setup ? "setup" : current.age ? "age" : undefined;
  });
  const setup = useQuery({
    queryKey: ["setup-status", ...grant],
    queryFn: ({ queryKey }) => statusResource(client, decisionKey, "setup", queryKey, api.setupStatus),
    enabled: query => canViewAgents && denied !== "setup" && !query.state.data?.denied,
    ...options, staleTime: 5_000, gcTime: 0,
  });
  const setupDenied = denied === "setup" || setup.data?.denied === true;
  // A disabled query can still hold another session's data or finish an earlier request.
  const setupData = canViewAgents && !setupDenied && !setup.isError ? setup.data?.value : undefined;
  const canExport = canViewOperations && !!setupData;
  const activeExport = useRef<symbol | null>(null);
  useLayoutEffect(() => {
    if (!canExport) {
      setExporting(false);
      setExportError(false);
    }
    return () => { activeExport.current = null; };
  }, [canExport]);
  const operations = useQuery({ queryKey: ["operations-workers"], queryFn: api.operationsWorkers, ...options, enabled: canViewOperations });
  const storage = useQuery({ queryKey: ["operations-storage"], queryFn: api.storageOverview, ...options, enabled: canViewOperations });
  const diagnostics = useQuery({ ...diagnosticsQuery, ...options });
  const securityLogFull = useQuery({ queryKey: ["operations-security-log-full"], queryFn: api.securityLogFull, ...options, enabled: canViewOperations });
  const notifications = useQuery({ queryKey: ["system-status-notifications"], queryFn: () => api.notificationWorkspace(new URLSearchParams()), ...options });
  const smtp = useQuery({ queryKey: ["smtp-setup"], queryFn: api.smtpSetupStatus, ...options,
    enabled: !!notifications.data?.can_configure && notifications.data.channels.some((channel) => channel.kind === "smtp" && channel.enabled) });
  const telegram = useQuery({ queryKey: ["telegram-setup-status"], queryFn: () => api.telegramSetup("status"), ...options,
    enabled: !!notifications.data?.can_configure && notifications.data.channels.some((channel) => channel.kind === "telegram" && channel.enabled) });
  const collection = setupData?.agent_collection;
  const unnamed = canViewAgents ? collection?.items.filter((agent) => !agent.name.trim()
    && (agent.data_gaps?.length || agent.file_audit_sequence_gap || agent.file_audit_blocked || agent.file_rules_blocked_since || agent.file_audit_recovery || agent.dc_dropped_packets)) ?? [] : [];
  const identities = useQueries({ queries: unnamed.map(({ id }) => ({
    queryKey: ["system-status-gap-agent", id], queryFn: () => api.agents(id), retry: false, staleTime: 60_000,
  })) });
  const names = new Map(unnamed.map(({ id, host_id }, index) => {
    const item = identities[index].data?.items.find((candidate) => candidate.id === id);
    const name = [item?.host_name, item?.hostname].map((value) => value?.trim()).find((value) => value && value !== id && value !== host_id);
    return [id, name];
  }));
  const health = collection && { ...collection, items: collection.items.map((agent) =>
    ({ ...agent, name: agent.name.trim() || names.get(agent.id) || "" })) };
  const blocked = canViewAgents && (access?.platform_owner || access?.subject?.coarse_role === "admin")
    ? health?.items.filter(agent => agent.file_audit_blocked) ?? [] : [];
  const auditStatuses = useQueries({ queries: blocked.map(agent => ({
    queryKey: ["file-audit-status", agent.id, agent.policy_revision, access?.subject?.id, access?.evaluated_at_utc],
    queryFn: () => api.fileAuditStatus(agent.id), ...options,
  })) });
  const domains = setupData?.domains ?? [];
  const adIssues: StatusRow[] = (setupData?.ad_snapshot_issues ?? []).map((issue) => {
    const sections = issue.sections.filter((section) => Object.hasOwn(adSections, section))
      .map((section) => t(adSections[section as keyof typeof adSections]));
    return { id: `ad:${issue.domain}`, name: issue.domain, checked: checkedAt(issue.observed_at_utc, timeZone),
      state: t("systemStatus.adIncomplete", { sections: sections.join(", ") || t("systemStatus.collect.ad") }) };
  });
  const lastCheck = checkedAt(health?.checked_at_utc, timeZone);
  const lastCheckFull = checkedAt(health?.checked_at_utc, timeZone, { withYear: true });
  const sources = statusSources(health, domains, timeZone);
  const hosts = statusSourceHosts(health, domains, sources, timeZone);
  const showEventAge = !!health && health.state !== "unavailable" && hosts.some(host => host.eventAgeAgent);
  const eventAge = useQuery({
    queryKey: ["agent-event-age", ...grant, setupDenied],
    queryFn: ({ signal, queryKey }) => statusResource(client, decisionKey, "age", queryKey, () => api.agentEventAge(undefined, signal)),
    enabled: query => showEventAge && denied !== "age" && !query.state.data?.denied,
    ...options, gcTime: 0,
  });
  const snapshot = showEventAge && !eventAge.isError && eventAge.data?.value?.state !== "unavailable"
    ? eventAge.data?.value : undefined;
  const securityByHost = hosts.map(host => {
    if (denied === "age" || eventAge.data?.denied || health?.state === "unavailable") return;
    if (host.ambiguousEventAge) return { age: undefined,
      line: [t("systemStatus.eventAge.on", { name: host.name }), t("systemStatus.eventAge.unconfirmed")] };
    if (showEventAge && !eventAge.isPending && host.eventAgeAgent)
      return securityEventStatus(host.eventAgeAgent, snapshot, health?.checked_at_utc, timeZone);
  });
  const delayedInput = securityByHost.some(status => status?.age?.state === "delayed");
  const hostNameCounts = new Map<string, number>();
  for (const host of hosts) hostNameCounts.set(host.name.toLowerCase(), (hostNameCounts.get(host.name.toLowerCase()) ?? 0) + 1);
  const auditChecks = statusAuditChecks(health, domains);
  const agentIssues: StatusRow[] = (health?.items ?? []).flatMap((agent) => {
    const name = agent.name || t("agents.enrollmentReason.unknownComputer");
    const href = `/app/agents?agent_id=${encodeURIComponent(agent.id)}`;
    const gap = agent.file_audit_sequence_gap;
    const recovered = agent.file_audit_recovery;
    const status = auditStatuses[blocked.indexOf(agent)]?.data;
    const conflict = status && Object.values(status.scopes).find(scope => scope.state === "blocked"
      && ["policy_blocked", "restore_conflict"].includes(scope.reason_code));
    return [
      ...(recovered ? [{ id: `${agent.id}:file-audit-recovered`, name,
        nameDetails: <> · {t("systemStatus.fileAudit")} · {recovered.object_id}</>,
        checked: formatDateTime(recovered.observed_at_utc, timeZone, { seconds: true }),
        state: t("agents.auditManagement.restored") }] : []),
      ...(status?.can_accept_current && conflict ? [{ id: `${agent.id}:file-audit-conflict`, name,
        nameDetails: <> · {t("systemStatus.fileAudit")}</>,
        checked: checkedAt(status.reported_at, timeZone),
        state: t(conflict.reason_code === "restore_conflict" ? "file-audit.resources.restoreConflict" : "file-audit.resources.policyBlocked"),
        action: <AcceptFileAudit key={status.command.command_id} agentId={agent.id} name={name} revision={agent.policy_revision} status={status}/> }] : []),
      ...(agent.dc_dropped_packets && agent.dc_dropped_packets > 0 ? [{ id: `${agent.id}:dc-dropped`, name, checked: lastCheck,
        state: t("systemStatus.dcDroppedPackets", { count: agent.dc_dropped_packets }), action: canViewAgents ? agentLink(href) : null }] : []),
      ...(gap ? [{ id: `${agent.id}:file-audit-gap`, name, nameDetails: <> · <span>{t("systemStatus.fileAudit")}</span></>, checked: lastCheck,
        state: t("systemStatus.skippedPackets", { from: gap.from_sequence, to: gap.to_sequence,
          time: formatDateTime(gap.accepted_at, timeZone, { seconds: true }) }), action: canViewAgents ? agentLink(href) : null }] : []),
      ...(agent.file_rules_blocked_since ? [{ id: `${agent.id}:file-rules`, name,
        checked: formatDateTime(agent.file_rules_blocked_since, timeZone, { seconds: true }),
        state: t("systemStatus.fileRulesBlocked"), action: canViewAgents ? agentLink(href) : null }] : []),
      ...(agent.password_domain_required ? [{ id: `${agent.id}:password-domain`, name, checked: lastCheck,
        state: t("systemStatus.passwordDomainRequired", { name }),
        action: canViewAgents ? <a className="sli-ds-button" href={`${href}&configure=password-domain`}>{t("systemStatus.setPasswordDomain")}</a> : null }] : []),
      ...(agent.duplicate_agents && agent.duplicate_agents > 1 ? [{ id: `${agent.id}:duplicate`, name, checked: lastCheck,
        state: t("agents.twoAgents", { name }), facts: [{ label: t("systemStatus.action"), value: t("agents.removeExtra") }], action: canViewAgents ? agentLink(href) : null }] : []),
      ...(agent.identity_conflict ? [{ id: `${agent.id}:identity`, name, checked: lastCheck,
        state: t("agents.identityConflict"), facts: [{ label: t("systemStatus.action"), value: t("agents.checkIdentity") }], action: canViewAgents ? agentLink(href) : null }] : []),
    ];
  });
  for (const gap of health?.restore_gaps ?? []) {
    const shortDate = { withYear: false, withTime: false };
    const sameDay = formatDateTime(gap.captured_at, timeZone, shortDate) === formatDateTime(gap.restored_at, timeZone, shortDate);
    const rangeTime = { withYear: false, timeOnly: sameDay };
    agentIssues.push({ id: `${gap.agent_id}:restore-gap`, name: gap.name || t("agents.enrollmentReason.unknownComputer"),
      checked: lastCheck, state: t("systemStatus.restoreGap", {
        from: formatDateTime(gap.captured_at, timeZone, rangeTime),
        to: formatDateTime(gap.restored_at, timeZone, rangeTime),
        backup: formatDateTime(gap.captured_at, timeZone, { withYear: false }),
      }) });
  }
  for (const agent of health?.replaced_agents ?? []) {
    const state = agent.certificate_reissue_required ? t("agents.certificateReissueRequired", { name: agent.name })
      : agent.replacement_version ? t("agents.replacedByVersion", { version: agent.replacement_version }) : t("agents.replaced");
    agentIssues.push({ id: `${agent.id}:replaced`, name: agent.name || t("agents.enrollmentReason.unknownComputer"), state, checked: lastCheck,
      facts: agent.agent_version ? [{ label: t("agents.version"), value: agent.agent_version }] : [],
      action: agent.certificate_reissue_required && access?.platform_owner
        ? <a className="sli-ds-button" href="/app/agents?register=1">{t("agents.registerAgain")}</a>
        : canViewAgents ? <a className="sli-ds-button" href="/app/agents">{t("agents.title")}</a> : null,
    });
  }

  const workers = operations.data?.workers;
  const liveAge = workers?.semantic_outbox_lag?.status === "ok" ? workers.semantic_outbox_lag.live_age_seconds : null;
  const stoppedRules = statusPasswordRules(workers?.password_detection, timeZone);
  const mailFailure = currentSmtpFailure(notifications.data?.channels.find(channel => channel.kind === "smtp"));
  const workerItems = statusServices(workers?.items ?? [], timeZone, workers?.status_problems).map(service => {
    if (service.id !== "notification_delivery" || !service.healthy) return service;
    if (!notifications.data || notifications.isError) return { ...service, healthy: false, state: t("systemStatus.service.check") };
    return mailFailure ? { ...service, healthy: false,
      state: `${t("reports.v2.notifications.deliveries.columns.channel.labels.smtp")} · ${mailFailure}` } : service;
  });
  const weekly = workers?.weekly_telegram_failure;
  if (weekly) {
    workerItems.push({ id: "weekly_telegram", name: t("systemStatus.weekly"), healthy: false,
      state: weeklyFailureCause(weekly.step, weekly.reason),
      checked: formatDateTime(weekly.occurred_at_utc, timeZone, { seconds: true }), started: EMPTY_VALUE });
  }
  const services: StatusRow[] = workerItems.map((service) => {
    const row: StatusRow = { ...service, checked: service.checked === EMPTY_VALUE ? undefined : service.checked,
      facts: service.started === EMPTY_VALUE ? [] : [{ label: t("systemStatus.started"), value: service.started }] };
    if (service.id !== "semantic") return row;
    // A per-rule warning may replace "Running", never a service issue.
    if (stoppedRules.length) {
      const first = service.healthy ? stoppedRules[0] : undefined;
      const others = first ? stoppedRules.slice(1) : stoppedRules;
      if (first) row.state = `${first.name} · ${first.state}`;
      else for (const rule of others) row.facts?.push({ label: rule.name,
        value: rule.observed === EMPTY_VALUE ? rule.state : rule.state + " · " + rule.observed });
      row.stateDetails = <>
        {!first || first.observed === EMPTY_VALUE ? null : <> · <span>{first.observed}</span></>}
        {others.map((rule) => <div key={rule.id}>
          <span>{rule.name} · {rule.state}</span>{rule.observed === EMPTY_VALUE ? null : <> · <span>{rule.observed}</span></>}
        </div>)}
      </>;
    }
    if (delayedInput && service.healthy && !stoppedRules.length)
      row.state = `${service.state} · ${t("systemStatus.eventAge.inputsDelayed")}`;
    if (liveAge != null && liveAge > 300) row.facts?.push({ label: t("systemStatus.eventAnalysis"),
      value: t("systemStatus.liveEventLag", { minutes: Math.floor(liveAge / 60), seconds: liveAge % 60 }) });
    return row;
  });
  const importIssue = statusAdDcImportIssue(workers?.items ?? []);
  if (importIssue) services.push({ id: "import", name: t("systemStatus.collect.events"), state: importIssue });
  services.push(...statusAdPublicationIssues(workers?.items ?? [], timeZone));
  const expiry = workers?.server_certificate_expires_at_utc;
  const certTs = Date.parse(expiry ?? "");
  const checkedTs = Date.parse(operations.data?.generated_at_utc ?? "");
  const certDays = Number.isFinite(certTs) ? Math.floor((certTs - (Number.isFinite(checkedTs) ? checkedTs : Date.now())) / 86_400_000) : null;
  const certificateExpiry = certDays === null ? EMPTY_VALUE : t("systemStatus.serverCertificateExpiry", {
    date: formatDate(expiry, timeZone), days: formatNumber(certDays),
  });
  if (certificateExpiry !== EMPTY_VALUE) services.push({ id: "server-certificate", name: t("systemStatus.serverCertificate"),
    state: certificateExpiry,
    checked: checkedAt(operations.data?.generated_at_utc, timeZone) });
  const admission = workers?.event_import_authorization_expiry;
  const admissionExpiry = checkedAt(admission?.expires_at_utc, timeZone, { withYear: true });
  if (admission && admissionExpiry) services.push({ id: "event-import-authorization", name: t("systemStatus.eventImportAuthorization"),
    state: t(admission.expired ? "systemStatus.eventImportAuthorizationExpired" : "systemStatus.eventImportAuthorizationExpires",
      { date: admissionExpiry }), checked: checkedAt(operations.data?.generated_at_utc, timeZone) });
  const rollover = workers?.server_trust_rollover;
  if (rollover) {
    const waiting = rollover.waiting_agents.join(", ");
    const state = rollover.pending
      ? t("systemStatus.serverCertificateReady", { ready: rollover.ready_agents, total: rollover.total_agents })
      : rollover.waiting_agents.length > 1 ? t("systemStatus.serverCertificateReinstallMultiple", { agents: waiting })
      : waiting ? t("systemStatus.serverCertificateReinstall", { agent: waiting })
      : t("systemStatus.serverCertificateReinstallUnnamed");
    services.push({
      id: "server-certificate-change", name: t("systemStatus.serverCertificateChange"), state: <span>{state}</span>,
      stateDetails: rollover.pending && waiting ? <div>{t("systemStatus.serverCertificateWaiting", { agents: waiting })}</div> : undefined,
      checked: checkedAt(operations.data?.generated_at_utc, timeZone),
    });
  }
  const latest = sources.map((source) => source.lastData).filter((time): time is string => Boolean(time))
    .sort((a, b) => Date.parse(b) - Date.parse(a))[0];
  const sourcesReady = !setup.isError && health && health.state !== "unavailable" && !health.diagnostics;
  const controllers = sources.filter((source) => source.domainController);
  const connectedControllers = sourcesReady ? controllers.filter((source) => source.connected).length : undefined;
  const silentController = controllers.find((source) => !source.connected && source.href);
  const connected = (connectedControllers ?? 0) > 0;
  const channelReady = !notifications.isError && (notifications.data?.channels.some((channel) => channel.enabled && (channel.last_accepted_at
    || (channel.kind === "smtp" && !smtp.isError && smtp.data?.host && smtp.data.sender && smtp.data.secret_set && smtp.data.needs_save === false)
    || (channel.kind === "telegram" && !telegram.isError && telegram.data?.secret_set && telegram.data.chat_bound))) ?? false);
  const notificationsFailed = notifications.isError || smtp.isError || telegram.isError;
  const showSteps = connectedControllers !== undefined && !(connected && channelReady && latest);
  const release = diagnostics.data?.release_metadata;
  const version = installedReleaseVersion(release);
  const installed = formatDate(release?.installed_at_utc, timeZone);
  const webConsole = diagnostics.data?.web_console;
  const consoleUrl = access?.subject?.coarse_role === "admin" && !diagnostics.isError && webConsole?.available ? webConsole.url : null;

  const storageRows = storage.data?.storage.places ?? [];
  const storageProblems = new Set(storage.data?.storage.status_problems?.map(({ row_key }) => row_key));
  const backupProblem = storage.data?.storage.status_problems?.find(problem => problem.title === "backup_failed");
  const [backupDate, backupReason] = backupProblem?.subject.split("|") ?? [];
  const storageColumns: TableColumn<(typeof storageRows)[number]>[] = [
    { key: "place", label: t("systemStatus.storage.place"), wrap: true, render: (row) => <>
      <div>{t(`systemStatus.storage.${row.place}`)}</div>
      {storageProblems.has(row.place) ? <div>{t("systemStatus.storage.action")}</div> : null}
    </> },
    { key: "path", label: t("systemStatus.storage.path"), wrap: true, render: (row) => row.path ?? t("systemStatus.notCollected") },
    { key: "free", label: t("systemStatus.storage.free"), align: "end", render: (row) => formatByteSize(row.free_bytes) ?? t("systemStatus.notCollected") },
    { key: "total", label: t("systemStatus.storage.total"), align: "end", render: (row) => {
      const total = row.total_bytes;
      const free = row.free_bytes;
      const hasRatio = typeof total === "number" && total > 0 && typeof free === "number" && free >= 0;
      const usedRatio = hasRatio ? Math.min(1, Math.max(0, (total - free) / total)) : null;
      return <>
        <div>{formatByteSize(row.total_bytes) ?? t("systemStatus.notCollected")}</div>
        {usedRatio !== null ? (
          <div className="sli-ds-bar-track" style={{ marginTop: 4 }} aria-hidden="true">
            <div className="sli-ds-bar-fill"
              data-tone={usedRatio >= 0.85 ? "danger" : usedRatio >= 0.72 ? "warning" : undefined}
              style={{ width: `${Math.max(4, Math.round(usedRatio * 100))}%` }} />
          </div>
        ) : null}
      </>;
    } },
    { key: "forecast", label: t("systemStatus.storage.forecast"), align: "end",
      render: (row) => row.forecast_days == null ? EMPTY_VALUE : daysLabel(Number(row.forecast_days.toFixed(1))) },
  ];

  const healthyWorkers = workerItems.filter((item) => item.healthy).length;
  const counts = setup.isError ? null : agentCounts(collection);
  const primaryStorage = storageRows.find((row) => row.place === "database") ?? storageRows[0];
  const primaryUsedPct = primaryStorage && typeof primaryStorage.total_bytes === "number" && primaryStorage.total_bytes > 0
    && typeof primaryStorage.free_bytes === "number"
    ? Math.min(100, Math.max(0, Math.round(((primaryStorage.total_bytes - primaryStorage.free_bytes) / primaryStorage.total_bytes) * 100)))
    : null;
  const showTelemetryStrip = (canViewOperations && (workerItems.length > 0 || storageRows.length > 0 || certDays !== null)) || !!counts?.total;

  const versionLine = diagnostics.isError ? <span role="status">{t("systemStatus.versionUnavailable")} <Button onClick={() => void diagnostics.refetch()}>{t("systemStatus.retry")}</Button></span>
      : version ? t(installed === EMPTY_VALUE ? "systemStatus.versionOnly" : "systemStatus.version", { version, date: installed })
      : diagnostics.isPending ? null : t("systemStatus.versionUnavailable");
  return <section className="sli-ds-report" data-system-status>
    <PageHeader title={t("shell.adminNav.status")} actions={<>
      {consoleUrl ? <a className="sli-ds-button" href={consoleUrl} target="_blank" rel="noopener noreferrer">{t("systemStatus.serverConsole")}</a> : null}
      {canExport && <Button disabled={exporting} onClick={() => {
        const current = statusDecisions.get(client);
        if (!current || current.key !== decisionKey || current.setup) return;
        const request = Symbol();
        activeExport.current = request;
        setExporting(true);
        void api.operations().then((data) => {
          if (activeExport.current === request && statusDecisions.get(client) === current && !current.setup) {
            downloadOperationsExport(data);
            setExportError(false);
          }
        }).catch(() => {
          if (activeExport.current === request) setExportError(true);
        }).finally(() => {
          if (activeExport.current === request) setExporting(false);
        });
      }}>{t("systemStatus.download")}</Button>}
    </>}/>
    {canViewOperations && access?.subject?.coarse_role === "admin" ? <SystemUpdate versionLine={versionLine} installedAt={release?.installed_at_utc}/> : <span>{versionLine}</span>}
    {canExport && exportError ? <p role="alert">{t("systemStatus.downloadFailed")}</p> : null}
    {showTelemetryStrip ? (
      <section className="sli-ds-flagship-stats" data-status-telemetry>
        <div className="sli-ds-stat-tile">
          <span className="sli-ds-stat-tile__label">{t("flagship.status.services")}</span>
          <span className="sli-ds-stat-tile__val" data-tone={workerItems.length > 0 && healthyWorkers < workerItems.length ? "danger" : undefined}>
            {workerItems.length > 0 ? `${formatNumber(healthyWorkers)} / ${formatNumber(workerItems.length)}` : EMPTY_VALUE}
          </span>
        </div>
        {canViewAgents && <div className="sli-ds-stat-tile">
          <span className="sli-ds-stat-tile__label">{t("flagship.status.agents")}</span>
          <span className="sli-ds-stat-tile__val" data-tone={counts && counts.online < counts.total ? "warning" : undefined}>
            {counts ? `${formatNumber(counts.online)} / ${formatNumber(counts.total)}` : t("systemStatus.notCollected")}
          </span>
        </div>}
        <div className="sli-ds-stat-tile">
          <span className="sli-ds-stat-tile__label">{t("flagship.status.dbDisk")}</span>
          <span className="sli-ds-stat-tile__val" data-tone={primaryUsedPct !== null && primaryUsedPct >= 85 ? "danger" : primaryUsedPct !== null && primaryUsedPct >= 72 ? "warning" : undefined}>
            {primaryUsedPct !== null ? `${formatNumber(primaryUsedPct)}%` : EMPTY_VALUE}
          </span>
          {primaryUsedPct !== null ? (
            <div className="sli-ds-bar-track" aria-hidden="true">
              <div className="sli-ds-bar-fill"
                data-tone={primaryUsedPct >= 85 ? "danger" : primaryUsedPct >= 72 ? "warning" : undefined}
                style={{ width: `${Math.max(4, primaryUsedPct)}%` }} />
            </div>
          ) : null}
        </div>
        <div className="sli-ds-stat-tile">
          <span className="sli-ds-stat-tile__label">{t("flagship.status.cert")}</span>
          <span className="sli-ds-stat-tile__val" data-tone={certDays !== null && certDays <= 7 ? "danger" : certDays !== null && certDays <= 30 ? "warning" : undefined}>
            {certificateExpiry}
          </span>
        </div>
      </section>
    ) : null}
    {showSteps ? <StatusArea id="status-first-run" title={t("systemStatus.firstRun")} rows={[
        { id: "controllers", name: t("systemStatus.controllers"), checked: lastCheck,
          state: connected ? t("setup.controllers.currentCount", { count: connectedControllers }) : t("systemStatus.step.agent"),
          action: silentController?.href ? agentLink(silentController.href) : <a className="sli-ds-button" href="/app/agents">{t("systemStatus.connect")}</a> },
        { id: "notifications", name: t("systemStatus.notifications"),
          state: notificationsFailed ? t("systemStatus.failed", { table: t("systemStatus.notifications") })
            : t(channelReady ? "systemStatus.done" : "systemStatus.step.notifications"),
          action: notificationsFailed ? <Button onClick={() => void Promise.all([
            notifications.refetch(), smtp.isEnabled ? smtp.refetch() : null, telegram.isEnabled ? telegram.refetch() : null,
          ])}>{t("systemStatus.retry")}</Button> : <a className="sli-ds-button" href="/app/notifications">{t("systemStatus.configure")}</a> },
        { id: "received", name: t("systemStatus.firstData"), state: t(latest ? "systemStatus.done" : "systemStatus.step.waiting"),
          checked: checkedAt(latest, timeZone) },
      ]}/> : null}
    {canViewAgents && <StatusArea id="status-sources" title={t("systemStatus.sources")} nameLabel={t("systemStatus.computer")} timeLabel={t("systemStatus.lastData")} showDetails
      pending={setup.isPending && !setupDenied} retry={sourcesReady || setupDenied ? undefined : setup.refetch}
      empty={setupDenied ? t("systemStatus.failed", { table: t("systemStatus.sources") }) : t("systemStatus.noSources")}
      rows={[...adIssues, ...overdueSnapshots(health, domains, timeZone), ...hosts.map((host, index) => {
        const security = securityByHost[index];
        const existingDetail = host.gpo ? <> · <span className="sli-ds-text-muted">{host.gpo.shortTime}</span></>
          : host.issues.find((issue) => issue.state !== host.state)?.state;
        return {
          ...host, checked: host.deliveryShort ?? t("systemStatus.notCollected"),
          nameDetails: host.domains.length && (hostNameCounts.get(host.name.toLowerCase()) ?? 0) > 1 ? <div>{host.domains.join(", ")}</div> : null,
          stateDetails: security ? <>{existingDetail}<div>{security.line.map((part, i) =>
            <Fragment key={i}>{i > 0 && " · "}<span>{part}</span></Fragment>)}</div></> : existingDetail,
          facts: [
            ...(lastCheckFull ? [{ label: t("systemStatus.lastCheck"), value: lastCheckFull }] : []),
            { label: t("systemStatus.collection"), value: host.collections.join(", ") || t("systemStatus.notCollected") },
            ...(security ? securityEventAgeFacts(security.age, timeZone) : []),
            ...(host.gpo ? host.currentModules.map((module) => ({
              label: module.label, value: <div>{t("systemStatus.source.receiving")} · <span>{module.time}</span></div>,
            })) : []),
            ...host.issues.flatMap((issue) => [
              ...(issue.state === host.state ? [] : [{ label: t("systemStatus.state"), value: issue.state }]),
              ...(issue.action === EMPTY_VALUE ? [] : [{ label: t("systemStatus.action"), value: issue.action }]),
            ]),
            ...(host.gpo ? [{ label: t("systemStatus.gpoChecks"), value: <div>
              <div>{host.gpo.time}</div><div>{t("systemStatus.gpoAction")}</div>
            </div> }] : []),
            ...(host.history.length ? [{ label: t("systemStatus.gap.title"), value: <ul>
              {host.history.map((gap) => <li key={gap.id}>
                {gap.channel !== null ? <div>{gap.type} · <span>{gap.channel}</span> · <span>{gap.time}</span></div> : <>
                  <strong>{gap.recovered}</strong>
                  <div>{t("systemStatus.gap.summary", { type: gap.type, duration: gap.duration })}</div>
                  <div>{t("systemStatus.gap.start")} <span>{gap.from}</span></div>
                  <div>{t("systemStatus.gap.end")} <span>{gap.to}</span></div>
                </>}
              </li>)}
            </ul> }] : []),
          ],
          action: host.primary?.fallback && access?.platform_owner ? <RestoreAgentAction agentId={host.primary.fallback.agent_id}
            currentAgentId={host.primary.currentAgent} name={host.name} canRestore={host.primary.fallback.can_restore}/>
            : canViewAgents ? agentLink(host.gpo ? `/app/agents?agent_id=${encodeURIComponent(host.gpo.agentId)}`
              : host.primary?.href ?? `/app/agents?agent_id=${encodeURIComponent(host.agentId)}`) : null,
        };
      })]}/>}
    {canViewOperations && (securityLogFull.isError || !!securityLogFull.data?.items.length) ? <StatusArea id="status-security-log"
      title={t("systemStatus.securityLogEvents")} nameLabel={t("systemStatus.computer")} retry={securityLogFull.isError ? securityLogFull.refetch : undefined}
      rows={(securityLogFull.data?.items ?? []).map((event) => ({
        id: `${event.server}:${event.time_created_utc}:${event.record_id}`, name: event.server,
        state: t("systemStatus.securityLogFull"), checked: formatDateTime(event.time_created_utc, timeZone, { seconds: true }),
        facts: [{ label: t("systemStatus.action"), value: t("systemStatus.securityLogAction") }],
      }))}/> : null}
    {agentIssues.length ? <StatusArea id="status-agents" title={t("agents.title")} nameLabel={t("systemStatus.computer")} rows={agentIssues}/> : null}
    {canViewOperations ? <StatusArea id="status-services" title={t("systemStatus.services")} pending={operations.isPending}
      retry={operations.isError || !workers || workers.status === "unavailable" ? operations.refetch : undefined}
      empty={t("systemStatus.noServices")} rows={services}/> : null}
    <AuditChecks checks={auditChecks} checked={lastCheck} canManage={canViewAgents}/>
    {canViewOperations ? <section className="sli-ds-home-section" aria-labelledby="status-storage">
      <h2 id="status-storage" className="sli-ds-section-title">{t("operations.page.title")}</h2>
      {backupProblem && <div role="status">{t("systemStatus.backupFailed")} · {formatDateTime(backupDate, timeZone)} · {resolveMessage({ code: backupReason }, t("backupRuns.generic"))}</div>}
      {storage.isPending ? <LoadingRegion><TableSkeleton columns={storageColumns.length}/></LoadingRegion>
        : storage.isError ? <p role="status">{t("systemStatus.failed", { table: t("operations.page.title") })}{" "}
          <Button onClick={() => void storage.refetch()}>{t("systemStatus.retry")}</Button></p>
        : storageRows.length > 0 ? <DataTable columns={storageColumns} rows={storageRows} rowKey={(row) => row.place}
          labelledBy="status-storage" showFooter={false}/>
        : <p>{t("systemStatus.storage.unavailable")}</p>}
    </section> : null}
  </section>;
}
