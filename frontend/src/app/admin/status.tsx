import { useEffect, useState, type ReactNode } from "react";
import { useQueries, useQuery } from "@tanstack/react-query";
import { api } from "../../api/client";
import { Badge, Button, DataTable, DetailDrawer, FactList, LoadingRegion, PageHeader, TableSkeleton, type TableColumn } from "../../design-system";
import { t } from "../../i18n";
import { EMPTY_VALUE } from "../../shared/format";
import { formatDate, formatDateTime } from "../../shared/date-time";
import { useEffectiveAccess, useTimeZone } from "../App";
import { downloadOperationsExport } from "../operations-actions";
import { statusAdDcImportIssue, statusAuditChecks, statusPasswordRules, statusServices, statusSourceHosts, statusSources } from "./status-view";
import { RestoreAgentAction } from "./agent-restore-action";
import { useAgentSetup } from "./agent-state";
import { diskForecast } from "./disk-forecast";

const updateCommand = "sudo apt update && sudo apt upgrade";

type StatusRow = {
  id: string;
  name: string;
  nameDetails?: ReactNode;
  state: string;
  stateDetails?: ReactNode;
  highlightState?: boolean;
  checked?: string;
  facts?: Array<{ label: string; value: ReactNode }>;
  action?: ReactNode;
};

function StatusArea({ id, title, rows, pending, retry, empty, nameLabel, timeLabel, showDetails }: {
  id: string; title: string; rows: StatusRow[]; pending?: boolean; retry?: () => unknown;
  empty?: string; nameLabel?: string; timeLabel?: string; showDetails?: boolean;
}) {
  const [selectedId, setSelectedId] = useState<string>();
  const selected = rows.find((row) => row.id === selectedId);
  useEffect(() => {
    if (selectedId && (!selected || retry)) setSelectedId(undefined);
  }, [selectedId, selected, retry]);
  const checkedLabel = timeLabel ?? t("systemStatus.lastCheck");
  const missingCheck = t("systemStatus.unchecked");
  const columns: TableColumn<StatusRow>[] = [
    { key: "name", label: nameLabel ?? t("systemStatus.component"), wrap: true,
      render: (row) => row.nameDetails ? <><span>{row.name}</span>{row.nameDetails}</> : row.name },
    { key: "state", label: t("systemStatus.state"), wrap: true,
      render: (row) => row.highlightState || row.stateDetails ? <>
        {row.highlightState ? <Badge tone="warning">{row.state}</Badge> : <strong>{row.state}</strong>}
        {row.stateDetails}
      </> : row.state },
    { key: "checked", label: checkedLabel, render: (row) => row.checked || missingCheck },
  ];
  if (showDetails) columns.push({
    key: "details", label: t("systemStatus.details"),
    renderHeader: () => <span className="sli-ds-sr-only">{t("systemStatus.details")}</span>,
    align: "end",
    render: (row) => <Button variant="ghost" aria-haspopup="dialog" aria-label={t("systemStatus.detailsFor", { name: row.name })}
      onClick={(event) => { event.stopPropagation(); setSelectedId(row.id); }}>{t("systemStatus.details")}</Button>,
  });
  return <section className="sli-ds-home-section" aria-labelledby={id}>
    <h2 id={id} className="sli-ds-section-title">{title}</h2>
    {pending ? <LoadingRegion><TableSkeleton columns={columns.length}/></LoadingRegion>
      : retry ? <p role="status">{t("systemStatus.failed", { table: title })} <Button onClick={() => void retry()}>{t("systemStatus.retry")}</Button></p>
      : rows.length ? <DataTable columns={columns} rows={rows} rowKey={(row) => row.id} labelledBy={id} showFooter={false}
        onRowClick={(row) => setSelectedId(row.id)} selectedKey={selectedId}/>
      : empty ? <p>{empty}</p> : null}
    {selected && !retry ? <DetailDrawer open title={selected.name} onClose={() => setSelectedId(undefined)} footer={selected.action}>
      <FactList facts={[
        { label: t("systemStatus.state"), value: selected.state },
        { label: checkedLabel, value: selected.checked || missingCheck },
        ...(selected.facts ?? []),
      ]}/>
    </DetailDrawer> : null}
  </section>;
}

function agentLink(href: string) {
  return <a className="sli-ds-button" href={href}>{t("systemStatus.openAgent")}</a>;
}

function checkedAt(time: string | undefined | null, timeZone: string) {
  const formatted = formatDateTime(time, timeZone);
  return formatted === EMPTY_VALUE ? undefined : formatted;
}

/** Each area keeps its health result independent of the other requests. */
export function SystemStatusPage() {
  const access = useEffectiveAccess();
  const canViewOperations = Boolean(access?.platform_owner || access?.capabilities.includes("operations.view"));
  const canViewAgents = Boolean(access?.platform_owner || access?.capabilities.includes("access.manage"));
  const { timeZone } = useTimeZone();
  const [copied, setCopied] = useState(false);
  const [copyError, setCopyError] = useState(false);
  const [exportError, setExportError] = useState(false);
  const [exporting, setExporting] = useState(false);
  const options = { retry: false, refetchInterval: 30_000 } as const;
  const setup = useAgentSetup();
  const operations = useQuery({ queryKey: ["operations-workers"], queryFn: api.operationsWorkers, ...options });
  const storage = useQuery({ queryKey: ["operations-storage"], queryFn: api.storageOverview, ...options });
  const diagnostics = useQuery({ queryKey: ["operations-diagnostics"], queryFn: api.diagnostics, ...options });
  const securityLogFull = useQuery({ queryKey: ["operations-security-log-full"], queryFn: api.securityLogFull, ...options, enabled: canViewOperations });
  const notifications = useQuery({ queryKey: ["system-status-notifications"], queryFn: () => api.notificationWorkspace(new URLSearchParams()), ...options });
  const smtp = useQuery({ queryKey: ["smtp-setup"], queryFn: api.smtpSetupStatus, ...options,
    enabled: !!notifications.data?.can_configure && notifications.data.channels.some((channel) => channel.kind === "smtp" && channel.enabled) });
  const telegram = useQuery({ queryKey: ["telegram-setup-status"], queryFn: () => api.telegramSetup("status"), ...options,
    enabled: !!notifications.data?.can_configure && notifications.data.channels.some((channel) => channel.kind === "telegram" && channel.enabled) });
  const collection = setup.data?.agent_collection;
  const unnamed = canViewAgents ? collection?.items.filter((agent) => !agent.name.trim() && agent.data_gaps?.length) ?? [] : [];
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
  const domains = setup.data?.domains ?? [];
  const lastCheck = checkedAt(health?.checked_at_utc, timeZone);
  const sources = statusSources(health, domains, timeZone);
  const hosts = statusSourceHosts(health, domains, sources, timeZone);
  const hostNameCounts = new Map<string, number>();
  for (const host of hosts) hostNameCounts.set(host.name.toLowerCase(), (hostNameCounts.get(host.name.toLowerCase()) ?? 0) + 1);
  const auditChecks = statusAuditChecks(health, domains);
  const agentIssues: StatusRow[] = (health?.items ?? []).flatMap((agent) => {
    const name = agent.name || t("agents.enrollmentReason.unknownComputer");
    const href = `/app/agents?agent_id=${encodeURIComponent(agent.id)}`;
    return [
      ...(agent.password_domain_required ? [{ id: `${agent.id}:password-domain`, name, checked: lastCheck,
        state: t("systemStatus.passwordDomainRequired", { name }),
        action: canViewAgents ? <a className="sli-ds-button" href={`${href}&configure=password-domain`}>{t("systemStatus.setPasswordDomain")}</a> : null }] : []),
      ...(agent.duplicate_agents && agent.duplicate_agents > 1 ? [{ id: `${agent.id}:duplicate`, name, checked: lastCheck,
        state: t("agents.twoAgents", { name }), facts: [{ label: t("systemStatus.action"), value: t("agents.removeExtra") }], action: canViewAgents ? agentLink(href) : null }] : []),
      ...(agent.identity_conflict ? [{ id: `${agent.id}:identity`, name, checked: lastCheck,
        state: t("agents.identityConflict"), facts: [{ label: t("systemStatus.action"), value: t("agents.checkIdentity") }], action: canViewAgents ? agentLink(href) : null }] : []),
    ];
  });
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
  const services: StatusRow[] = statusServices(workers?.items ?? [], timeZone, workers?.status_problems).map((service) => ({
    ...service, checked: service.checked === EMPTY_VALUE ? undefined : service.checked,
    facts: service.started === EMPTY_VALUE ? [] : [{ label: t("systemStatus.started"), value: service.started }],
  }));
  const importIssue = statusAdDcImportIssue(workers?.items ?? []);
  if (importIssue) services.push({ id: "import", name: t("systemStatus.collect.events"), state: importIssue });
  const passwordRules: StatusRow[] = statusPasswordRules(workers?.password_detection, timeZone).map((rule) => ({
    ...rule, checked: rule.observed === EMPTY_VALUE ? undefined : rule.observed,
  }));
  if (liveAge != null && liveAge > 300) {
    passwordRules.push({ id: "live-lag", name: t("systemStatus.eventAnalysis"), state: t("systemStatus.liveEventLag", {
      minutes: Math.floor(liveAge / 60), seconds: liveAge % 60,
    }) });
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
  const version = (release?.release_tag || release?.project_version)?.replace(/(?:^|[-+])[0-9a-f]{7,64}$/i, "");
  const installed = formatDate(release?.installed_at_utc, timeZone);
  const webConsole = diagnostics.data?.web_console;
  const consoleUrl = access?.subject?.coarse_role === "admin" && !diagnostics.isError && webConsole?.available ? webConsole.url : null;

  const storageRows: StatusRow[] = [];
  const capacity = storage.data?.storage.agent_inbox_capacity;
  const forecast = diskForecast(storage.data?.storage, timeZone);
  const diskProblem = storage.data?.storage.status_problems?.find((problem) => problem.row_key === "disk");
  const diskFull = diskProblem?.title === "disk_full" || storage.data?.storage.status_problems === undefined && capacity === "full";
  const storageLink = canViewOperations ? <a className="sli-ds-button" href="/app/operations">{t("operations.page.title")}</a> : null;
  const storageChecked = checkedAt(storage.data?.generated_at_utc, timeZone);
  if (capacity || forecast?.urgent || storageLink) storageRows.push({ id: "disk", name: t("operations.disk.title"), action: storageLink,
    checked: capacity || forecast?.urgent ? storageChecked : undefined,
    state: diskFull ? t("systemStatus.inboxDiskFull")
      : forecast?.urgent ? forecast.label
        : t(capacity === "unavailable" ? "systemStatus.inboxDiskUnavailable" : capacity === "ok" ? "systemStatus.inboxDiskOk" : "systemStatus.diskUnchecked"),
    stateDetails: diskFull && forecast?.urgent ? <div>{forecast.label}</div> : undefined,
    facts: diskFull && forecast?.urgent ? [{ label: t("operations.disk.forecastColumn"), value: forecast.label }] : undefined,
  });
  const backup = storage.data?.storage.footprint?.backups;
  if (backup?.same_disk_as_postgres === true) storageRows.push({ id: "backup", name: t("operations.backup.title"),
    state: t("systemStatus.backupSameDisk"), checked: storageChecked, action: storageLink,
    facts: backup.last_backup_at_utc ? [{ label: t("operations.backup.last"), value: checkedAt(backup.last_backup_at_utc, timeZone) }] : [],
  });

  return <section className="sli-ds-report">
    <PageHeader title={t("shell.adminNav.status")} actions={<>
      {consoleUrl ? <a className="sli-ds-button" href={consoleUrl} target="_blank" rel="noopener noreferrer">{t("systemStatus.serverConsole")}</a> : null}
      <Button title={updateCommand} onClick={async () => {
        try { await navigator.clipboard.writeText(updateCommand); setCopied(true); setCopyError(false); }
        catch { setCopyError(true); setCopied(false); }
      }}>{t(copied ? "systemStatus.copied" : "systemStatus.copy")}</Button>
      <Button disabled={exporting} onClick={() => {
        setExporting(true);
        void api.operations().then((data) => { downloadOperationsExport(data); setExportError(false); })
          .catch(() => setExportError(true)).finally(() => setExporting(false));
      }}>{t("systemStatus.download")}</Button>
    </>} meta={diagnostics.isError ? <span role="status">{t("systemStatus.versionUnavailable")} <Button onClick={() => void diagnostics.refetch()}>{t("systemStatus.retry")}</Button></span>
      : version ? t(installed === EMPTY_VALUE ? "systemStatus.versionOnly" : "systemStatus.version", { version, date: installed })
      : diagnostics.isPending ? null : t("systemStatus.versionUnavailable")}/>
    {copyError ? <p role="alert">{t("systemStatus.copyFailed")}</p> : null}
    {exportError ? <p role="alert">{t("systemStatus.downloadFailed")}</p> : null}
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
    <StatusArea id="status-sources" title={t("systemStatus.sources")} nameLabel={t("systemStatus.computer")} timeLabel={t("systemStatus.lastData")} showDetails
      pending={setup.isPending} retry={sourcesReady ? undefined : setup.refetch} empty={t("systemStatus.noSources")}
      rows={hosts.map((host) => ({
        ...host, checked: host.deliveryShort ?? t("systemStatus.notCollected"),
        nameDetails: host.domains.length && (hostNameCounts.get(host.name.toLowerCase()) ?? 0) > 1 ? <div>{host.domains.join(", ")}</div> : null,
        highlightState: Boolean(host.gpo),
        stateDetails: host.gpo && host.gpo.reason !== host.state
          ? <div><span>{host.gpo.reason}</span> · <span className="sli-ds-text-muted">{host.gpo.shortTime}</span></div>
          : host.issues.find((issue) => issue.state !== host.state)?.state,
        facts: [
          ...(lastCheck ? [{ label: t("systemStatus.lastCheck"), value: lastCheck }] : []),
          { label: t("systemStatus.collection"), value: host.collections.join(", ") || t("systemStatus.notCollected") },
          ...(host.gpo ? host.currentModules.map((module) => ({
            label: module.label, value: <div>{t("systemStatus.source.receiving")} · <span>{module.time}</span></div>,
          })) : []),
          ...host.issues.flatMap((issue) => [
            ...(issue.state === host.state ? [] : [{ label: t("systemStatus.state"), value: issue.state }]),
            ...(issue.action === EMPTY_VALUE ? [] : [{ label: t("systemStatus.action"), value: issue.action }]),
          ]),
          ...(host.gpo ? [{ label: t("systemStatus.gpoChecks"), value: <div>
            <div>{host.gpo.reason}</div><div>{host.gpo.time}</div><div>{t("systemStatus.gpoAction")}</div>
          </div> }] : []),
          ...(host.history.length ? [{ label: t("systemStatus.gap.title"), value: <ul>
            {host.history.map((gap) => <li key={gap.id}>
              <strong>{gap.recovered}</strong>
              <div>{t("systemStatus.gap.summary", { type: gap.type, duration: gap.duration })}</div>
              <div>{t("systemStatus.gap.start")} <span>{gap.from}</span></div>
              <div>{t("systemStatus.gap.end")} <span>{gap.to}</span></div>
            </li>)}
          </ul> }] : []),
        ],
        action: host.primary?.fallback && access?.platform_owner ? <RestoreAgentAction agentId={host.primary.fallback.agent_id}
          currentAgentId={host.primary.currentAgent} name={host.name} canRestore={host.primary.fallback.can_restore}/>
          : canViewAgents ? agentLink(host.gpo ? `/app/agents?agent_id=${encodeURIComponent(host.gpo.agentId)}`
            : host.primary?.href ?? `/app/agents?agent_id=${encodeURIComponent(host.agentId)}`) : null,
      }))}/>
    {canViewOperations && (securityLogFull.isError || !!securityLogFull.data?.items.length) ? <StatusArea id="status-security-log"
      title={t("systemStatus.securityLogEvents")} nameLabel={t("systemStatus.computer")} retry={securityLogFull.isError ? securityLogFull.refetch : undefined}
      rows={(securityLogFull.data?.items ?? []).map((event) => ({
        id: `${event.server}:${event.time_created_utc}:${event.record_id}`, name: event.server,
        state: t("systemStatus.securityLogFull"), checked: formatDateTime(event.time_created_utc, timeZone, { seconds: true }),
        facts: [{ label: t("systemStatus.action"), value: t("systemStatus.securityLogAction") }],
      }))}/> : null}
    {agentIssues.length ? <StatusArea id="status-agents" title={t("agents.title")} nameLabel={t("systemStatus.computer")} rows={agentIssues}/> : null}
    <StatusArea id="status-services" title={t("systemStatus.services")} pending={operations.isPending}
      retry={operations.isError || !workers || workers.status === "unavailable" ? operations.refetch : undefined}
      empty={t("systemStatus.noServices")} rows={services}/>
    {canViewOperations && !operations.isPending && !operations.isError ? <StatusArea id="status-password-detection"
      title={t("systemStatus.passwordDetection.title")} empty={t("systemStatus.passwordDetection.unavailable")} rows={passwordRules}/> : null}
    {auditChecks.length ? <StatusArea id="status-audit-checks" title={t("systemStatus.auditChecks")} nameLabel={t("systemStatus.computer")}
      rows={auditChecks.map((check) => ({ ...check, checked: lastCheck, state: check.check,
        action: <a className="sli-ds-button" href={check.href}>{check.action}</a>,
      }))}/> : null}
    {storageRows.length || storage.isError ? <StatusArea id="status-storage" title={t("operations.page.title")} rows={storageRows} pending={storage.isPending}
      retry={storage.isError ? storage.refetch : undefined}/> : null}
  </section>;
}
