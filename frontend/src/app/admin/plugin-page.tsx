import { Checkbox } from "../../design-system/Checkbox";
import { useState } from "react";
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { api, ApiResponseError, type PluginState } from "../../api/client";
import { Button, DataTable, DetailDrawer, PageHeader, Tabs, TabList, TabPanel } from "../../design-system";
import { t, type MessageKey } from "../../i18n";
import { EMPTY_VALUE } from "../../shared/format";
import { useEffectiveAccess, useTimeZone } from "../App";
import { navigationRedirect, pluginOutsideBeta } from "../navigation";
import { SigmaLiveRules } from "../sigma-live-rules";
import { FileAuditWorkingHours, PluginSettingsForm } from "./plugin-settings-form";
import { PluginReadState, PluginSources } from "./plugin-sources";
import { PluginRadiusSources } from "./plugin-radius-sources";
import { WorkstationRule } from "./plugin-workstation-rule";
import { moduleStatusText, pluginSilentAgents } from "./plugin-status";
import { useAgentSetup } from "./agent-state";
import { selectedDomain, withDomain } from "../domain-navigation";
import { fileAuditHref, fileAuditShare } from "../../plugins/file-audit/report";
import { auditStatus } from "../../plugins/file-audit/FileAuditCells";
import { workstationLogonPolicyKey } from "./plugin-settings-model";
import { workingTimeHref } from "./working-time";

const tabIds = ["overview", "resources", "connection", "settings", "rules", "reports"] as const;

/** Mounted only after the existing administration access gate has allowed this route. */
export function PluginPage({ pluginId, title }: { pluginId: string; title: string }) {
  const access = useEffectiveAccess();
  const sigmaPlugin = pluginId === "sli.sigma";
  const workstationPlugin = pluginId === "sli.workstations";
  const fileAudit = pluginId === "sli.file-audit";
  const radiusPlugin = pluginId === "sli.remote-access";
  const [tab, setTab] = useState<string | undefined>(() => pluginId === "sli.ad" && new URLSearchParams(location.search).get("tab") === "settings" ? "settings" : undefined);
  const [focusSetting, setFocusSetting] = useState<string | undefined>(() => tab === "settings" ? new URLSearchParams(location.search).get("setting") ?? undefined : undefined);
  const [openWorkstationRule, setOpenWorkstationRule] = useState(false);
  const client = useQueryClient();
  const { timeZone } = useTimeZone();
  const plugins = useQuery({ queryKey: ["plugins"], queryFn: api.plugins, refetchInterval: 5_000 });
  const item = plugins.isError ? undefined : plugins.data?.items.find((plugin) => plugin.plugin_id === pluginId);
  const reports = useQuery({ queryKey: ["report-v2", "catalog"], queryFn: api.reportsV2Catalog, enabled: !!item, staleTime: 30_000, retry: false });
  const outsideBeta = !!plugins.data && !plugins.isError && pluginOutsideBeta(pluginId, item, reports.data?.navigation?.modules_preview);
  const showTabs = !!item && !outsideBeta;
  const settings = useQuery({ queryKey: ["plugin-settings", pluginId], queryFn: () => api.pluginSettings(pluginId), enabled: showTabs });
  const setup = useAgentSetup(Boolean(item && (access?.platform_owner || access?.capabilities.includes("access.manage"))));
  const canEdit = !!access && (access.platform_owner === true || access.subject.coarse_role === "admin");
  const change = useMutation({
    mutationFn: ({ item, enabled }: { item: PluginState; enabled: boolean }) => api.setPluginEnabled(item, enabled),
    onSuccess: () => {
      void client.invalidateQueries({ queryKey: ["plugins"] });
      void client.invalidateQueries({ queryKey: ["report-v2"] });
      void client.invalidateQueries({ queryKey: ["setup-status"] });
      void client.invalidateQueries({ queryKey: ["radius-plugin-sources"] });
    },
    onError: () => void client.invalidateQueries({ queryKey: ["plugins"] }),
  });
  const pluginReports = reports.data?.items.filter((report) => report.owner_id === pluginId
    && (!["sli.ad", "sli.file-audit", "sli.remote-access"].includes(pluginId) || navigationRedirect(`/report/${report.key}`, {})?.to !== "/")) ?? [];
  const pluginRules = settings.data?.rules ?? [];
  const hasSettings = !!settings.data && (Object.keys(settings.data.schema.properties ?? {}).length > 0
    || !!settings.data.schema["x-core-settings"]?.length);
  const availableTabs = tabIds.filter((key) => {
    switch (key) {
      case "connection": return !fileAudit && !workstationPlugin && !sigmaPlugin && pluginId !== "sli.ad";
      case "overview": return !fileAudit && !sigmaPlugin && !workstationPlugin && !radiusPlugin;
      case "resources": return fileAudit;
      case "settings": return workstationPlugin || hasSettings || settings.isError;
      case "rules": return sigmaPlugin || pluginRules.length > 0 || settings.isError;
      case "reports": return pluginReports.length > 0 || reports.isError;
      default: return true;
    }
  });
  const activeTab = availableTabs.find((key) => key === tab) ?? availableTabs[0];
  const connection = activeTab === "connection";
  const overview = activeTab === "overview";
  const domainPlugin = pluginId === "sli.ad" || pluginId === "sli.gpo";
  const pluginStatus = item ? t(item.enabled ? "plugins.enabled" : "plugins.status.disabled") : undefined;
  const silent = item && !setup.isError ? pluginSilentAgents(item, setup.data?.agent_collection) : [];
  const statusText = fileAudit ? silent.length && item ? moduleStatusText(item, timeZone, undefined, silent) : pluginStatus
    : item ? moduleStatusText(item, timeZone, undefined, silent) : undefined;
  const installStation = workstationPlugin && item?.status?.next_action === "install_workstation_agent";
  const toggleLabel = t(radiusPlugin ? "pluginPage.radius.toggle" : "plugins.toggle");
  return <section className="sli-ds-report">
    <PageHeader title={title}
      subtitle={outsideBeta ? t("pluginPage.radius.betaUnavailable") : installStation && statusText
        ? <a href="/app/agents">{statusText}</a> : statusText}
      actions={item && !outsideBeta && plugins.data?.can_manage && canEdit ? <Checkbox role="switch" aria-label={toggleLabel}
        checked={item.enabled} disabled={change.isPending || !item.installed || (!item.enabled && (!item.configured || item.component_runtime !== "stopped"))}
        onChange={(event) => {
          const enabled = event.target.checked;
          if (enabled || window.confirm(t("pluginPage.confirmDisable", { name: title }))) change.mutate({ item, enabled });
        }}>{radiusPlugin ? toggleLabel : null}</Checkbox> : undefined}/>
    <PluginReadState loading={plugins.isLoading} error={plugins.error} retry={() => void plugins.refetch()}/>
    {plugins.data && !plugins.isError && !item && !outsideBeta ? <p role="status">{t("plugins.error.notFound")}</p> : null}
    {change.error ? <p role="alert">{t(change.error instanceof ApiResponseError && change.error.code === "plugin_not_configured" ? "plugins.error.notConfigured"
      : change.error instanceof ApiResponseError && change.error.code === "plugin_revision_conflict" ? "plugins.error.revisionConflict" : "plugins.changeFailed")}</p> : null}
    {showTabs && activeTab ? <Tabs active={activeTab} onChange={(key) => { setFocusSetting(undefined); setTab(key); }} items={availableTabs.map((key) => ({ key, label: t(`pluginPage.tab.${key}`) }))}>
      <TabList label={title}/><TabPanel>
        {activeTab === "resources" ? <PluginFileResources accessRevision={access?.evaluated_at_utc} timeZone={timeZone}/> : null}
        {connection || overview && (domainPlugin || radiusPlugin) ? radiusPlugin ? <PluginRadiusSources/>
          : <PluginSources key={pluginId} pluginId={pluginId} connection={connection}
            sourceCount={item?.source_count ?? item?.source_names?.length}/> : null}
        {overview && !domainPlugin && !radiusPlugin && item ? item.source_names?.length
          ? <ul>{item.source_names.map((name, index) => <li key={`${name}:${index}`}>{name}</li>)}</ul>
          : <Button onClick={() => setTab("connection")}>{t("pluginPage.tab.connection")}</Button> : null}
        {activeTab === "settings" || activeTab === "rules" && !sigmaPlugin ? <PluginReadState loading={settings.isLoading} error={settings.error}
          message={t(activeTab === "settings" ? "pluginPage.settingsFailed" : "pluginPage.rulesFailed")} retry={() => void settings.refetch()}/> : null}
        {hasSettings && settings.data ? <div hidden={activeTab !== "settings" || settings.isError}>
          <div className="sli-ds-form">
            <PluginSettingsForm key={pluginId} data={settings.data} canEdit={canEdit} omit={workstationPlugin ? workstationLogonPolicyKey : undefined}
              focusSetting={activeTab === "settings" && !settings.isError ? focusSetting : undefined}/>
            {fileAudit && activeTab === "settings" && settings.data.schema["x-core-settings"]?.includes("security.working_time") ? <FileAuditWorkingHours/> : null}
            {workstationPlugin && settings.data.schema.properties?.[workstationLogonPolicyKey] ? <div className="sli-ds-field">
              <span>{t("plugins.sli.workstations.settings.workstations.logon_policy.label")}</span>
              <div className="sli-ds-form__actions">
                <Button onClick={() => setOpenWorkstationRule(true)}>{t("pluginPage.ruleSettings")}</Button>
                {canEdit && access?.capabilities.includes("access.manage") ? <a href={workingTimeHref}>{t("pluginPage.setHours")}</a> : null}
              </div>
            </div> : null}
          </div>
        </div> : null}
        {activeTab === "rules" ? sigmaPlugin ? <SigmaLiveRules/>
          : !settings.isError && settings.data && pluginRules.length > 0 ? workstationPlugin
            ? <WorkstationRule data={settings.data} canEdit={canEdit} canSetHours={canEdit && !!access?.capabilities.includes("access.manage")}
              openSettings={() => setOpenWorkstationRule(true)}/>
            : <DataTable caption={t("pluginPage.tab.rules")} rows={pluginRules} rowKey={rule => rule.rule_id} showFooter={false}
              columns={[
                { key: "rule", label: t("pluginPage.rule"), render: rule => t(rule.name as MessageKey) },
                ...(domainPlugin ? [
                  { key: "condition", label: t("pluginPage.ruleCondition"), render: (rule: typeof pluginRules[number]) => {
                    const key = rule.settings[0];
                    const value = settings.data?.values[key];
                    return typeof value === "number" && key.startsWith("ad.") ? t("pluginPage.days", { count: value }) : EMPTY_VALUE;
                  } },
                  { key: "state", label: t("pluginPage.ruleState"), render: () => pluginStatus },
                  { key: "settings", label: t("pluginPage.tab.settings"), render: (rule: typeof pluginRules[number]) =>
                    hasSettings && rule.settings.length ? <Button onClick={() => {
                      setFocusSetting(pluginId === "sli.ad" ? rule.settings[0] : undefined);
                      setTab("settings");
                    }}>{t("pluginPage.ruleSettings")}</Button> : null },
                ] : []),
              ]}/> : null : null}
        {activeTab === "reports" ? <>
          <PluginReadState loading={reports.isLoading} error={reports.error} message={t("pluginPage.reportsFailed")} retry={() => void reports.refetch()}/>
          {!reports.isError && pluginReports.length > 0 ? <ul className="sli-ds-link-list" data-layout="rows">{pluginReports.map((report) => <li key={report.key}>
            <a href={`/app/report/${encodeURIComponent(report.key)}`}>{report.title}</a>
            {adReportDescriptions[report.key] && pluginId === "sli.ad" ? <span>{t(adReportDescriptions[report.key])}</span>
              : !domainPlugin && !fileAudit && report.key !== "workstations.protection" && report.description ? <span>{report.description}</span> : null}
          </li>)}</ul> : null}
        </> : null}
      </TabPanel>
    </Tabs> : null}
    {workstationPlugin && openWorkstationRule && settings.data && !settings.isError ? <DetailDrawer open
      title={t("plugins.sli.workstations.rules.C07.name")} onClose={() => setOpenWorkstationRule(false)}>
      <PluginSettingsForm data={settings.data} canEdit={canEdit} only={workstationLogonPolicyKey}/>
    </DetailDrawer> : null}
  </section>;
}

function PluginFileResources({ accessRevision, timeZone }: { accessRevision?: string; timeZone: string }) {
  const domain = selectedDomain(window.location.search);
  const params = new URLSearchParams({ period: "24h", source_kind: "server", limit: "50", tz: timeZone });
  if (domain) params.set("file_server_domain", domain);
  const query = useInfiniteQuery({
    queryKey: ["report-v2", "file-audit", "plugin-resources", accessRevision, domain, timeZone],
    initialPageParam: null as string | null,
    queryFn: ({ pageParam, signal }) => {
      const page = new URLSearchParams(params);
      page.set("inventory_only", "true");
      if (pageParam) page.set("cursor", pageParam);
      return api.reportV2Data("file-audit.audit-state", page, signal);
    },
    getNextPageParam: (page) => page.has_more ? page.next_cursor : null,
    staleTime: 5_000, retry: false,
  });
  const data = query.data?.pages[0];
  const failed = data?.state === "error";
  const denied = data?.state === "denied";
  const rows = !denied && !failed ? query.data?.pages.flatMap((page) => page.items ?? []) ?? [] : [];
  const counts = data?.coverage.audit_resources as { servers: number; audited: number; shares: number } | undefined;
  return <>
    <div className="sli-ds-form__actions">
      <a className="sli-ds-button" href={withDomain("/app/report/file-audit.overview?tab=audit-state", window.location.search)}>{t("pluginPage.auditResources")}</a>
      {counts ? <span>{t("file-audit.resources.summary", counts)}</span> : null}
    </div>
    <PluginReadState loading={query.isLoading} error={query.error ?? (failed ? new Error() : null)}
      message={t("pluginPage.resourcesFailed")} retry={() => void query.refetch()}/>
    {denied ? <p role="status">{t("state.denied.title")}</p> : null}
    {!query.isError && !failed && !denied && data && !rows.length ? <p>{t("file-audit.screen.empty_resources")}</p> : null}
    {rows.length ? <DataTable caption={t("pluginPage.tab.resources")} rows={rows}
      rowKey={(row) => fileAuditShare(row) ?? String(row.id)}
      showFooter={query.hasNextPage} footerControls={query.hasNextPage
        ? <Button disabled={query.isFetchingNextPage} onClick={() => void query.fetchNextPage()}>{t("table.loadMore")}</Button> : undefined}
      columns={[
        { key: "server", label: t("file-audit.workspace.server"), wrap: true, render: (row) =>
          typeof row.source_name === "string" ? row.source_name.slice(0, 256) : EMPTY_VALUE },
        { key: "share", label: t("reports.v2.file-audit.audit-state.columns.share_label.label"), wrap: true, render: (row) =>
          <a href={fileAuditHref("audit-state", params, row)}>{String(row.share_name ?? row.share_label ?? row.path ?? EMPTY_VALUE).slice(0, 4096)}</a> },
        ...(rows.some((row) => auditStatus(row) !== EMPTY_VALUE) ? [
          { key: "audit_state", label: t("file-audit.screen.audit"), render: auditStatus },
        ] : []),
      ]}/> : null}
  </>;
}

const adReportDescriptions: Record<string, MessageKey> = {
  "ad.state": "pluginPage.adReport.state",
  "ad.infrastructure": "pluginPage.adReport.state",
  "ad.computer-logons": "pluginPage.adReport.logons",
  "ad.computers.v6": "pluginPage.adReport.computers",
  "ad.users.v2": "pluginPage.adReport.users",
};
