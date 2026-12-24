import { Switch } from "../../design-system/Switch";
import { useInfiniteQuery, useMutation, useQuery, useQueryClient } from "@tanstack/react-query";
import { useLocation, useNavigate } from "@tanstack/react-router";
import { api, ApiResponseError, type PluginState } from "../../api/client";
import { Button, DataTable, PageHeader, Tabs, TabList, TabPanel, useOverlays } from "../../design-system";
import { t, type MessageKey } from "../../i18n";
import { EMPTY_VALUE } from "../../shared/format";
import { useEffectiveAccess, useTimeZone } from "../App";
import { navigationRedirect, pluginOutsideBeta } from "../navigation";
import { SigmaLiveRules } from "../sigma-live-rules";
import { SigmaAdmissionPanel, useSigmaSources } from "../sigma-rules";
import { PluginSettingsForm } from "./plugin-settings-form";
import { PluginReadState, PluginSources } from "./plugin-sources";
import { PluginRadiusSources } from "./plugin-radius-sources";
import { moduleStatusText, pluginSilentAgents } from "./plugin-status";
import { useAgentSetup } from "./agent-state";
import { selectedDomain, withDomain } from "../domain-navigation";
import { fileAuditHref, fileAuditShare } from "../../plugins/file-audit/report";
import { auditStatus } from "../../plugins/file-audit/FileAuditCells";

const tabIds = ["resources", "overview", "connection", "checks", "admission", "reports"] as const;

/** Mounted only after the existing administration access gate has allowed this route. */
export function PluginPage({ pluginId, title }: { pluginId: string; title: string }) {
  const access = useEffectiveAccess();
  const sigmaPlugin = pluginId === "sli.sigma";
  const workstationPlugin = pluginId === "sli.workstations";
  const fileAudit = pluginId === "sli.file-audit";
  const radiusPlugin = pluginId === "sli.remote-access";
  const checkModule = pluginId === "sli.ad" || fileAudit || workstationPlugin;
  const location = useLocation();
  const navigate = useNavigate();
  const search = new URLSearchParams(location.searchStr);
  const requestedTab = search.get("tab");
  const tab = requestedTab === "settings" || requestedTab === "rules" ? "checks" : requestedTab;
  const focusSetting = tab === "checks" ? search.get("setting") ?? undefined : undefined;
  const client = useQueryClient();
  const { openModal, closeModal } = useOverlays();
  const { timeZone } = useTimeZone();
  const plugins = useQuery({ queryKey: ["plugins"], queryFn: api.plugins, refetchInterval: 5_000 });
  const item = plugins.isError ? undefined : plugins.data?.items.find((plugin) => plugin.plugin_id === pluginId);
  const reports = useQuery({ queryKey: ["report-v2", "catalog"], queryFn: api.reportsV2Catalog, enabled: !!item, staleTime: 30_000, retry: false });
  const outsideBeta = !!plugins.data && !plugins.isError && pluginOutsideBeta(pluginId, item, reports.data?.navigation?.modules_preview);
  const showTabs = !!item && !outsideBeta;
  const sigma = useSigmaSources(showTabs && sigmaPlugin);
  const settings = useQuery({ queryKey: ["plugin-settings", pluginId], queryFn: () => api.pluginSettings(pluginId), enabled: showTabs });
  const setup = useAgentSetup(Boolean(item && (access?.platform_owner || access?.capabilities.includes("access.manage"))));
  const canEdit = !!access && (access.platform_owner === true || access.subject.coarse_role === "admin");
  const canEditChecks = canEdit && !!(access?.platform_owner || access?.capabilities.includes("access.manage"));
  const change = useMutation({
    mutationFn: ({ item, enabled }: { item: PluginState; enabled: boolean }) => api.setPluginEnabled(item, enabled),
    onSuccess: (result) => {
      client.setQueryData<Awaited<ReturnType<typeof api.plugins>>>(["plugins"], current => current ? {
        ...current, items: current.items.map(plugin => plugin.plugin_id === result.item.plugin_id ? result.item : plugin),
      } : current);
      void client.invalidateQueries({ queryKey: ["plugins"] });
      void client.invalidateQueries({ queryKey: ["report-v2"] });
      void client.invalidateQueries({ queryKey: ["setup-status"] });
      void client.invalidateQueries({ queryKey: ["radius-plugin-sources"] });
    },
    onError: () => void client.invalidateQueries({ queryKey: ["plugins"] }),
  });
  const pluginReports = reports.data?.items.filter((report) => report.owner_id === pluginId
    && (!["sli.ad", "sli.file-audit", "sli.remote-access"].includes(pluginId) || navigationRedirect(`/report/${report.key}`, {})?.to !== "/")) ?? [];
  const hasChecks = checkModule || !!settings.data?.rules?.length
    || !!Object.keys(settings.data?.schema.properties ?? {}).length;
  const availableTabs = tabIds.filter((key) => {
    switch (key) {
      case "connection": return radiusPlugin;
      case "overview": return pluginId === "sli.ad" || pluginId === "sli.gpo"
        || (!sigmaPlugin && !radiusPlugin && !fileAudit && !workstationPlugin && (item?.source_count ?? item?.source_names?.length ?? 0) > 0);
      case "resources": return fileAudit;
      case "checks": return sigmaPlugin || hasChecks || settings.isError;
      case "admission": return sigma?.sources.isSuccess && sigma.sources.data.state === "available" && sigma.sources.data.sources.length > 0;
      case "reports": return hasChecks || pluginReports.length > 0 || reports.isError;
      default: return true;
    }
  });
  const activeTab = availableTabs.find((key) => key === tab) ?? availableTabs[0];
  const connection = activeTab === "connection";
  const overview = activeTab === "overview";
  const settingsActive = activeTab === "checks" && !sigmaPlugin;
  const domainPlugin = pluginId === "sli.ad" || pluginId === "sli.gpo";
  const pluginStatus = item ? t(item.enabled ? "plugins.enabled" : "plugins.status.disabled") : undefined;
  const silent = item && !setup.isError ? pluginSilentAgents(item, setup.data?.agent_collection) : [];
  const checkedAtUtc = setup.isError ? undefined : setup.data?.agent_collection?.checked_at_utc;
  const statusText = fileAudit ? silent.length && item ? moduleStatusText(item, timeZone, undefined, silent, checkedAtUtc) : pluginStatus
    : item ? moduleStatusText(item, timeZone, undefined, silent, checkedAtUtc) : undefined;
  const installStation = workstationPlugin && item?.status?.next_action === "install_workstation_agent";
  const toggleLabel = t(radiusPlugin ? "pluginPage.radius.toggle" : checkModule ? "pluginPage.checks.moduleEnabled" : "plugins.toggle");
  return <section className="sli-ds-report">
    <PageHeader title={title}
      subtitle={outsideBeta ? t("pluginPage.radius.betaUnavailable") : installStation && statusText
        ? <a href="/app/agents">{statusText}</a> : checkModule && statusText === pluginStatus ? undefined : statusText}
      actions={item && !outsideBeta ? <Switch label={toggleLabel}
        checked={item.enabled} disabled={!plugins.data?.can_manage || !canEdit || change.isPending || !item.installed || (!item.enabled && (!item.configured || item.component_runtime !== "stopped"))}
        onChange={enabled => {
          if (enabled) {
            change.mutate({ item, enabled });
            return;
          }
          openModal({
            title: t("plugins.confirmDisable", { name: title }),
            body: <p>{item.plugin_id === "sli.ad" ? t("plugins.disableAdImpact") : t("plugins.disableImpact", { name: title })}</p>,
            footer: <>
              <Button onClick={closeModal}>{t("agents.cancel")}</Button>
              <Button variant="primary" data-danger onClick={() => { closeModal(); change.mutate({ item, enabled: false }); }}>{t("plugins.disable")}</Button>
            </>,
          });
        }}>{radiusPlugin || checkModule ? item.enabled || radiusPlugin ? toggleLabel : t("pluginPage.checks.moduleDisabled") : null}</Switch> : undefined}/>
    <PluginReadState loading={plugins.isLoading} error={plugins.error} retry={() => void plugins.refetch()}/>
    {plugins.data && !plugins.isError && !item && !outsideBeta ? <p role="status">{t("plugins.error.notFound")}</p> : null}
    {change.error ? <p role="alert">{t(change.error instanceof ApiResponseError && change.error.code === "plugin_not_configured" ? "plugins.error.notConfigured"
      : change.error instanceof ApiResponseError && change.error.code === "plugin_revision_conflict" ? "plugins.error.revisionConflict" : "plugins.changeFailed")}</p> : null}
    {showTabs && sigmaPlugin && availableTabs.length === 1 ? <SigmaLiveRules/> : showTabs && activeTab ? <Tabs active={activeTab} onChange={(key) => {
      void navigate({ search: ((previous: Record<string, unknown>) => ({ ...previous, tab: key })) as never, replace: false });
    }} items={availableTabs.map((key) => ({ key, label: t(key === "admission" ? "security.sigma.list.admission" : `pluginPage.tab.${key}`) }))}>
      <TabList label={title}/><TabPanel>
        {activeTab === "resources" ? <PluginFileResources accessRevision={access?.evaluated_at_utc} timeZone={timeZone}/> : null}
        {connection || overview ? radiusPlugin ? <PluginRadiusSources/>
          : <PluginSources key={pluginId} pluginId={pluginId}
            sourceCount={item?.source_count ?? item?.source_names?.length}/> : null}
        {settingsActive ? <PluginReadState loading={settings.isLoading} error={settings.error}
          message={t("pluginPage.checks.loadFailed")} retry={() => void settings.refetch()}/> : null}
        {!sigmaPlugin && hasChecks && item && settings.data ? <div hidden={!settingsActive || settings.isError}>
          <PluginSettingsForm key={pluginId} data={settings.data} enabled={item.enabled} canEdit={canEditChecks && !change.isPending}
            active={settingsActive && !settings.isError} focusSetting={focusSetting}/>
        </div> : null}
        {activeTab === "checks" && sigmaPlugin ? <SigmaLiveRules/> : null}
        {activeTab === "admission" && sigma ? <SigmaAdmissionPanel {...sigma}/> : null}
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
