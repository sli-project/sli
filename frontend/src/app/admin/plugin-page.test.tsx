// @vitest-environment jsdom
import { chooseOption } from "../../../tests/select-option";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, createRootRoute, createRoute, createRouter, RouterProvider } from "@tanstack/react-router";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import userEvent from "@testing-library/user-event";
import ad from "../../../../config/plugin_settings_schema/sli.ad.settings.json";
import fileAudit from "../../../../config/plugin_settings_schema/sli.file-audit.settings.json";
import gpo from "../../../../config/plugin_settings_schema/sli.gpo.settings.json";
import remoteAccess from "../../../../config/plugin_settings_schema/sli.remote-access.settings.json";
import sigma from "../../../../config/plugin_settings_schema/sli.sigma.settings.json";
import workstations from "../../../../config/plugin_settings_schema/sli.workstations.settings.json";
import workspaceDeclarations from "../../../../server-dotnet/src/Sli.Server/Workspace/declarations.json";
import { api, type AgentCollectionHealth, type PluginState } from "../../api/client";
import type { PluginSettings, SettingsSchema } from "../../api/plugin-settings-types";
import type { SigmaLiveRule } from "../../api/sigma-types";
import { OverlayProvider } from "../../design-system";
import { localeRuntime, setLocale, t } from "../../i18n";
import { navigationBeforeLoad } from "../navigation";
import { createAdminPlaceholderRoutes } from "./navigation-pages";
import { PluginPage } from "./plugin-page";
import { PluginsRoute } from "./plugins";
import { validSetting } from "./plugin-settings-model";
import { WorkstationRule } from "./plugin-workstation-rule";
import type { WorkstationLogonPolicy } from "./workstation-hours-model";

const access = vi.hoisted(() => ({ subject: { coarse_role: "admin" }, platform_owner: true, capabilities: ["access.manage", "operations.view"], reports: [] }));
vi.mock("../App", () => ({ useEffectiveAccess: () => access, useTimeZone: () => ({ timeZone: "UTC" }) }));

const original = () => ({ plugin_id: ad.plugin_id, schema: ad.settings, rules: [
    { rule_id: "live_spray", name: "pluginPage.checks.liveSprayLabel", settings: [], core_settings: [], problem: { rule_code: "semantic.qw.password-spray" } },
    { rule_id: "live_brute", name: "pluginPage.checks.liveBruteLabel", settings: [], core_settings: [], problem: { rule_code: "semantic.qw.password-brute-force" } },
    ...ad.rules,
  ], sources: {},
  values: Object.fromEntries(Object.entries(ad.settings.properties).map(([key, node]) => [key, node.default])) }) as PluginSettings;
let settings: PluginSettings;
let requests: Array<{ path: string; method: string; body?: { key: string; value: unknown } }>;
let rejectKey = "";
let denySettings = false;
let sigmaEnabled = true;
let hasSigmaSource = true;
let sigmaRulesAvailable = true;
let sigmaReadFailed = false;
let sigmaMatches = 4;
let sigmaRule: Pick<SigmaLiveRule, "rule_id" | "title">;
let radiusSources: Array<{ source_instance_id: string; source_state: string }>;
let client: QueryClient;
let pluginStates: Record<string, Partial<PluginState>>;
let agentCollection: AgentCollectionHealth | undefined;
let setupDomains: Array<{ fqdn: string; is_archived?: boolean }>;
let workingTimeSet: boolean;
let controlsFailed: boolean;
let controlsWait: Promise<void> | null;
let platformFailed: boolean;
let platformWait: Promise<void> | null;
let controlsFleet: Array<{ station_id: string; display_name: string | null; host_name: string | null; domain_id: number | null; ou_dn: string | null }>;
let setupSources: Array<{ pack_id: string; enabled: boolean; data_state: string;
  instances?: Array<{ source_instance_id: string; last_data_utc: string | null; data_state: string }> }>;
const plugin = (plugin_id: string) => ({ plugin_id, installed: true, configured: plugin_id !== "sli.remote-access", enabled: plugin_id !== "sli.remote-access",
  component_runtime: "running", revision: 7, last_data_at_utc: null,
  status: { state: plugin_id === "sli.remote-access" ? "disabled" : plugin_id === "sli.sigma" ? "no_sources" : "waiting",
    reason: plugin_id === "sli.sigma" ? "no_sources" : undefined,
    next_action: plugin_id === "sli.sigma" ? "connect_sigma_events" : undefined,
    last_data_at: null, error_at: null, error_object: null }, ...pluginStates[plugin_id] });

beforeEach(() => {
  settings = original(); requests = []; rejectKey = ""; denySettings = false; radiusSources = []; sigmaEnabled = true;
  pluginStates = {}; setupSources = []; agentCollection = undefined;
  setupDomains = [{ fqdn: "example.test" }]; workingTimeSet = true;
  controlsFailed = false;
  controlsWait = null;
  platformFailed = false;
  platformWait = null;
  controlsFleet = [
    { station_id: "fixture-station", display_name: "Desk 01", host_name: "desk-01.example.test", domain_id: 1, ou_dn: "OU=Sales,DC=example,DC=test" },
    { station_id: "ws-014", display_name: "WS-014", host_name: "ws-014.example.test", domain_id: 1, ou_dn: "OU=Dispatch,OU=Warehouse,DC=example,DC=test" },
  ];
  hasSigmaSource = true; sigmaRulesAvailable = true; sigmaReadFailed = false; sigmaMatches = 4;
  sigmaRule = { rule_id: "7b449a5e-1db5-4dd0-a2dc-4e3a67282538", title: "Hidden Local User Creation" };
  access.subject.coarse_role = "admin"; access.platform_owner = true;
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  vi.stubGlobal("fetch", vi.fn(async (path: string, options?: RequestInit) => {
    const method = options?.method ?? "GET";
    const body = options?.body ? JSON.parse(String(options.body)) : undefined;
    requests.push({ path, method, body });
    const json = (value: unknown, status = 200) => new Response(JSON.stringify(value), { status, headers: { "Content-Type": "application/json" } });
    if (path.endsWith("/settings")) {
      if (denySettings) return json({ error: "forbidden" }, 403);
      if (method === "PUT") {
        if (body.key === rejectKey) return json({ error: "invalid_plugin_setting_value", detail: "private-error-marker" }, 400);
        settings.values[body.key] = body.value;
        return json({ plugin_id: settings.plugin_id, key: body.key, value: body.value });
      }
      if (path === `/api/plugins/${settings.plugin_id}/settings`) return json(settings);
      const declaration = [gpo, workstations, fileAudit, remoteAccess, sigma].find((item) => path === `/api/plugins/${item.plugin_id}/settings`);
      return declaration ? json({ plugin_id: declaration.plugin_id, schema: declaration.settings, rules: declaration.rules.map(rule => ({
        ...rule, problem: rule.rule_id === "file-audit.broad-write" ? { rule_code: "semantic.qw.file-acl-broad-write" }
          : rule.rule_id === "file-audit.mass-write" ? { rule_code: "semantic.qw.file-ransom", file_check: "write" }
          : rule.rule_id === "file-audit.mass-delete" ? { rule_code: "semantic.qw.file-ransom", file_check: "delete" }
          : rule.rule_id === "C02" ? { rule_code: "semantic.qw.workstation-local-admin" } : null,
      })), values: {}, sources: {} })
        : json({ error: "plugin_not_found" }, 404);
    }
    if (path === "/api/v1/plugins") return json({ items: ["sli.ad", "sli.gpo", "sli.workstations", "sli.file-audit", "sli.remote-access", "sli.sigma"].map(plugin), can_manage: true });
    if (path === "/api/v1/plugins/sli.ad") return json({ item: { ...plugin("sli.ad"), enabled: false } });
    if (path === "/api/v1/operations/plugins/sli.remote-access") return json({ item: { observed: { status: "ok", sources: radiusSources } } });
    if (path === "/api/v1/setup/status") return json({ agent_collection: agentCollection, sources: setupSources, domains: [
      { fqdn: "one.example.invalid", observed_at_utc: "2026-10-29T01:00:00Z" }, { fqdn: "two.example.invalid", observed_at_utc: null },
    ], domain_controllers: [{ hostname: "DC-01", domain: "one.example.invalid", enabled: true }, { hostname: "DC-02", domain: "two.example.invalid", enabled: true }] });
    if (path === "/api/v1/admin/agents") return json({ items: [] });
    if (path === "/api/v1/setup/domains") return json({ items: setupDomains });
    if (path === "/api/v1/domains") return json({ items: [{ id: 1, display_name: "example.test" }] });
    if (path.startsWith("/api/v2/reports/ad.users.v2/data?")) return json({
      items: [{ display_name: "Irina Petrova", sam: "i.petrova", sid: "S-1-5-21-100000001-200000002-300000003-1202" }],
    });
    if (path.startsWith("/api/v2/reports/security.problems/data?")) {
      const code = new URL(path, "https://example.test").searchParams.get("rule_code");
      const count = code === "semantic.qw.workstation-local-admin" ? 3 : code === "semantic.qw.file-acl-broad-write" ? 4 : path.includes("file_check=write") ? 1
        : code === "semantic.qw.password-spray" ? 2 : code === "semantic.qw.password-brute-force" ? 9 : 0;
      return json({ state: count ? "ok" : "empty", filtered_count: count });
    }
    if (path.startsWith("/api/v2/reports/workstations.overview/controls?")) {
      if (controlsWait) await controlsWait;
      if (controlsFailed) return json({ error: "controls_unavailable" }, 500);
      return json({
        state: "ok",
        posture_summary: {},
        fleet_posture: controlsFleet,
        remote_sessions: [],
        fleet_software: [],
        unwanted_categories: [],
        folder_audits: {},
        hardware_usb: {},
        promoted_signals: [],
      });
    }
    if (path.startsWith("/api/v2/reports/workstations.overview/data?")) return json({
      items: [{ station_id: "fixture-station", display_name: "Desk 01" }],
    });
    if (path === "/api/v1/platform-settings") {
      if (platformWait) await platformWait;
      if (platformFailed) return json({ error: "platform_unavailable" }, 500);
      return json({ items: workingTimeSet ? [{ key: "security.working_time",
        value: JSON.stringify({ weekdays: [0, 1, 2, 3, 4], start: "09:00", end: "18:00", timezone: "UTC" }) }] : [] });
    }
    if (path.startsWith("/api/v2/reports/file-audit.audit-state/data?")) return json({
      state: "ok", coverage: { audit_resources: { servers: 1, audited: 1, shares: 6 } },
      items: [{ id: "fixture-share", source_name: "fixture-server", share_label: "Finance", audit_state: "enabled",
        agent_id: "fixture-agent", source_instance_id: "fixture-source", collection_scope_id: "fixture-scope" }],
      metrics: [], limitations: [], series: {}, filter_options: {},
    });
    if (path === "/api/v1/admin/agents/file-audit/accounts") return json({
      items: [{ sid: "S-1-5-21-100000001-200000002-300000003-1201", name: "EXAMPLE\\Backup Operators" }],
    });
    if (path === "/api/v2/reports") return json({ contract_id: "sli.report-catalog.v2", items: [
      { key: "ad.infrastructure", title: "Состояние домена", description: "Каталог", section: "active-directory", section_title: "AD", owner_id: "sli.ad" },
      { key: "ad.gpo.v2", title: "Политики", description: "GPO", section: "active-directory", section_title: "AD", owner_id: "sli.gpo" },
      ...workspaceDeclarations.reports.filter(({ key }) => ["workstations.logons", "workstations.processes", "workstations.usb"].includes(key)),
      { key: "workstations.protection", title: "Защита", description: "Последний снимок Defender независимо от периода и события изменений за период.", section: "workstations", section_title: "Workstations", owner_id: "sli.workstations" },
    ] });
    if (path === "/api/v1/semantic/sigma-rules") return json({ state: "available", sources: hasSigmaSource ? [{
      installation_id: "00000000-0000-0000-0000-000000000001", plugin_id: "sli.windows.ad-dc",
      source_instance_id: "fixture-source", source_generation: "fixture-generation", collection_scope_id: "",
    }] : [] });
    if (path === "/api/v1/semantic/sigma-live-rules") {
      if (sigmaReadFailed) return json({ error: "unexpected_error" }, 503);
      if (!sigmaRulesAvailable) return json({ rules: [] });
      if (method === "POST") sigmaEnabled = body.enabled;
      return json({ rules: [{ ...sigmaRule, level: "high", author: "SigmaHQ", license: "DRL-1.1",
        source_uri: "https://example.test/rule", enabled: sigmaEnabled, matches_24h: sigmaMatches }] });
    }
    throw new Error(`Unexpected request ${method} ${path}`);
  }));
});
afterEach(() => { history.replaceState(null, "", location.pathname); cleanup(); client?.clear(); setLocale("ru"); vi.restoreAllMocks(); vi.unstubAllGlobals(); });
function mount(pluginId = "sli.ad", search = location.search) {
  client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  const routeTree = createRootRoute({
    component: () => <PluginPage pluginId={pluginId} title={pluginId === "sli.ad" ? "Active Directory" : pluginId}/>,
  });
  const router = createRouter({ routeTree, history: createMemoryHistory({ initialEntries: ["/" + search] }) });
  const view = render(<QueryClientProvider client={client}><OverlayProvider><RouterProvider router={router}/></OverlayProvider></QueryClientProvider>);
  return { router, unmount: view.unmount };
}
async function openSettings() {
  fireEvent.click(await screen.findByRole("tab", { name: t("pluginPage.tab.checks") }));
  return screen.findByRole("spinbutton", { name: t("plugins.sli.ad.settings.ad.inactivity_days.label") });
}
const writes = () => requests.filter((request) => request.method === "PUT");

it("keeps the domain and restores plugin tabs through history and copied URLs", async () => {
  const { router, unmount } = mount("sli.ad", "?domain=7&tab=overview");
  expect(await screen.findByRole("tab", { name: t("pluginPage.tab.overview"), selected: true })).toBeTruthy();
  fireEvent.click(screen.getByRole("tab", { name: t("pluginPage.tab.reports") }));
  await screen.findByRole("tab", { name: t("pluginPage.tab.reports"), selected: true });
  const copiedSearch = router.state.location.searchStr;
  expect(Object.fromEntries(new URLSearchParams(copiedSearch))).toEqual({ domain: "7", tab: "reports" });

  router.history.back();
  await screen.findByRole("tab", { name: t("pluginPage.tab.overview"), selected: true });
  router.history.forward();
  await screen.findByRole("tab", { name: t("pluginPage.tab.reports"), selected: true });

  unmount();
  mount("sli.ad", copiedSearch);
  expect(await screen.findByRole("tab", { name: t("pluginPage.tab.reports"), selected: true })).toBeTruthy();
});

it("falls back to the first visible plugin tab for an unknown tab", async () => {
  mount("sli.ad", "?tab=unrecognized");
  expect(await screen.findByRole("tab", { name: t("pluginPage.tab.overview"), selected: true })).toBeTruthy();
});

it.each(["settings", "rules", "checks"])("opens Checks from ?tab=%s", async (tab) => {
  history.replaceState(null, "", `?tab=${tab}`);
  settings.values["ad.password_max_age_days"] = 157;
  settings.values["ad.inactivity_days"] = 103;
  settings.values["windows_auth.distributed_min_sources"] = 8;
  mount();
  expect(await screen.findByRole("tab", { name: "Проверки", selected: true })).toBeTruthy();
  expect(screen.queryByRole("tab", { name: /Настройки|Правила/ })).toBeNull();
  expect(await screen.findByRole("spinbutton", { name: t("plugins.sli.ad.settings.ad.password_max_age_days.label") })).toHaveProperty("value", "157");
  expect(screen.getByRole("spinbutton", { name: t("plugins.sli.ad.settings.ad.inactivity_days.label") })).toHaveProperty("value", "103");
  expect(screen.getByRole("spinbutton", { name: t("plugins.sli.ad.settings.windows_auth.distributed_min_sources.label") })).toHaveProperty("value", "8");
  expect(screen.queryByText(t("plugins.sli.ad.settings.reports.domain_fqdn.label"))).toBeNull();
});

it("follows Open from All modules through the beta guard to Sigma checks and version admission", async () => {
  vi.spyOn(window, "scrollTo").mockImplementation(() => undefined);
  const root = createRootRoute({ beforeLoad: ({ location }) => navigationBeforeLoad(location) });
  const router = createRouter({
    basepath: "/app", history: createMemoryHistory({ initialEntries: ["/app/plugins"] }),
    routeTree: root.addChildren([
      createRoute({ getParentRoute: () => root, path: "/plugins", component: PluginsRoute }),
      ...createAdminPlaceholderRoutes(root),
    ]),
  });
  client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><OverlayProvider><RouterProvider router={router}/></OverlayProvider></QueryClientProvider>);
  const row = await screen.findByRole("row", { name: /Sigma/ });
  const link = within(row).getByRole("link", { name: t("plugins.open") }) as HTMLAnchorElement;
  router.history.push(link.pathname);
  expect(await screen.findByRole("heading", { name: "Sigma" })).toBeTruthy();
  expect(await screen.findByRole("tab", { name: t("pluginPage.tab.checks"), selected: true })).toBeTruthy();
  expect(await screen.findByRole("row", { name: /Создание скрытого локального пользователя/ })).toBeTruthy();
  fireEvent.click(screen.getByRole("tab", { name: t("security.sigma.list.admission") }));
  expect(await screen.findByLabelText(t("security.sigma.list.source"))).toBeTruthy();
  expect(requests.filter(({ path }) => path === "/api/v1/semantic/sigma-rules")).toHaveLength(1);
  expect(router.history.location.href).toBe("/app/admin/plugins/sli.sigma?tab=admission");
});

it.each(["", "?tab=admission"])("shows only live checks without Sigma sources (%s)", async (search) => {
  hasSigmaSource = false;
  mount("sli.sigma", search);
  expect(await screen.findByRole("row", { name: /Создание скрытого локального пользователя/ })).toBeTruthy();
  expect(requests.some(({ path }) => path === "/api/v1/semantic/sigma-rules")).toBe(true);
  expect(screen.queryByRole("tablist")).toBeNull();
  expect(screen.queryByText(t("security.sigma.list.admission"))).toBeNull();
  expect(screen.queryByText(t("state.unavailable.title"))).toBeNull();
});

it("opens Sigma Checks from the old Rules link and shows what each rule detects", async () => {
  history.replaceState(null, "", "?tab=rules");
  mount("sli.sigma");
  expect(await screen.findByRole("tab", { name: t("pluginPage.tab.checks"), selected: true })).toBeTruthy();
  expect(screen.queryByRole("tab", { name: t("pluginPage.tab.rules") })).toBeNull();
  const row = await screen.findByRole("row", { name: /Создание скрытого локального пользователя/ });
  expect(screen.queryByRole("tab", { name: "Обзор" })).toBeNull();
  expect(within(row).getByText("4")).toBeTruthy();
  expect(within(row).queryByText(/SigmaHQ|DRL-1.1/)).toBeNull();
  const toggle = within(within(row).getAllByRole("cell")[0]).getByRole("switch", { checked: true });
  fireEvent.click(toggle);
  // Clicking the switch does not simultaneously open the DetailDrawer.
  const confirmModal = screen.getByRole("dialog", { name: t("plugins.disable") });
  expect(screen.queryByRole("dialog", { name: "Создание скрытого локального пользователя" })).toBeNull();
  expect(confirmModal.textContent).toContain("Создание скрытого локального пользователя");
  const disableBtn = within(confirmModal).getByRole("button", { name: t("plugins.disable") });
  expect(disableBtn.hasAttribute("data-danger")).toBe(true);
  fireEvent.click(disableBtn);
  await waitFor(() => expect(within(row).getByRole("switch", { checked: false })).toHaveProperty("disabled", false));
  expect(requests.filter((request) => request.method === "POST")).toEqual([{
    path: "/api/v1/semantic/sigma-live-rules", method: "POST",
    body: { rule_id: "7b449a5e-1db5-4dd0-a2dc-4e3a67282538", enabled: false },
  }]);
  fireEvent.click(within(row).getByRole("button", { name: "Создание скрытого локального пользователя" }));
  const card = screen.getByRole("dialog");
  expect(within(card).getByText(t("security.sigma.live.detection.hiddenUser"))).toBeTruthy();
  expect(within(card).getByText("Hidden Local User Creation")).toBeTruthy();
  expect(within(card).getByText("SigmaHQ")).toBeTruthy();
  expect(within(card).getByText("DRL-1.1")).toBeTruthy();
});

it("hides the Sigma matches column while all counts are zero", async () => {
  sigmaMatches = 0;
  mount("sli.sigma");
  fireEvent.click(await screen.findByRole("tab", { name: t("pluginPage.tab.checks") }));
  expect(await screen.findByRole("row", { name: /Создание скрытого локального пользователя/ })).toBeTruthy();
  expect(screen.queryByRole("columnheader", { name: t("security.sigma.live.matches") })).toBeNull();
});

it.each([
  { locale: "ru" as const, rule_id: "ffa6861c-4461-4f59-8a41-578c39f3f23e", original: "LSASS Dump Keyword In CommandLine",
    title: "Возможный дамп LSASS по командной строке", prerequisite: /с контроллеров домена.*Security 4688.*командной строкой/,
    meaning: /не подтверждает создание дампа/ },
  { locale: "en" as const, rule_id: "ffa6861c-4461-4f59-8a41-578c39f3f23e", original: "LSASS Dump Keyword In CommandLine",
    title: "Possible LSASS Dump in Command Line", prerequisite: /Security 4688.*domain controllers.*command line/,
    meaning: /does not confirm that a dump was created/ },
  { locale: "ru" as const, rule_id: "89ca78fd-b37c-4310-b3d3-81a023f83936", original: "Schtasks Creation Or Modification With SYSTEM Privileges",
    title: "Создание или изменение задания от имени SYSTEM", prerequisite: /с контроллеров домена.*Security 4688.*командной строкой/,
    meaning: /не подтверждает успешное изменение задания/ },
  { locale: "en" as const, rule_id: "89ca78fd-b37c-4310-b3d3-81a023f83936", original: "Schtasks Creation Or Modification With SYSTEM Privileges",
    title: "Scheduled Task Creation or Modification as SYSTEM", prerequisite: /Security 4688.*domain controllers.*command line/,
    meaning: /does not confirm that the task was created or changed/ },
])("explains the $locale process rule $rule_id and keeps its existing toggle", async ({ locale, rule_id, original, title, prerequisite, meaning }) => {
  setLocale(locale);
  sigmaRule = { rule_id, title: original };
  mount("sli.sigma");
  expect(await screen.findByRole("tab", { name: t("pluginPage.tab.checks"), selected: true })).toBeTruthy();
  const row = await within(screen.getByRole("tabpanel")).findByRole("row", { name: new RegExp(title) });
  fireEvent.click(within(row).getByRole("button", { name: title }));
  const card = screen.getByRole("dialog", { name: title });
  expect(within(card).getByText(prerequisite)).toBeTruthy();
  expect(within(card).getByText(meaning)).toBeTruthy();
  expect(within(card).getByRole("link", { name: original }).getAttribute("href")).toBe("https://example.test/rule");
  fireEvent.click(within(card).getByRole("button", { name: t("drawer.close") }));
  fireEvent.click(within(row).getByRole("switch", { checked: true }));
  fireEvent.click(within(screen.getByRole("dialog", { name: t("plugins.disable") })).getByRole("button", { name: t("plugins.disable") }));
  await waitFor(() => expect(within(row).getByRole("switch", { checked: false })).toHaveProperty("disabled", false));
  expect(requests.filter((request) => request.method === "POST")).toEqual([{
    path: "/api/v1/semantic/sigma-live-rules", method: "POST", body: { rule_id, enabled: false },
  }]);
});

it.each([
  ["en", "KrbRelayUp Service Installation on a Domain Controller"],
  ["ru", "Установка службы KrbRelayUp на контроллере"],
] as const)("enables a localized pilot rule from its off switch (%s)", async (locale, title) => {
  setLocale(locale);
  sigmaEnabled = false;
  sigmaRule = { rule_id: "e97d9903-53b2-41fc-8cb9-889ed4093e80", title: "KrbRelayUp Service Installation" };
  mount("sli.sigma");
  await screen.findByRole("tab", { name: t("pluginPage.tab.checks"), selected: true });
  const row = await within(screen.getByRole("tabpanel")).findByRole("row", { name: new RegExp(title) });
  fireEvent.click(within(row).getByRole("button", { name: title }));
  const card = await screen.findByRole("dialog", { name: title });
  expect(within(card).getByText(/7045.*KrbSCM/)).toBeTruthy();
  expect(within(card).getByRole("link", { name: sigmaRule.title })).toBeTruthy();
  fireEvent.click(within(card).getByRole("button", { name: t("drawer.close") }));
  fireEvent.click(within(row).getByRole("switch", { checked: false }));
  await waitFor(() => expect(within(row).getByRole("switch", { checked: true })).toHaveProperty("disabled", false));
  expect(requests.filter(request => request.method === "POST")).toEqual([{
    path: "/api/v1/semantic/sigma-live-rules", method: "POST", body: { rule_id: sigmaRule.rule_id, enabled: true },
  }]);
});

it("keeps the directory source inventory on the AD Overview tab", async () => {
  setupSources = [
    { pack_id: "sli.windows.ad-dc", enabled: true, data_state: "fresh", instances: [
      { source_instance_id: "DC-01", data_state: "fresh", last_data_utc: "2026-11-28T09:30:00Z" },
    ] },
    { pack_id: "sli.windows.ad-context", enabled: true, data_state: "fresh", instances: [
      { source_instance_id: "example.test", data_state: "never", last_data_utc: null },
      { source_instance_id: "workstations.invalid", data_state: "never", last_data_utc: null },
    ] },
  ];
  mount("sli.ad");
  expect(await screen.findByRole("tab", { name: "Обзор", selected: true })).toBeTruthy();
  expect(screen.queryByRole("tab", { name: "Подключение" })).toBeNull();
  const table = await screen.findByRole("table");
  expect(within(table).getAllByRole("columnheader").map(cell => cell.textContent)).toEqual(["Источник", "Что поступает", "Последние данные"]);
  expect(within(table).getByRole("row", { name: /DC-01.+09:30/ })).toBeTruthy();
  expect(within(table).getByRole("row", { name: /example.test.+Не собрано/ })).toBeTruthy();
  expect(within(within(table).getByRole("row", { name: /example.test.+Не собрано/ }))
    .getByText(t("pluginPage.directoryData"))).toBeTruthy();
  expect(screen.queryByText("workstations.invalid")).toBeNull();
});

it("shows the Group Policy sources as the same table as AD and has no Connection tab", async () => {
  const id = "sli.gpo";
  setupSources = [{ pack_id: "sli.windows.ad-context", enabled: true, data_state: "fresh", instances: [
    { source_instance_id: "example.test", data_state: "fresh", last_data_utc: "2026-11-28T09:30:00Z" },
  ] }];
  mount(id);
  expect(await screen.findByRole("switch", { name: t("plugins.toggle"), checked: true })).toHaveProperty("disabled", false);
  expect(await screen.findByRole("tab", { name: "Обзор", selected: true })).toBeTruthy();
  expect(screen.queryByRole("tab", { name: "Подключение" })).toBeNull();
  const table = await screen.findByRole("table");
  expect(within(table).getAllByRole("columnheader").map(cell => cell.textContent)).toEqual(["Источник", "Что поступает", "Последние данные"]);
  expect(within(table).getByRole("row", { name: /example.test.+09:30/ })).toBeTruthy();
  expect(screen.queryByRole("link", { name: /Домены и контроллеры/ })).toBeNull();
  await waitFor(() => expect(client.getQueryState(["plugin-settings", id])?.status).toBe("success"));
  expect(screen.queryByRole("tab", { name: "Проверки" })).toBeNull();
  expect(screen.queryByRole("tab", { name: "Правила" })).toBeNull();
  expect(await screen.findByRole("tab", { name: "Отчёты" })).toBeTruthy();
});

it("names the silent file-server agent and links straight to the shared-folder audit", async () => {
  agentCollection = {
    state: "error", checked_at_utc: "2026-11-28T10:00:00Z", active_agents: 1, current_agents: 0,
    items: [{
      id: "fixture-agent", host_id: "fixture-host", name: "fixture-server", domains: ["example.test"], href: "/app/agents",
      state: "error", connection: "online", last_seen: "2026-11-28T10:00:00Z", last_packet_at: null,
      policy_revision: 1, applied_policy_revision: 1,
      modules: [{ module_id: "sli.file-audit", channels: [{
        channel: null, state: "error", failure_reason: "packet_missing",
        last_packet_at: null, last_import_at: null, import_lag_seconds: null, budget_seconds: 300,
      }] }],
    }],
  };
  mount("sli.file-audit");
  const resources = t("file-audit.resources.summary", { audited: 1, shares: 6 });
  expect(await screen.findByText(t("plugins.status.checkAgent", { name: "fixture-server" }), { selector: "header p" })).toBeTruthy();
  expect(screen.getByRole("tab", { name: "Ресурсы", selected: true })).toBeTruthy();
  expect(await within(screen.getByRole("tabpanel")).findByText(resources)).toBeTruthy();
  const row = within(screen.getByRole("tabpanel")).getByRole("row", { name: /fixture-server.*Finance/ });
  const share = within(row).getByRole("link", { name: "Finance" });
  expect(new URL(share.getAttribute("href")!, "https://example.test").searchParams.get("share"))
    .toBe(JSON.stringify(["fixture-agent", "fixture-source", "fixture-scope"]));
  expect(within(screen.getByRole("tabpanel")).getByRole("link", { name: "Открыть аудит общих папок" }).getAttribute("href"))
    .toBe("/app/report/file-audit.overview?tab=audit-state");
  expect(screen.queryByRole("tab", { name: t("pluginPage.tab.connection") })).toBeNull();
  expect(screen.queryByRole("tab", { name: "Обзор" })).toBeNull();
  expect(requests.some((request) => request.path === "/api/v1/admin/agents")).toBe(false);
});

it("searches for AD accounts by name and saves only the selected SID", async () => {
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} });
  vi.stubGlobal("CSS", { ...globalThis.CSS, escape: (value: string) =>
    Array.from(value, character => "\\" + character.codePointAt(0)!.toString(16) + " ").join("") });
  mount("sli.file-audit");
  fireEvent.click(await screen.findByRole("tab", { name: "Проверки" }));
  await userEvent.click(await screen.findByRole("button", { name: "+ Добавить" }));
  const picker = await screen.findByRole("combobox", { name: t("pluginPage.checks.searchAccounts") });
  const user = userEvent.setup();
  await user.type(picker, "Backup");
  await user.click(await screen.findByRole("option", { name: "EXAMPLE\\Backup Operators" }));
  expect(await screen.findByRole("button", { name: t("filters.remove", { label: "EXAMPLE\\Backup Operators" }) })).toBeTruthy();
  await user.click(screen.getByRole("button", { name: t("platformSettings.save") }));
  await waitFor(() => expect(writes()).toEqual([{
    path: "/api/plugins/sli.file-audit/settings", method: "PUT",
    body: { key: "file_audit.excluded_accounts", value: ["S-1-5-21-100000001-200000002-300000003-1201"] },
  }]));
});

it("T67: shows type-to-search hint instead of 'No matches' before typing in exclusions picker", async () => {
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} });
  vi.stubGlobal("CSS", { ...globalThis.CSS, escape: (value: string) =>
    Array.from(value, character => "\\" + character.codePointAt(0)!.toString(16) + " ").join("") });
  mount("sli.file-audit");
  fireEvent.click(await screen.findByRole("tab", { name: "Проверки" }));
  await userEvent.click(await screen.findByRole("button", { name: "+ Добавить" }));
  await screen.findByRole("combobox", { name: t("pluginPage.checks.searchAccounts") });
  expect(screen.queryByText(t("filters.no_matches"))).toBeNull();
  expect(await screen.findByText(/Введите не менее 2 символов/i)).toBeTruthy();
});

it("shows the workstation state consistently even when the legacy source pack is disabled", async () => {
  setupSources = [{ pack_id: "sli.windows.workstations", enabled: false, data_state: "unavailable" }];
  pluginStates["sli.workstations"] = { source_count: 0, source_names: [], status: {
    state: "no_sources", reason: "no_sources", next_action: "install_workstation_agent",
    last_data_at: null, error_at: null, error_object: null,
  } };
  mount("sli.workstations");
  const expected = "Включён · Нет подключённых источников · Установите агент SLI на рабочую станцию";
  const header = await screen.findByText(expected, { selector: "header p a" });
  expect(screen.queryByRole("tab", { name: "Подключение" })).toBeNull();
  expect(header).toBeTruthy();
  expect(screen.queryByRole("tab", { name: "Обзор" })).toBeNull();
  expect(screen.getByRole("tab", { name: "Проверки", selected: true })).toBeTruthy();
  expect(screen.getByRole("link", { name: expected }).getAttribute("href")).toBe("/app/agents");
});

it("counts a workstation with an agent before it has collection", async () => {
  pluginStates["sli.workstations"] = { source_count: 1, source_names: ["fixture-workstation"], status: {
    state: "no_sources", reason: "no_collection", next_action: null,
    last_data_at: null, error_at: null, error_object: null,
  } };
  mount("sli.workstations");
  expect(await screen.findByText("Включён · 1 компьютер подключён", { selector: "header p" })).toBeTruthy();
  expect(screen.queryByRole("tab", { name: "Обзор" })).toBeNull();
  expect(screen.queryByRole("tab", { name: "Подключение" })).toBeNull();
});

it("shows one VPN availability line and hides controls for an unconfigured installation", async () => {
  mount("sli.remote-access");
  expect(await screen.findByText(t("pluginPage.radius.betaUnavailable"))).toBeTruthy();
  expect(screen.queryByRole("switch")).toBeNull();
  expect(screen.queryByRole("list")).toBeNull();
  expect(screen.queryByRole("tablist")).toBeNull();
  expect(requests.some(request => request.path === "/api/v1/operations/plugins/sli.remote-access")).toBe(false);
});

it("keeps the workstation protection report link without a description paragraph", async () => {
  mount("sli.workstations");
  fireEvent.click(await screen.findByRole("tab", { name: t("pluginPage.tab.reports") }));
  const panel = screen.getByRole("tabpanel");
  expect(within(panel).getByRole("link", { name: "Защита" }).getAttribute("href")).toBe("/app/report/workstations.protection");
  expect(within(panel).queryByText(/Последний снимок Defender/)).toBeNull();
  expect(panel.textContent).not.toMatch(/Время снимка|неизвестные флаги/);
});

it.each(["ru", "en"] as const)("lists the workstation reports without methodology copy in %s", async (locale) => {
  setLocale(locale);
  mount("sli.workstations");
  fireEvent.click(await screen.findByRole("tab", { name: t("pluginPage.tab.reports") }));
  const panel = screen.getByRole("tabpanel");
  for (const key of ["workstations.logons", "workstations.processes", "workstations.usb"]) {
    const link = panel.querySelector(`a[href="/app/report/${key}"]`);
    expect(link).not.toBeNull();
    expect(link?.closest("li")?.querySelector("p")).toBeNull();
  }
});

it.each(["sli.file-audit", "sli.workstations"].flatMap(id => [true, false].map(set => [id, set] as const)))(
  "%s links to shared working hours (configured: %s)", async (id, set) => {
  workingTimeSet = set;
  mount(id);
  fireEvent.click(await screen.findByRole("tab", { name: t("pluginPage.tab.checks") }));
  const panel = screen.getByRole("tabpanel");
  expect((await within(panel).findByRole("link", { name: set ? "Рабочее время: Пн–Пт 09:00–18:00" : "Рабочее время не задано" })).getAttribute("href"))
    .toBe("/app/settings#working-time");
  expect(panel.textContent).not.toMatch(/На этой вкладке нет настроек|Откройте «Подключение»/);
});

it.each(["sli.ad", "sli.file-audit", "sli.workstations"])("%s only counts checks with a problem selector", async id => {
  mount(id);
  fireEvent.click(await screen.findByRole("tab", { name: "Проверки" }));
  const checks = await screen.findByRole("list", { name: "Проверки" });
  const rows = within(checks).getAllByRole("listitem");
  if (id === "sli.ad") {
    expect(rows.find(row => /Перебор паролей.*5.*10 мин/.test(row.textContent ?? ""))).toBeTruthy();
    expect(requests.some(item => item.path.includes("rule_code=password_age"))).toBe(false);
    const brute = await within(checks).findByRole("link", { name: "Открытых проблем: 9" });
    expect(brute.closest('[role="listitem"]')?.textContent).toMatch(/10.*10 мин/);
    expect(brute.getAttribute("href")).toContain("rule_code=semantic.qw.password-brute-force");
    expect(within(checks).getByRole("spinbutton", { name: "Максимальный возраст пароля, дней" })).toHaveProperty("value", "180");
    expect(within(checks).getByRole("spinbutton", { name: "Порог неактивности, дней" })).toHaveProperty("value", "90");
  }
  if (id === "sli.workstations") {
    const link = await within(checks).findByRole("link", { name: "Открытых проблем: 3" });
    expect(link.closest('[role="listitem"]')?.textContent).toContain("Новый локальный администратор");
    expect(link.getAttribute("href")).toContain("rule_code=semantic.qw.workstation-local-admin");
  }
  if (id === "sli.file-audit") {
    const acl = await within(checks).findByRole("link", { name: "Открытых проблем: 4" });
    expect(acl.getAttribute("href")).toContain("rule_code=semantic.qw.file-acl-broad-write");
    expect((await within(checks).findByRole("link", { name: "Открытых проблем: 1" })).getAttribute("href")).toContain("file_check=write");
    expect((await within(checks).findByText("Открытых проблем: 0")).closest("a")).toBeNull();
    expect(rows.find(row => row.textContent?.includes("Прочитано"))?.textContent).not.toMatch(/Открытых проблем/);
    expect(requests.filter(item => item.path.includes("/security.problems/data?"))).toHaveLength(3);
    for (const operation of ["Прочитано", "Изменено", "Удалено"])
      expect(within(checks).getByText(new RegExp(`${operation}.*100.*файлов за 5 мин`))).toBeTruthy();
  }
});

it("shows the connection action once when Sigma rules and sources are absent", async () => {
  sigmaRulesAvailable = false;
  mount("sli.sigma");
  fireEvent.click(await screen.findByRole("tab", { name: t("pluginPage.tab.checks") }));
  const panel = await screen.findByRole("tabpanel");
  expect(await within(panel).findByText(t("security.sigma.live.catalog_empty"))).toBeTruthy();
  expect(screen.getAllByText(t("plugins.next.connect_sigma_events"), { exact: false })).toHaveLength(1);
  expect(within(panel).queryByText(t("state.unavailable.title"))).toBeNull();
});

it("names a Sigma rules load failure and can retry", async () => {
  sigmaReadFailed = true;
  mount("sli.sigma");
  fireEvent.click(await screen.findByRole("tab", { name: t("pluginPage.tab.checks") }));
  expect((await screen.findByRole("alert")).textContent).toContain(t("security.sigma.live.read_failed"));
  sigmaReadFailed = false;
  fireEvent.click(screen.getByRole("button", { name: t("state.retry") }));
  expect(await screen.findByRole("row", { name: /Создание скрытого локального пользователя/ })).toBeTruthy();
});

it("shows each registered Accounting source once with its distinct subscription states", async () => {
  pluginStates["sli.remote-access"] = { enabled: true };
  radiusSources = [
    { source_instance_id: "lab-nps", source_state: "manual_enabled" },
    { source_instance_id: "lab-nps", source_state: "subscription_disabled" },
    { source_instance_id: "lab-nps", source_state: "subscription_disabled" },
  ];
  mount("sli.remote-access");
  fireEvent.click(await screen.findByRole("tab", { name: "Подключение" }));
  const row = await screen.findByRole("row", { name: /lab-nps/ });
  expect(within(row).getByText("Сбор разрешён · Подписка отключена")).toBeTruthy();
  expect(screen.queryByText(t("pluginPage.radius.missing"))).toBeNull();
});

it("renders checks with the saved values inside their sentences", async () => {
  mount();
  const input = await openSettings();
  const checks = within(screen.getByRole("list", { name: "Проверки" }));
  expect(input).toHaveProperty("value", "90");
  expect(checks.getByText(/Пароль не менялся дольше/).querySelector("input")).toHaveProperty("value", "180");
  expect(checks.getByText(/Учётная запись не входила/).contains(input)).toBe(true);
  const review = within(checks.getByText(/Подбор паролей с нескольких адресов/));
  for (const [key, value] of [["window_hours", "24"], ["min_accounts", "10"], ["min_sources", "5"], ["max_failures_per_account", "3"]]) {
    expect(review.getByRole("spinbutton", { name: t(`plugins.sli.ad.settings.windows_auth.distributed_${key}.label` as Parameters<typeof t>[0]) })).toHaveProperty("value", value);
  }
  expect(screen.queryByText(/По умолчанию|Расширенные/)).toBeNull();
  expect(screen.queryByRole("button", { name: /Вернуть|Сохранить/ })).toBeNull();
});

it("writes only the changed AD key and loads the saved value with a fresh query", async () => {
  mount(); fireEvent.change(await openSettings(), { target: { value: "120" } });
  fireEvent.click(screen.getByRole("button", { name: "Сохранить" }));
  await screen.findByText(/Сохранено в \d\d:\d\d/);
  expect(writes()).toEqual([{ method: "PUT", path: "/api/plugins/sli.ad/settings", body: { key: "ad.inactivity_days", value: 120 } }]);
  cleanup(); client.clear(); mount();
  expect(await openSettings()).toHaveProperty("value", "120");
});

it.each(["0", "3651", "1.5", ""])("blocks invalid AD value %s before writing", async (value) => {
  mount(); fireEvent.change(await openSettings(), { target: { value } });
  fireEvent.click(screen.getByRole("button", { name: "Сохранить" }));
  expect((await screen.findByRole("alert")).textContent).toContain("Порог неактивности");
  expect(writes()).toEqual([]);
});

it("resets a value to the declared default", async () => {
  settings.values["ad.inactivity_days"] = 150;
  mount(); const input = await openSettings();
  fireEvent.click(screen.getByRole("button", { name: "Вернуть 90" }));
  expect((input as HTMLInputElement).value).toBe("90");
  fireEvent.click(screen.getByRole("button", { name: "Сохранить" }));
  await screen.findByText(/Сохранено в \d\d:\d\d/);
  expect(writes()[0].body?.value).toBe(90);
});

it("requests nothing on Overview and leaves loading and failed checks blank", async () => {
  const read = vi.spyOn(api, "reportV2Data").mockImplementation(async (_, params) => {
    if (params.get("rule_code") === "semantic.qw.password-spray") throw new Error("unavailable");
    return new Promise<never>(() => {});
  });
  mount("sli.ad", "?tab=overview");
  await screen.findByRole("tab", { name: t("pluginPage.tab.overview"), selected: true });
  expect(read).not.toHaveBeenCalled();
  await openSettings();
  await waitFor(() => expect(client.getQueryCache().findAll({ queryKey: ["report-v2", "check-open-problems"] })
    .map(query => query.state.status).sort()).toEqual(["error", "pending"]));
  expect(screen.queryByText(/Открытых проблем/)).toBeNull();
});

it("hides the problem count and disables edits when the module is off", async () => {
  pluginStates["sli.ad"] = { enabled: false, component_runtime: "stopped" };
  mount();
  const field = await openSettings();
  expect(field.matches(":disabled")).toBe(true);
  expect(screen.queryByText(/Открытых проблем/)).toBeNull();
  expect(screen.queryByRole("button", { name: "Сохранить" })).toBeNull();
  expect(requests.some(request => request.path.includes("/security.problems/data?"))).toBe(false);
});

it("renews the count and its exact window once per interval and on window return", async () => {
  vi.useFakeTimers({ toFake: ["Date", "setInterval", "clearInterval"] });
  try {
    const start = Date.parse("2026-12-23T10:00:00Z");
    vi.setSystemTime(start);
    const reads: URLSearchParams[] = [];
    let answer!: () => void;
    const pending = new Promise<void>(resolve => { answer = resolve; });
    vi.spyOn(api, "reportV2Data").mockImplementation(async (_, params) => {
      if (params.get("rule_code") !== "semantic.qw.password-spray") return new Promise<never>(() => {});
      reads.push(params);
      if (reads.length === 2) await pending;
      if (reads.length === 3) throw new Error("Refresh failed");
      return { state: "ok", filtered_count: reads.length } as Awaited<ReturnType<typeof api.reportV2Data>>;
    });
    mount();
    await openSettings();
    const originalLink = await screen.findByRole("link", { name: "Открытых проблем: 1" });
    const originalHref = originalLink.getAttribute("href");
    expect(reads).toHaveLength(1);
    expect(Date.parse(reads[0].get("time_to")!)).toBe(start);
    vi.setSystemTime(start + 5 * 60_000);
    await act(async () => { await vi.advanceTimersByTimeAsync(30_000); });
    expect(reads).toHaveLength(2);
    expect(screen.getByRole("link", { name: "Открытых проблем: 1" })).toBe(originalLink);
    expect(originalLink.getAttribute("href")).toBe(originalHref);
    answer();
    const link = await screen.findByRole("link", { name: "Открытых проблем: 2" });
    const params = new URL((link as HTMLAnchorElement).href).searchParams;
    expect(Date.parse(params.get("time_to")!)).toBe(Date.now());
    for (const key of ["time_from", "time_to"]) expect(params.get(key)).toBe(reads[1].get(key));
    vi.setSystemTime(start + 6 * 60_000);
    await act(async () => { fireEvent(document, new Event("visibilitychange", { bubbles: true })); });
    await waitFor(() => expect(screen.queryByText(/Открытых проблем:/)).toBeNull());
    expect(reads).toHaveLength(3);
    expect(link.isConnected).toBe(false);
  } finally {
    vi.useRealTimers();
  }
});

it.each(["", "2"])("links the live spray count to the same filtered queue for domain %s", async domain => {
  if (domain) history.replaceState(null, "", `?domain_id=${domain}`);
  mount();
  await openSettings();
  const link = await screen.findByRole("link", { name: "Открытых проблем: 2" });
  const params = new URL(link.getAttribute("href")!, "https://example.test").searchParams;
  expect(params.get("queue_view")).toBe("open");
  expect(params.get("rule_code")).toBe("semantic.qw.password-spray");
  expect(params.get("domain")).toBe(domain || null);
  expect(params.get("scope")).toBe(domain ? null : "all");
  const request = requests.find(item => item.path.includes("/security.problems/data?") && item.path.includes("rule_code=semantic.qw.password-spray"));
  const query = new URL(request!.path, "https://example.test").searchParams;
  expect(Date.parse(params.get("time_to")!) - Date.parse(params.get("time_from")!)).toBe(86_400_000);
  expect(params.get("tz")).toBe("UTC");
  expect(Object.fromEntries(query)).toEqual({
    time_from: params.get("time_from"), time_to: params.get("time_to"),
    queue_view: "open", rule_code: "semantic.qw.password-spray", ...(domain ? { domain } : {}), limit: "1", tz: "UTC",
  });
});

it("adds and removes directory accounts without discarding saved attribution", async () => {
  vi.stubGlobal("ResizeObserver", class { observe() {} unobserve() {} disconnect() {} });
  vi.stubGlobal("CSS", { ...globalThis.CSS, escape: (value: string) => value });
  const existing = { sid: "S-1-5-21-100000001-200000002-300000003-1203", excluded_by: "fixture" };
  settings.values["ad.service_account_exceptions"] = [existing];
  mount();
  await openSettings();
  const user = userEvent.setup();
  await user.click(screen.getByRole("button", { name: "+ Добавить" }));
  await user.type(screen.getByRole("combobox"), "Irina");
  await user.click(await screen.findByRole("option", { name: "Irina Petrova (i.petrova)" }));
  await user.click(screen.getByRole("button", { name: "Сохранить" }));
  await screen.findByText(/Сохранено в/);
  expect(writes().at(-1)?.body).toEqual({
    key: "ad.service_account_exceptions", value: [existing, "S-1-5-21-100000001-200000002-300000003-1202"],
  });
  await user.click(screen.getByRole("button", { name: t("filters.remove", { label: "Irina Petrova (i.petrova)" }) }));
  const removeModal = screen.getByRole("dialog", { name: t("studio.def.remove") });
  const removeBtn = within(removeModal).getByRole("button", { name: t("studio.def.remove") });
  expect(removeBtn.hasAttribute("data-danger")).toBe(true);
  await user.click(removeBtn);
  await user.click(screen.getByRole("button", { name: "Сохранить" }));
  await screen.findByText(/Сохранено в/);
  expect(writes().at(-1)?.body).toEqual({ key: "ad.service_account_exceptions", value: [existing] });
});

it("retains a settings draft while reading another tab", async () => {
  mount(); fireEvent.change(await openSettings(), { target: { value: "151" } });
  fireEvent.click(screen.getByRole("tab", { name: "Обзор" }));
  fireEvent.click(screen.getByRole("tab", { name: "Проверки" }));
  expect((screen.getByRole("spinbutton", { name: "Порог неактивности, дней" }) as HTMLInputElement).value).toBe("151");
  expect(writes()).toEqual([]);
});

it("focuses a threshold reached through an older report link", async () => {
  history.replaceState(null, "", "?tab=settings&setting=ad.password_max_age_days");
  mount();
  const field = await screen.findByRole("spinbutton", { name: t("plugins.sli.ad.settings.ad.password_max_age_days.label") });
  expect(document.activeElement).toBe(field);
});

it("renders nested workstation policy controls without a JSON editor", async () => {
  const user = userEvent.setup();
  settings = { plugin_id: "sli.workstations", schema: workstations.settings as unknown as SettingsSchema,
    rules: workstations.rules, sources: {}, values: { "workstations.evidence_retention_days": 90, "workstations.logon_policy": null } };
  mount("sli.workstations");
  fireEvent.click(await screen.findByRole("tab", { name: "Проверки" }));
  expect(document.querySelector('a[href="/app/operations#history-retention"]')).toBeNull();
  expect(screen.queryByRole("spinbutton", { name: "Хранение процессов и USB, дней" })).toBeNull();
  await user.click(await screen.findByRole("button", { name: "Вход вне разрешённого времени" }));
  const drawer = await screen.findByRole("dialog", { name: "Вход вне разрешённого времени" });
  expect(within(drawer).getByText("Все остальные станции")).toBeTruthy();
  expect(within(drawer).getByRole("link", { name: "Общие" }).getAttribute("href")).toBe("/app/settings#working-time");
  expect(within(drawer).queryByText(/Часовой пояс|Политики входа|Не задано|Область действия|Проверять входы без связи с доменом/)).toBeNull();

  await user.click(within(drawer).getByRole("button", { name: "Добавить исключение" }));
  const who = within(drawer).getByRole("combobox", { name: "Для кого" });
  expect(document.activeElement).toBe(who);
  expect(who.getAttribute("aria-invalid")).toBeNull();

  await user.click(who);
  await user.click(await screen.findByRole("option", { name: "Desk 01" }));
  expect((who as HTMLInputElement).value).toBe("Desk 01");
  expect(within(drawer).getByText("Изменено: 1")).toBeTruthy();
  await user.click(within(drawer).getByRole("button", { name: "Сохранить" }));
  await within(drawer).findByText(/Сохранено в/);
  expect(writes().at(-1)?.body).toEqual({
    key: "workstations.logon_policy",
    value: {
      version: 1,
      policies: [{
        scope: { kind: "station", station_id: "fixture-station" },
        timezone: "UTC", weekdays: [0, 1, 2, 3, 4], start: "09:00", end: "18:00",
        include_cached_interactive: false,
      }],
    },
  });
  // Second save without changes sends nothing.
  expect(writes()).toHaveLength(1);
});

it("T36: preserves missing scopes, handles failed controls load, validates only on save, and keeps enabled on deleting last exception", async () => {
  const user = userEvent.setup();
  const savedStation = { scope: { kind: "station", station_id: "missing-uuid" }, timezone: "Asia/Bangkok", weekdays: [0, 1, 2], start: "08:00", end: "20:00", include_cached_interactive: true };
  const savedOu = { scope: { kind: "ou", domain_id: 1, ou_path: "OU=Archive,DC=example,DC=test" }, timezone: "Europe/Moscow", weekdays: [0, 1, 2, 3, 4, 5, 6], start: "20:00", end: "08:00", include_cached_interactive: false };
  controlsFailed = true;
  settings = { plugin_id: "sli.workstations", schema: workstations.settings as unknown as SettingsSchema,
    rules: workstations.rules, sources: {}, values: { "workstations.logon_policy": { version: 3, policies: [savedStation, savedOu] } } };
  mount("sli.workstations");
  fireEvent.click(await screen.findByRole("tab", { name: "Проверки" }));
  expect(await screen.findByRole("link", { name: "Пн–Пт 09:00–18:00, исключений 2" })).toBeTruthy();

  await user.click(screen.getByRole("button", { name: "Вход вне разрешённого времени" }));
  const drawer = await screen.findByRole("dialog", { name: "Вход вне разрешённого времени" });
  const inputs = within(drawer).getAllByRole("combobox", { name: "Для кого" }) as HTMLInputElement[];
  expect(inputs.map((i) => i.value)).toEqual(["—", "Подразделение «Archive»"]);
  expect(drawer.textContent).not.toContain("missing-uuid");
  expect(within(drawer).getByText("след. день")).toBeTruthy();

  // Add invalid row with equal times; no error before Save.
  await user.click(within(drawer).getByRole("button", { name: "Добавить исключение" }));
  const endInputs = within(drawer).getAllByRole("textbox", { name: "До" });
  fireEvent.change(endInputs[0], { target: { value: "09:00" } });
  expect(within(drawer).queryByText("Начало и конец совпадают")).toBeNull();
  await user.click(within(drawer).getByRole("button", { name: "Сохранить" }));
  expect(within(drawer).getByText("Выберите компьютер или подразделение")).toBeTruthy();
  expect(within(drawer).getByText("Начало и конец совпадают")).toBeTruthy();

  // Server refusal preserves draft and displays existing save error.
  await user.click(within(drawer).getByRole("button", { name: "Отмена" }));
  expect(within(drawer).getAllByRole("combobox", { name: "Для кого" })).toHaveLength(2);
  rejectKey = "workstations.logon_policy";
  fireEvent.change(within(drawer).getAllByRole("textbox", { name: "До" })[0], { target: { value: "21:00" } });
  await user.click(within(drawer).getByRole("button", { name: "Сохранить" }));
  await within(drawer).findByRole("alert");
  expect((within(drawer).getAllByRole("textbox", { name: "До" })[0] as HTMLInputElement).value).toBe("21:00");
  rejectKey = "";

  // Delete both remaining exceptions and save -> keeps enabled: true.
  await user.click(within(drawer).getAllByRole("button", { name: "Удалить" })[0]);
  await user.click(within(drawer).getAllByRole("button", { name: "Удалить" })[0]);
  await user.click(within(drawer).getByRole("button", { name: "Сохранить" }));
  await within(drawer).findByText(/Сохранено в/);
  expect(writes().at(-1)?.body).toEqual({
    key: "workstations.logon_policy",
    value: { version: 4, enabled: true, policies: [] },
  });
});

it("T36: reports duplicate target error verbatim, clears on fix, and closes listbox on Esc before drawer", async () => {
  const user = userEvent.setup();
  const ws = { scope: { kind: "station", station_id: "ws-014" }, timezone: "UTC", weekdays: [0, 1, 2, 3, 4], start: "09:00", end: "18:00", include_cached_interactive: false };
  settings = { plugin_id: "sli.workstations", schema: workstations.settings as unknown as SettingsSchema,
    rules: workstations.rules, sources: {}, values: { "workstations.logon_policy": { version: 2, policies: [ws] } } };
  mount("sli.workstations");
  fireEvent.click(await screen.findByRole("tab", { name: "Проверки" }));
  await user.click(await screen.findByRole("button", { name: "Вход вне разрешённого времени" }));
  const drawer = await screen.findByRole("dialog", { name: "Вход вне разрешённого времени" });

  await user.click(within(drawer).getByRole("button", { name: "Добавить исключение" }));
  const who = within(drawer).getAllByRole("combobox", { name: "Для кого" })[0];
  await user.click(who);
  expect(screen.getByRole("listbox")).toBeTruthy();
  await user.keyboard("{Escape}");
  expect(screen.queryByRole("listbox")).toBeNull();
  expect(screen.getByRole("dialog", { name: "Вход вне разрешённого времени" })).toBeTruthy();

  await user.click(who);
  await user.click(await screen.findByRole("option", { name: "WS-014" }));
  await user.click(within(drawer).getByRole("button", { name: "Сохранить" }));
  expect(within(drawer).getByText("Для WS-014 время уже задано")).toBeTruthy();

  // Fix duplicate by switching to Desk 01 -> error disappears immediately.
  await user.clear(who);
  await user.click(await screen.findByRole("option", { name: "Desk 01" }));
  expect(within(drawer).queryByText("Для WS-014 время уже задано")).toBeNull();
});

it("T36 return (Bug 1): syncs clean drawer on background update and sends snapshot version + 1 when dirty", async () => {
  const user = userEvent.setup();
  const ws1 = { scope: { kind: "station", station_id: "fixture-station" }, timezone: "UTC", weekdays: [0, 1, 2, 3, 4], start: "09:00", end: "18:00", include_cached_interactive: false };
  const ws2 = { scope: { kind: "station", station_id: "ws-014" }, timezone: "UTC", weekdays: [0, 1, 2, 3, 4], start: "08:00", end: "20:00", include_cached_interactive: false };
  settings = { plugin_id: "sli.workstations", schema: workstations.settings as unknown as SettingsSchema,
    rules: workstations.rules, sources: {}, values: { "workstations.logon_policy": { version: 3, policies: [ws1] } } };
  mount("sli.workstations");
  fireEvent.click(await screen.findByRole("tab", { name: "Проверки" }));
  await user.click(await screen.findByRole("button", { name: "Вход вне разрешённого времени" }));
  const drawer = await screen.findByRole("dialog", { name: "Вход вне разрешённого времени" });
  expect(within(drawer).getAllByRole("combobox", { name: "Для кого" })).toHaveLength(1);

  // Clean drawer: another admin saves version 4 with ws2 -> background refetch picks up ws2.
  settings = { ...settings, values: { ...settings.values, "workstations.logon_policy": { version: 4, policies: [ws1, ws2] } } };
  await act(async () => {
    await client.invalidateQueries({ queryKey: ["plugin-settings", "sli.workstations"], exact: true });
  });
  await waitFor(() => {
    expect(within(drawer).getAllByRole("combobox", { name: "Для кого" })).toHaveLength(2);
  });

  // Dirty drawer: edit ws1 end time, then another admin saves version 5 -> Save must send version 5 (snapshot 4 + 1), NOT 6!
  const endInput = within(drawer).getAllByRole("textbox", { name: "До" })[0];
  fireEvent.change(endInput, { target: { value: "19:30" } });
  settings = { ...settings, values: { ...settings.values, "workstations.logon_policy": { version: 5, policies: [ws1, ws2] } } };
  await act(async () => {
    await client.invalidateQueries({ queryKey: ["plugin-settings", "sli.workstations"], exact: true });
  });
  await waitFor(() => {
    expect(requests.filter((r) => r.method === "GET" && r.path === "/api/plugins/sli.workstations/settings").length).toBeGreaterThanOrEqual(3);
  });
  rejectKey = "workstations.logon_policy";
  await user.click(within(drawer).getByRole("button", { name: "Сохранить" }));
  await within(drawer).findByRole("alert");
  expect((writes().at(-1)?.body?.value as { version: number }).version).toBe(5);
  expect((within(drawer).getAllByRole("textbox", { name: "До" })[0] as HTMLInputElement).value).toBe("19:30");
  rejectKey = "";
});

it("T36 return (Bug 2): never invents shared working hours while loading, failed, or unset", async () => {
  const user = userEvent.setup();
  let releasePlatform!: () => void;
  platformWait = new Promise<void>((resolve) => { releasePlatform = resolve; });
  settings = { plugin_id: "sli.workstations", schema: workstations.settings as unknown as SettingsSchema,
    rules: workstations.rules, sources: {}, values: { "workstations.logon_policy": null } };
  const first = mount("sli.workstations");
  fireEvent.click(await screen.findByRole("tab", { name: "Проверки" }));
  await user.click(await screen.findByRole("button", { name: "Вход вне разрешённого времени" }));
  const drawer1 = await screen.findByRole("dialog", { name: "Вход вне разрешённого времени" });
  expect(drawer1.textContent).not.toContain("09:00");
  expect(drawer1.textContent).not.toContain("18:00");
  expect((within(drawer1).getByRole("button", { name: "Добавить исключение" }) as HTMLButtonElement).disabled).toBe(true);
  await act(async () => { releasePlatform(); });
  await waitFor(() => {
    expect((within(drawer1).getByRole("button", { name: "Добавить исключение" }) as HTMLButtonElement).disabled).toBe(false);
  });
  first.unmount();
  client.clear();

  // Failed platform settings request -> dashes, disabled Add, shows pluginPage.hoursFailed
  platformWait = null;
  platformFailed = true;
  const second = mount("sli.workstations");
  fireEvent.click(await screen.findByRole("tab", { name: "Проверки" }));
  await user.click(await screen.findByRole("button", { name: "Вход вне разрешённого времени" }));
  const drawer2 = await screen.findByRole("dialog", { name: "Вход вне разрешённого времени" });
  expect(await within(drawer2).findByText(t("pluginPage.hoursFailed"))).toBeTruthy();
  expect(drawer2.textContent).not.toContain("09:00");
  expect((within(drawer2).getByRole("button", { name: "Добавить исключение" }) as HTMLButtonElement).disabled).toBe(true);
  second.unmount();
  client.clear();

  // Succeeded but effectiveWorkingTime === null -> noWorkingTime, empty row, browser timezone
  platformFailed = false;
  workingTimeSet = false;
  mount("sli.workstations");
  fireEvent.click(await screen.findByRole("tab", { name: "Проверки" }));
  await user.click(await screen.findByRole("button", { name: "Вход вне разрешённого времени" }));
  const drawer3 = await screen.findByRole("dialog", { name: "Вход вне разрешённого времени" });
  expect(await within(drawer3).findByText(t("pluginPage.checks.noWorkingTime"))).toBeTruthy();
  const addBtn = within(drawer3).getByRole("button", { name: "Добавить исключение" }) as HTMLButtonElement;
  expect(addBtn.disabled).toBe(false);
  await user.click(addBtn);
  const who = within(drawer3).getByRole("combobox", { name: "Для кого" });
  const dayBtns = within(drawer3).getAllByRole("button").filter((b) => ["Пн", "Вт", "Ср", "Чт", "Пт", "Сб", "Вс"].includes(b.textContent ?? ""));
  expect(dayBtns.every((b) => b.getAttribute("aria-pressed") === "false")).toBe(true);
  expect((within(drawer3).getByRole("textbox", { name: "С" }) as HTMLInputElement).value).toBe("");
  expect((within(drawer3).getByRole("textbox", { name: "До" }) as HTMLInputElement).value).toBe("");
  await user.click(who);
  await user.click(await screen.findByRole("option", { name: "WS-014" }));
  await user.click(dayBtns[0]);
  fireEvent.change(within(drawer3).getByRole("textbox", { name: "С" }), { target: { value: "07:00" } });
  fireEvent.change(within(drawer3).getByRole("textbox", { name: "До" }), { target: { value: "16:00" } });
  await user.click(within(drawer3).getByRole("button", { name: "Сохранить" }));
  await within(drawer3).findByText(/Сохранено в/);
  const savedEntry = (writes().at(-1)?.body?.value as { policies: Array<{ timezone: string; weekdays: number[]; start: string; end: string }> }).policies[0];
  expect(savedEntry.timezone).toBe(Intl.DateTimeFormat().resolvedOptions().timeZone || "UTC");
  expect(savedEntry.weekdays).toEqual([0]);
  expect(savedEntry.start).toBe("07:00");
  expect(savedEntry.end).toBe("16:00");
});

it("T36 return (Bug 4): keeps late-loaded station label after clicking Cancel", async () => {
  const user = userEvent.setup();
  let releaseControls!: () => void;
  controlsWait = new Promise<void>((resolve) => { releaseControls = resolve; });
  const ws = { scope: { kind: "station", station_id: "ws-014" }, timezone: "UTC", weekdays: [0, 1, 2, 3, 4], start: "09:00", end: "18:00", include_cached_interactive: false };
  settings = { plugin_id: "sli.workstations", schema: workstations.settings as unknown as SettingsSchema,
    rules: workstations.rules, sources: {}, values: { "workstations.logon_policy": { version: 2, policies: [ws] } } };
  mount("sli.workstations");
  fireEvent.click(await screen.findByRole("tab", { name: "Проверки" }));
  await user.click(await screen.findByRole("button", { name: "Вход вне разрешённого времени" }));
  const drawer = await screen.findByRole("dialog", { name: "Вход вне разрешённого времени" });
  expect((within(drawer).getByRole("combobox", { name: "Для кого" }) as HTMLInputElement).value).toBe("—");

  await act(async () => { releaseControls(); });
  await waitFor(() => {
    expect((within(drawer).getByRole("combobox", { name: "Для кого" }) as HTMLInputElement).value).toBe("WS-014");
  });
  fireEvent.change(within(drawer).getByRole("textbox", { name: "До" }), { target: { value: "21:00" } });
  await user.click(within(drawer).getByRole("button", { name: "Отмена" }));
  expect((within(drawer).getByRole("combobox", { name: "Для кого" }) as HTMLInputElement).value).toBe("WS-014");
});

it("T36: keeps saved hours across stale parent value, sends version 5 next, and accepts newer server version", async () => {
  const user = userEvent.setup();
  const ws1 = { scope: { kind: "station" as const, station_id: "fixture-station" }, timezone: "UTC", weekdays: [0, 1, 2, 3, 4], start: "09:00", end: "18:00", include_cached_interactive: false };
  const ws2 = { scope: { kind: "station" as const, station_id: "ws-014" }, timezone: "UTC", weekdays: [0, 1, 2, 3, 4], start: "09:00", end: "18:00", include_cached_interactive: false };
  const v3: WorkstationLogonPolicy = { version: 3, policies: [ws1] };
  const saved: WorkstationLogonPolicy[] = [];
  const onSave = vi.fn(async (next: WorkstationLogonPolicy) => {
    saved.push(next);
    return { ok: true as const, savedText: `Сохранено v${next.version}` };
  });
  client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  const view = (value: WorkstationLogonPolicy) => (
    <QueryClientProvider client={client}>
      <OverlayProvider>
        <WorkstationRule value={value} disabled={false} onSave={onSave} />
      </OverlayProvider>
    </QueryClientProvider>
  );
  const { rerender } = render(view(v3));

  await user.click(await screen.findByRole("button", { name: "Вход вне разрешённого времени" }));
  const drawer = await screen.findByRole("dialog", { name: "Вход вне разрешённого времени" });
  await waitFor(() => {
    expect((within(drawer).getByRole("combobox", { name: "Для кого" }) as HTMLInputElement).value).toBe("Desk 01");
  });
  await waitFor(() => {
    expect((within(drawer).getByRole("button", { name: "Добавить исключение" }) as HTMLButtonElement).disabled).toBe(false);
  });

  // Save version 4 with a second row while parent still passes version 3.
  await user.click(within(drawer).getByRole("button", { name: "Добавить исключение" }));
  const newWho = within(drawer).getAllByRole("combobox", { name: "Для кого" })[0];
  await user.click(newWho);
  await user.click(await screen.findByRole("option", { name: "WS-014" }));
  await user.click(within(drawer).getByRole("button", { name: "Сохранить" }));
  await within(drawer).findByText("Сохранено v4");
  expect(saved).toHaveLength(1);
  expect(saved[0].version).toBe(4);
  expect(saved[0].policies).toHaveLength(2);

  // (a) Parent re-renders with stale version 3 -> saved rows stay.
  rerender(view({ ...v3, policies: [...v3.policies] }));
  expect((within(drawer).getAllByRole("combobox", { name: "Для кого" }) as HTMLInputElement[]).map((el) => el.value)).toEqual(["WS-014", "Desk 01"]);

  // Next edit & save sends version 5.
  fireEvent.change(within(drawer).getAllByRole("textbox", { name: "До" })[1], { target: { value: "20:00" } });
  await user.click(within(drawer).getByRole("button", { name: "Сохранить" }));
  await within(drawer).findByText("Сохранено v5");
  expect(saved).toHaveLength(2);
  expect(saved[1].version).toBe(5);

  // Parent delivers delayed version 4 -> nothing is lost (version 5 rows stay).
  rerender(view(saved[0]));
  expect((within(drawer).getAllByRole("combobox", { name: "Для кого" }) as HTMLInputElement[]).map((el) => el.value)).toEqual(["WS-014", "Desk 01"]);
  expect((within(drawer).getAllByRole("textbox", { name: "До" })[1] as HTMLInputElement).value).toBe("20:00");

  // (b) Newer version from the server with no unsaved edits is shown.
  const v6: WorkstationLogonPolicy = { version: 6, policies: [{ ...ws2, end: "17:30" }] };
  rerender(view(v6));
  await waitFor(() => {
    expect((within(drawer).getAllByRole("combobox", { name: "Для кого" }) as HTMLInputElement[]).map((el) => el.value)).toEqual(["WS-014"]);
  });
  expect((within(drawer).getAllByRole("textbox", { name: "До" })[0] as HTMLInputElement).value).toBe("17:30");
});

it("T36: refreshes the label of a newly added row when controls data updates", async () => {
  const user = userEvent.setup();
  const v1: WorkstationLogonPolicy = { version: 1, policies: [] };
  client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  render(
    <QueryClientProvider client={client}>
      <OverlayProvider>
        <WorkstationRule value={v1} disabled={false} onSave={async () => ({ ok: true, savedText: "Сохранено" })} />
      </OverlayProvider>
    </QueryClientProvider>,
  );

  await user.click(await screen.findByRole("button", { name: "Вход вне разрешённого времени" }));
  const drawer = await screen.findByRole("dialog", { name: "Вход вне разрешённого времени" });
  const addBtn = within(drawer).getByRole("button", { name: "Добавить исключение" });
  await waitFor(() => expect((addBtn as HTMLButtonElement).disabled).toBe(false));
  await user.click(addBtn);
  const who = within(drawer).getByRole("combobox", { name: "Для кого" });
  await user.click(who);
  await user.click(await screen.findByRole("option", { name: "WS-014" }));
  expect((who as HTMLInputElement).value).toBe("WS-014");

  controlsFleet = controlsFleet.map((item) =>
    item.station_id === "ws-014" ? { ...item, display_name: "WS-014 (example.test)" } : item,
  );
  await act(async () => {
    await client.invalidateQueries({ queryKey: ["workstations.overview", "station-hours-controls"], exact: true });
  });
  await waitFor(() => {
    expect((within(drawer).getByRole("combobox", { name: "Для кого" }) as HTMLInputElement).value).toBe("WS-014 (example.test)");
  });
});

it("disables and re-enables the workstation rule without removing its configured hours", async () => {
  const user = userEvent.setup();
  const schedule = { scope: { kind: "station", station_id: "fixture-station" }, timezone: "Asia/Bangkok", weekdays: [0],
    start: "09:00", end: "18:00", include_cached_interactive: true };
  settings = { plugin_id: "sli.workstations", schema: workstations.settings as unknown as SettingsSchema,
    rules: workstations.rules, sources: {}, values: { "workstations.logon_policy": { version: 4, policies: [schedule] } } };
  mount("sli.workstations");
  fireEvent.click(await screen.findByRole("tab", { name: "Проверки" }));
  const toggle = await screen.findByRole("switch", { name: "Вход вне разрешённого времени", checked: true });
  await user.click(toggle);
  const cancelModal = screen.getByRole("dialog", { name: t("plugins.disable") });
  await user.click(within(cancelModal).getByRole("button", { name: t("agents.cancel") }));
  expect(screen.queryByRole("button", { name: t("platformSettings.save") })).toBeNull();
  await user.click(toggle);
  const confirmDisableModal = screen.getByRole("dialog", { name: t("plugins.disable") });
  const disableBtn = within(confirmDisableModal).getByRole("button", { name: t("plugins.disable") });
  expect(disableBtn.hasAttribute("data-danger")).toBe(true);
  await user.click(disableBtn);
  await user.click(screen.getByRole("button", { name: t("platformSettings.save") }));
  await screen.findByText(/Сохранено в/);
  await user.click(screen.getByRole("switch", { name: "Вход вне разрешённого времени", checked: false }));
  await user.click(screen.getByRole("button", { name: t("platformSettings.save") }));
  await screen.findByText(/Сохранено в/);
  expect(writes().map(request => request.body)).toEqual([
    { key: "workstations.logon_policy", value: { version: 5, enabled: false, policies: [schedule] } },
    { key: "workstations.logon_policy", value: { version: 6, enabled: true, policies: [schedule] } },
  ]);
  await user.click(screen.getByRole("button", { name: "Вход вне разрешённого времени" }));
  const drawer = await screen.findByRole("dialog", { name: "Вход вне разрешённого времени" });
  fireEvent.change(within(drawer).getByRole("textbox", { name: "До" }), { target: { value: "19:00" } });
  await user.click(within(drawer).getByRole("button", { name: "Сохранить" }));
  await within(drawer).findByText(/Сохранено в/);
  expect(writes().at(-1)?.body).toEqual({ key: "workstations.logon_policy",
    value: { version: 7, enabled: true, policies: [{ ...schedule, end: "19:00" }] } });
});

it("keeps the workstation rule off until enabled with the shared hours", async () => {
  settings = { plugin_id: "sli.workstations", schema: workstations.settings as unknown as SettingsSchema,
    rules: workstations.rules, sources: {}, values: { "workstations.logon_policy": null } };
  mount("sli.workstations");
  fireEvent.click(await screen.findByRole("tab", { name: "Проверки" }));
  const toggle = await screen.findByRole("switch", { name: "Вход вне разрешённого времени", checked: false });
  const hours = await screen.findByRole("link", { name: /09:00–18:00/ });
  expect(hours.getAttribute("href")).toBe("/app/settings#working-time");
  expect(writes()).toHaveLength(0);
  await userEvent.click(toggle);
  await userEvent.click(screen.getByRole("button", { name: t("platformSettings.save") }));
  await screen.findByText(/Сохранено в/);
  expect(writes().at(-1)?.body).toEqual({
    key: "workstations.logon_policy", value: { version: 1, enabled: true, policies: [] },
  });
});

it("shows a safe validation refusal and preserves the unsaved edit", async () => {
  rejectKey = "ad.inactivity_days";
  mount(); const input = await openSettings(); fireEvent.change(input, { target: { value: "123" } });
  fireEvent.click(screen.getByRole("button", { name: "Сохранить" }));
  expect((await screen.findByRole("alert")).textContent).toContain("Проверьте параметр");
  expect(document.body.textContent).not.toContain("private-error-marker");
  expect((input as HTMLInputElement).value).toBe("123");
});

it("retains confirmed writes on partial failure and retries only the remaining key", async () => {
  rejectKey = "ad.inactivity_days";
  mount(); fireEvent.change(await openSettings(), { target: { value: "123" } });
  fireEvent.change(screen.getByRole("spinbutton", { name: "Максимальный возраст пароля, дней" }), { target: { value: "150" } });
  fireEvent.click(screen.getByRole("button", { name: "Сохранить" }));
  await screen.findByRole("alert");
  expect(screen.getByText("Изменено: 1")).toBeTruthy();
  rejectKey = "";
  fireEvent.click(screen.getByRole("button", { name: "Сохранить" }));
  await screen.findByText(/Сохранено в \d\d:\d\d/);
  expect(writes().map((request) => request.body?.key)).toEqual(["ad.password_max_age_days", "ad.inactivity_days", "ad.inactivity_days"]);
});

it("never renders current secret/default, sends only replacements, then clears the field", async () => {
  settings.schema = { type: "object", properties: { credential: { type: "string", minLength: 3, "x-label": "pluginPage.secretReplacement", "x-secret": true, default: "private-default-marker" } } };
  settings.values = { credential: "private-current-marker" };
  mount(); fireEvent.click(await screen.findByRole("tab", { name: "Проверки" }));
  const secret = await screen.findByLabelText(t("pluginPage.secretReplacement"), { selector: "input" }) as HTMLInputElement;
  expect(secret.type).toBe("password"); expect(secret.value).toBe("");
  expect(document.body.innerHTML).not.toContain("private-default-marker");
  expect(document.body.innerHTML).not.toContain("private-current-marker");
  expect(screen.queryByRole("button", { name: "Вернуть по умолчанию" })).toBeNull();
  expect(writes()).toEqual([]);
  fireEvent.change(secret, { target: { value: "fixture-replacement" } });
  fireEvent.click(screen.getByRole("button", { name: "Сохранить" }));
  await screen.findByText(/Сохранено в \d\d:\d\d/);
  expect(writes()[0].body).toEqual({ key: "credential", value: "fixture-replacement" });
  expect(secret.value).toBe("");
  expect(client.getQueryData<PluginSettings>(["plugin-settings", "sli.ad"])?.values.credential).toBeNull();
});

it("keeps an observer with read capability from saving or toggling", async () => {
  access.subject.coarse_role = "viewer"; access.platform_owner = false;
  mount(); const input = await openSettings();
  expect(input.closest("fieldset")?.disabled).toBe(true);
  expect(screen.getAllByRole("switch").every(control => (control as HTMLInputElement).disabled || control.getAttribute("aria-disabled") === "true")).toBe(true);
  expect(screen.queryByRole("button", { name: "Сохранить" })).toBeNull();
  fireEvent.submit(input.closest("form")!);
  expect(writes()).toEqual([]);
});

it("shows denied settings distinctly", async () => {
  denySettings = true; mount(); fireEvent.click(await screen.findByRole("tab", { name: "Проверки" }));
  expect(await screen.findByText(t("state.denied.title"))).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Сохранить" })).toBeNull();
});

it("lists and filters multiple domains without discarding their controllers", async () => {
  mount(); await screen.findByLabelText("Домен", { selector: "button" });
  expect(screen.getByText(/DC-01/)).toBeTruthy(); expect(screen.getByText(/DC-02/)).toBeTruthy();
  await chooseOption(screen.getByLabelText("Домен", { selector: "button" }), "two.example.invalid");
  expect(screen.queryByText(/DC-01/)).toBeNull(); expect(screen.getByText(/DC-02/)).toBeTruthy();
});

it("reads rule declarations and uses registry ownership for reports in the same section", async () => {
  mount();
  await openSettings();
  expect(screen.getByText(/Пароль не менялся дольше/)).toBeTruthy();
  fireEvent.click(screen.getByRole("tab", { name: "Отчёты" }));
  expect((await screen.findByRole("link", { name: "Состояние домена" })).getAttribute("href")).toBe("/app/report/ad.infrastructure");
  expect(screen.getByText(t("pluginPage.adReport.state"))).toBeTruthy();
  expect(screen.queryByRole("link", { name: "Политики" })).toBeNull();
});

it("renders translated schema and tabs in English", async () => {
  setLocale("en"); mount();
  expect(await openSettings()).toBeTruthy();
  expect(screen.getByRole("tab", { name: "Overview" })).toBeTruthy();
  expect(screen.queryByRole("tab", { name: "Connection" })).toBeNull();
  expect(screen.getByText(/Password has not changed/)).toBeTruthy();
  expect(document.body.textContent).not.toMatch(/plugins\.sli\./);
});

it("validates nested workstation policy shape, oneOf, bounds and unexpected fields", () => {
  const node = workstations.settings.properties["workstations.logon_policy"] as unknown as SettingsSchema;
  const policy = { version: 1, policies: [{ scope: { kind: "station", station_id: "fixture" }, timezone: "UTC", weekdays: [0, 1], start: "09:00", end: "18:00", include_cached_interactive: false }] };
  expect(validSetting(policy, node)).toBe(true);
  expect(validSetting({ ...policy, unknown: true }, node)).toBe(false);
  expect(validSetting({ ...policy, policies: [{ ...policy.policies[0], weekdays: [0, 0] }] }, node)).toBe(false);
  expect(validSetting({ ...policy, policies: [{ ...policy.policies[0], scope: { kind: "station" } }] }, node)).toBe(false);
  expect(validSetting({ ...policy, policies: [{ ...policy.policies[0], start: "25:00" }] }, node)).toBe(false);
});

it("omits permanently disabled switches from AD and File Audit check rows and confirms module disable in a modal", async () => {
  const confirmSpy = vi.spyOn(window, "confirm");
  for (const pluginId of ["sli.ad", "sli.file-audit"] as const) {
    const view = mount(pluginId);
    fireEvent.click(await screen.findByRole("tab", { name: t("pluginPage.tab.checks") }));
    const checks = await screen.findByRole("list", { name: t("pluginPage.tab.checks") });
    expect(within(checks).queryByRole("switch")).toBeNull();
    view.unmount();
    cleanup();
  }

  mount("sli.ad");
  const headerSwitch = await screen.findByRole("switch", { name: t("pluginPage.checks.moduleEnabled"), checked: true });
  fireEvent.click(headerSwitch);
  const modal = screen.getByRole("dialog", { name: t("plugins.confirmDisable", { name: "Active Directory" }) });
  expect(modal.textContent).toContain(t("plugins.disableAdImpact"));
  const disableBtn = within(modal).getByRole("button", { name: t("plugins.disable") });
  expect(disableBtn.hasAttribute("data-danger")).toBe(true);
  fireEvent.click(within(modal).getByRole("button", { name: t("agents.cancel") }));
  expect(requests.some(request => request.method === "POST" || request.method === "PUT")).toBe(false);
  expect(confirmSpy).not.toHaveBeenCalled();
});
