// @vitest-environment jsdom
import { afterEach, describe, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, createRootRoute, createRoute, createRouter, RouterProvider, useLocation } from "@tanstack/react-router";
import { useContext, useEffect } from "react";
import fixture from "../../../config/navigation_v3.json";
import workstationSettings from "../../../config/plugin_settings_schema/sli.workstations.settings.json";
import workspaceDeclarations from "../../../server-dotnet/src/Sli.Server/Workspace/declarations.json";
import reportDefinitions from "../../../server-dotnet/src/Sli.Server/Reporting/V2/report-definitions.json";
import gpoMetadata from "../../../server-dotnet/src/Sli.Server/Gpo/declaration.json";
import type { AgentCollectionHealth } from "../api/client";
import type { SettingsSchema } from "../api/plugin-settings-types";
import type { NavigationEntryDto, ReportDefinitionDto } from "../api/report-v2-types";

const registryState = vi.hoisted(() => ({ disabled: [] as string[], preview: false }));

const state = vi.hoisted(() => ({
  access: {
    subject: { username: "test.operator" },
    capabilities: ["problem.view"],
    reports: [{ report_key: "ad.users.v2", allowed: true }, { report_key: "vpn.audit", allowed: false }],
  },
}));

vi.mock("../api/client", async (importOriginal) => {
  const actual = await importOriginal<typeof import("../api/client")>();
  return {
    ...actual,
    api: {
      ...actual.api,
      bootstrap: vi.fn().mockResolvedValue({ capabilities: [], principal: { type: "session", id: 1, username: "test.operator" } }),
      diagnostics: vi.fn().mockResolvedValue({ status: "ok" }),
      v4Access: vi.fn().mockImplementation(async () => state.access),
      reportsV2Catalog: vi.fn().mockImplementation(async () => ({
        contract_id: "sli.report-catalog.v2",
        items: workspaceDeclarations.reports.filter(({ key }) => key === "workstations.overview"),
        navigation: { ...fixture, modules_preview: registryState.preview,
          enabled_plugins: fixture.enabled_plugins.filter((id) => !registryState.disabled.includes(id)) },
      })),
      agentCollection: vi.fn(),
      plugins: vi.fn().mockResolvedValue({ items: [], can_manage: false }),
      pluginSettings: vi.fn(),
      radiusPluginSources: vi.fn().mockResolvedValue({ item: { observed: { status: "ok", sources: [] } } }),
      setupStatus: vi.fn().mockResolvedValue({ sources: [], domains: [], domain_controllers: [] }),
      agents: vi.fn().mockResolvedValue({ items: [] }),
      logout: vi.fn().mockResolvedValue({}),
      changePassword: vi.fn(),
      v4Objects: vi.fn(),
      reportV2Data: vi.fn(),
    },
  };
});

import { api, ApiResponseError } from "../api/client";
import { AppShell, useEffectiveAccess, useTimeZone } from "./App";
import { domainSearchMiddleware } from "./domain-navigation";
import { SidebarCountsContext, type SidebarCounts } from "./sidebar-counts";
import { useDateFormatters } from "../design-system/useDateFormatters";
import { navigationBeforeLoad, parseShellSearch, stringifyShellSearch } from "./navigation";
import { EventJournal } from "./report-v2/journal";
import { createAdminPlaceholderRoutes } from "./admin/navigation-pages";
import { PluginsRoute } from "./admin/plugins";
import { localeRuntime, setLocale } from "../i18n";

function TimeZoneProbe() {
  const { timeZone } = useTimeZone();
  const { formatDateTime } = useDateFormatters();
  return <output aria-label="Display time zone">{timeZone} · {formatDateTime("2026-11-14T00:00:00Z")}</output>;
}

function SidebarCountProbe({ value }: { value: SidebarCounts }) {
  const publish = useContext(SidebarCountsContext);
  const access = useEffectiveAccess();
  const { searchStr } = useLocation();
  useEffect(() => {
    publish({ ...value, access, search: new URLSearchParams(searchStr).toString() });
    return () => publish({});
  }, [publish, access, searchStr, value]);
  return null;
}

async function renderShell(initialPath = "/", showTimeZone = false, waitForHeading = true, realJournal = false, sidebarCounts?: SidebarCounts) {
  const root = createRootRoute({ component: AppShell, beforeLoad: ({ location }) => navigationBeforeLoad(location),
    search: { middlewares: [domainSearchMiddleware] } });
  const page = (path: string) => createRoute({ getParentRoute: () => root, path, component: () => <><h1 data-page-heading tabIndex={-1}>Главная страница</h1>
    {showTimeZone && <TimeZoneProbe/>}{path === "/" && sidebarCounts && <SidebarCountProbe value={sidebarCounts}/>}</> });
  const search = createRoute({ getParentRoute: () => root, path: "/report/events.journal", component: () => {
    const { searchStr } = useLocation();
    if (realJournal) {
      const definition = reportDefinitions.find((report) => report.key === "events.journal") as unknown as ReportDefinitionDto;
      return <EventJournal definition={definition} initialSearch={stringifyShellSearch(search.useSearch())}/>;
    }
    return <><h1 data-page-heading>Журнал событий</h1><output aria-label="Journal query">{new URLSearchParams(searchStr).get("q")}</output></>;
  } });
  const plugins = createRoute({ getParentRoute: () => root, path: "/plugins", component: PluginsRoute });
  const entity = createRoute({ getParentRoute: () => root, path: "/entities/$entityId", component: () => {
    const { entityId } = entity.useParams();
    return <h1 data-page-heading>Object {entityId}</h1>;
  } });
  const routes = [page("/"), plugins, page("/access"), page("/access/$id"), page("/access-requests"), page("/admin"), page("/agents"), page("/settings"), page("/setup"), page("/project-readiness"), page("/report-studio"), page("/notifications"), page("/operations"), page("/reports"), page("/report/$reportKey"), page("/events/$eventId"), page("/objects"), page("/search"), ...createAdminPlaceholderRoutes(root), search, entity];
  if (realJournal) window.history.replaceState(null, "", initialPath);
  const history = realJournal ? undefined : createMemoryHistory({ initialEntries: [initialPath] });
  const router = createRouter({ routeTree: root.addChildren(routes), history, basepath: realJournal ? "/app" : undefined,
    parseSearch: parseShellSearch, stringifySearch: stringifyShellSearch });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><RouterProvider router={router}/></QueryClientProvider>);
  if (waitForHeading) await waitFor(() => expect(document.querySelector("[data-page-heading]")).not.toBeNull());
  return client;
}

window.scrollTo = () => undefined;
const adminAccess = {
  subject: { username: "admin.user" },
  capabilities: ["access.manage", "operations.view"],
  reports: [{ report_key: "ad.users.v2", allowed: true }],
};
const userAccess = state.access;
const fixtureAgent: AgentCollectionHealth["items"][number] = {
  id: "00000000-0000-4000-8000-000000000001", host_id: "00000000-0000-4000-8000-000000000002", name: "fixture-host", domains: ["example.test"],
  state: "error", connection: "never_seen", last_seen: null, last_packet_at: null,
  policy_revision: 1, applied_policy_revision: 1, modules: [],
  href: "/app/agents?agent_id=00000000-0000-4000-8000-000000000001#agent-00000000-0000-4000-8000-000000000001",
};
function setLocaleQuiet(locale: "ru" | "en") {
  const reload = vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale(locale);
  reload.mockRestore();
}
afterEach(() => {
  cleanup();
  vi.mocked(api.changePassword).mockReset();
  state.access = userAccess;
  registryState.disabled = [];
  registryState.preview = false;
  localStorage.clear();
  sessionStorage.clear();
  document.documentElement.removeAttribute("data-theme");
  setLocaleQuiet("ru");
  vi.useRealTimers();
});

describe("AppShell", () => {
  it.each([
    ["/report/ad.users.v2", "ru", "SoftAIengineering"],
    ["/admin/language-time", "en", "SoftAIengineering"],
  ] as const)("shows the installed release and author on %s in %s", async (path, locale, author) => {
    setLocaleQuiet(locale);
    state.access = adminAccess;
    vi.mocked(api.diagnostics).mockResolvedValueOnce({ status: "ok", release_metadata: { release_tag: "26.0.385-0123456789ab" } });
    await renderShell(path);

    const main = screen.getByRole("main");
    const link = within(main).getByRole("link", { name: author });
    await waitFor(() => expect(link.closest("footer")?.textContent).toBe(`SLI 26.0.385 · © 2026 ${author}`));
    expect(link.getAttribute("href")).toBe("mailto:softaiengineering@gmail.com");
    expect(main.querySelector(".sli-ds-shell__content")?.lastElementChild).toBe(link.closest("footer"));
  });

  it("uses bootstrap release metadata when the user cannot read diagnostics", async () => {
    vi.mocked(api.diagnostics).mockClear();
    vi.mocked(api.bootstrap).mockResolvedValueOnce({
      api_version: "v1", effective_role: "viewer", navigation: [], api_time_contract: "UTC",
      release_metadata: { project_version: "26.0.385" },
    });
    await renderShell();
    expect(screen.getByRole("link", { name: "SoftAIengineering" }).closest("footer")?.textContent)
      .toBe("SLI 26.0.385 · © 2026 SoftAIengineering");
    expect(api.diagnostics).not.toHaveBeenCalled();
  });

  it("shows only the copyright when diagnostics denies access and bootstrap has no release", async () => {
    state.access = adminAccess;
    vi.mocked(api.diagnostics).mockRejectedValueOnce(new ApiResponseError(403));
    const client = await renderShell();
    await waitFor(() => expect(client.getQueryState(["operations-diagnostics"])?.status).toBe("error"));
    expect(screen.getByRole("link", { name: "SoftAIengineering" }).closest("footer")?.textContent).toBe("© 2026 SoftAIengineering");
  });

  it.each(["browser", "Asia/Vladivostok", "Europe/Berlin"])("restores the saved %s time zone after reload", async (zone) => {
    localStorage.setItem("sli.timeZone", zone);
    await renderShell("/settings", true);
    const expected = new Date("2026-11-14T00:00:00Z").toLocaleString("ru-RU", {
      year: "numeric", month: "2-digit", day: "2-digit", hour: "2-digit", minute: "2-digit", timeZone: zone === "browser" ? undefined : zone,
    });
    expect(screen.getByLabelText("Display time zone").textContent).toBe(`${zone} · ${expected}`);
  });

  it.each(["ru", "en"] as const)("shows the beta work destinations in order in %s", async (locale) => {
    setLocaleQuiet(locale);
    const entries = fixture.sections.flatMap((section) => section.groups.flatMap<NavigationEntryDto>((group) => group.entries));
    state.access = { ...adminAccess,
      reports: entries.flatMap((entry) => entry.reports ?? []).map((report_key) => ({ report_key, allowed: true })),
      capabilities: entries.flatMap((entry) => entry.capabilities ?? []),
    };
    await renderShell();
    const nav = screen.getByRole("navigation", { name: locale === "ru" ? "Разделы" : "Sections" });
    await within(nav).findByRole("link", { name: locale === "ru" ? "Администрирование" : "Administration" });
    const regions = within(nav).getAllByRole("region");
    expect(regions.flatMap((region) => within(region).getAllByRole("link").map((link) => new URL((link as HTMLAnchorElement).href).pathname))).toEqual([
      "/", "/report/security.events.chains", "/report/events.journal",
      "/report/ad.infrastructure", "/report/ad.users.v2", "/report/ad.computers.v6", "/report/ad.gpo.v2", "/report/file-audit.overview", "/report/workstations.overview",
    ]);
    expect(within(nav).getByRole("link", { name: locale === "ru" ? "Изменения в домене" : "Domain changes" })).toBeTruthy();
    expect(within(nav).queryByRole("link", { name: locale === "ru" ? "Оповещения" : "Notifications" })).toBeNull();
  });

  it("carries the custom Domain Changes period across the work sidebar and skips snapshot reports", async () => {
    state.access = { ...userAccess, reports: [
      ...userAccess.reports, ...["security.queue", "security.events.chains", "events.explorer"].map((report_key) => ({ report_key, allowed: true })),
    ] };
    const from = "2026-11-27T01:04:00Z", to = "2026-11-27T16:08:00Z";
    await renderShell(`/report/security.events.chains?period=custom&from=${from}&to=${to}`);
    const nav = within(await screen.findByRole("navigation", { name: "Разделы" }));
    await nav.findByRole("link", { name: "Изменения в домене" });
    const links = nav.getAllByRole("link").map((link) => new URL((link as HTMLAnchorElement).href));
    for (const path of ["/", "/report/events.journal"]) {
      const params = links.find((url) => url.pathname === path)?.searchParams;
      expect(params?.get("period")).toBe("custom");
      expect(Date.parse(params?.get("from") ?? "")).toBe(Date.parse(from));
      expect(Date.parse(params?.get("to") ?? "")).toBe(Date.parse(to));
    }
    expect(links.find((url) => url.pathname === "/report/ad.users.v2")?.searchParams.has("period")).toBe(false);
    await userEvent.click(nav.getByRole("link", { name: "Журнал событий" }));
    expect(await screen.findByRole("heading", { name: "Журнал событий" })).toBeTruthy();
  });

  it("keeps the selected AD domain without a badge or filter at zero", async () => {
    state.access = { ...userAccess, reports: [...userAccess.reports, { report_key: "ad.state", allowed: true }] };
    await renderShell("/?period=24h&domain=7", false, true, false, { counts: { "ad-report": 0 }, reportDomain: 7 });
    const nav = within(await screen.findByRole("navigation", { name: "Разделы" }));
    const link = await nav.findByRole("link", { name: "Состояние AD" });
    await waitFor(() => expect(link.getAttribute("href")).toBe("/report/ad.infrastructure?domain=7"));
    expect(link.querySelector(".sli-ds-nav-item__badge")).toBeNull();
  });

  it.each([
    ["24h", undefined, "Проверки AD с отклонениями — 4"],
    ["custom", undefined, "Проверки AD с отклонениями — 4"],
    ["24h", "partial", "Проверки AD с отклонениями — 4. Учтены доступные данные. Охват неполный."],
    ["24h", "stale", "Проверки AD с отклонениями — 4. Показан последний доступный снимок. Данные устарели."],
  ] as const)("links %s counters to their destination (AD coverage %s)", async (preset, adFailuresState, adHint) => {
    state.access = { ...userAccess, reports: [
      ...userAccess.reports, ...["security.queue", "security.events.chains", "ad.state"].map((report_key) => ({ report_key, allowed: true })),
    ] };
    const custom = { from: "2026-11-27", to: "2026-11-28", tz: "Asia/Bangkok" };
    const query = new URLSearchParams({ period: preset, domain: "7", collapse: "off", ...(preset === "custom" ? custom : {}) });
    await renderShell(`/?${query}`, false, true, false, {
      counts: { problems: 55, "security-events": 1, "ad-report": 4 }, reportDomain: 7, adFailuresState,
      problemSearch: { domain: 7, queue_view: "current", collapse: "off" },
    });
    const nav = within(await screen.findByRole("navigation", { name: "Разделы" }));
    for (const [name, path, count, description] of [
      ["Проблемы", "/", "55", "Активные проблемы без группировки — 55"],
      ["Изменения в домене", "/report/security.events.chains", "1", "Изменения за период при свёрнутых повторах — 1"],
      ["Состояние AD", "/report/ad.infrastructure", "4", adHint],
    ]) {
      const link = await nav.findByRole("link", { name });
      await waitFor(() => expect(link.querySelector(".sli-ds-nav-item__badge")?.textContent).toBe(count));
      expect(document.getElementById(link.getAttribute("aria-describedby")!)?.textContent).toBe(description);
      expect(link.querySelector(".sli-ds-nav-item__badge")?.getAttribute("title")).toBe(description);
      const href = new URL((link as HTMLAnchorElement).href);
      expect(href.pathname).toBe(path);
      expect(href.searchParams.get("domain")).toBe("7");
      if (path === "/report/ad.infrastructure") {
        expect(Object.fromEntries(href.searchParams)).toEqual({ domain: "7", qualification: "failed" });
      } else {
        expect(href.searchParams.get("period")).toBe(preset);
        for (const [key, value] of Object.entries(custom)) expect(href.searchParams.get(key)).toBe(preset === "custom" ? value : null);
      }
      if (path === "/") {
        expect(href.searchParams.get("queue_view")).toBe("current");
        expect(href.searchParams.get("collapse")).toBe("off");
      }
    }
    await userEvent.click(nav.getByRole("link", { name: "Изменения в домене" }));
    await waitFor(() => expect(nav.getByRole("link", { name: "Изменения в домене" }).getAttribute("aria-current")).toBe("page"));
    expect(document.querySelector(".sli-ds-nav-item__badge")).toBeNull();
  });

  it.each([
    "/admin/update", "/admin/activity", "/report-studio",
  ])("opens home for hidden %s for both scoped users and administrators", async (path) => {
    for (const grants of [userAccess, adminAccess]) {
      state.access = grants;
      const client = await renderShell(path);
      const nav = screen.getByRole("navigation", { name: "Разделы" });
      await waitFor(() => expect(within(nav).getByRole("link", { name: "Проблемы" }).getAttribute("aria-current")).toBe("page"));
      expect(screen.queryByRole("tab")).toBeNull();
      expect(within(screen.getByRole("main")).getByRole("heading", { name: "Главная страница" })).toBeTruthy();
      cleanup();
      client.clear();
    }
  });

  it.each(["/report/vpn.connections"])(
    "keeps the unavailable page at %s and mounts the route after server opt-in", async (path) => {
      state.access = adminAccess;
      const client = await renderShell(path, false, false);
      expect(await screen.findByText("Модуль недоступен.")).toBeTruthy();
      const main = screen.getByRole("main");
      expect(within(main).queryByRole("heading")).toBeNull();
      registryState.preview = true;
      await client.invalidateQueries({ queryKey: ["report-v2", "catalog"] });
      expect(await within(main).findByRole("heading")).toBeTruthy();
      expect(within(main).queryByText("Модуль недоступен.")).toBeNull();
    },
  );

  const placeholderPages = [
    ["/admin/language-time", "Общие", "General"],
  ];
  it.each((["ru", "en"] as const).flatMap((locale) => placeholderPages.map(([path, ru, en]) => [locale, path, locale === "ru" ? ru : en] as const)))("shows an honest development placeholder in %s on %s", async (locale, path, title) => {
    setLocaleQuiet(locale);
    state.access = adminAccess;
    await renderShell(path);
    const main = screen.getByRole("main");
    expect(await within(main).findByText(locale === "ru" ? "В разработке" : "In development")).toBeTruthy();
    expect(within(main).getByRole("heading", { name: title })).toBeTruthy();
    expect(within(main).queryByRole("table")).toBeNull();
    expect(within(main).queryByRole("alert")).toBeNull();
    expect(within(main).queryByRole("button")).toBeNull();
    const nav = screen.getByRole("navigation", { name: locale === "ru" ? "Разделы" : "Sections" });
    expect(within(nav).getAllByRole("link").filter((link) => link.getAttribute("aria-current") === "page").map((link) => link.getAttribute("href"))).toEqual([path.startsWith("/admin/plugins/") ? path : "/settings"]);
  });

  it.each((["en", "ru"] as const).flatMap((locale) => (["/admin/updates", "/admin/zzz", "/zzz", "/zzz/extra"] as const).map((path) => [locale, path] as const)))("offers a way back to Problems on an unknown page (%s, %s)", async (locale, path) => {
    setLocaleQuiet(locale);
    await renderShell(path);
    const main = within(screen.getByRole("main"));
    expect(main.getByRole("heading", { name: locale === "ru" ? "Страница не найдена" : "Page not found" })).toBeTruthy();
    expect(main.getByRole("link", { name: locale === "ru" ? "Проблемы" : "Problems" }).getAttribute("href")).toBe("/");
    expect(screen.getByRole("navigation", { name: locale === "ru" ? "Разделы" : "Sections" })).toBeTruthy();
  });

  it.each(["/reports", "/admin/status"] as const)("keeps %s on its own page instead of the unknown page", async (path) => {
    state.access = adminAccess;
    await renderShell(path);
    const main = within(screen.getByRole("main"));
    expect(main.queryByRole("heading", { name: "Страница не найдена" })).toBeNull();
    expect(main.queryByRole("heading", { name: "Page not found" })).toBeNull();
    expect(main.getByRole("heading", { name: path === "/reports" ? "Главная страница" : "Состояние системы" })).toBeTruthy();
  });

  it.each([...placeholderPages, ["/admin/status"], ["/plugins"]])("keeps a direct visit to %s denied without admin grants", async (path) => {
    await renderShell(path);
    const main = screen.getByRole("main");
    await waitFor(() => expect(main.querySelector('[data-state="denied"]')).not.toBeNull());
    expect(within(main).queryByText("В разработке")).toBeNull();
  });

  it.each([
    ["sli.ad", "Active Directory", "Обзор"],
    ["sli.gpo", "Групповые политики", "Обзор"],
    ["sli.file-audit", "Файловые серверы", "Ресурсы"],
    ["sli.remote-access", "VPN / NPS", "Подключение"],
    ["sli.remote-access", "VPN / NPS", null],
    ["sli.workstations", "Рабочие станции", "Проверки"],
  ] as const)("routes %s (%s, first tab %s) and retains the administration gate", async (id, title, firstTab) => {
    registryState.preview = id === "sli.remote-access";
    const path = `/admin/plugins/${id}`;
    await renderShell(path);
    await waitFor(() => expect(screen.getByRole("main").querySelector('[data-state="denied"]')).not.toBeNull());
    expect(screen.queryByRole("tab")).toBeNull();
    cleanup();
    state.access = adminAccess;
    const configured = firstTab !== null;
    vi.mocked(api.plugins).mockResolvedValueOnce({ items: [{
      plugin_id: id, package_version: "1.0.0", installed: true, configured, enabled: configured,
      receiving_data: false, component_runtime: configured ? "running" : "stopped", queue_state: "idle",
      revision: 1, last_data_at_utc: null,
    }], can_manage: false });
    if (configured) {
      vi.mocked(api.pluginSettings).mockResolvedValueOnce({
        plugin_id: id,
        schema: id === "sli.workstations" ? workstationSettings.settings as unknown as SettingsSchema : { type: "object" },
        rules: id === "sli.workstations" ? workstationSettings.rules : [],
        values: {}, sources: {},
      });
    }
    if (id === "sli.file-audit") {
      vi.mocked(api.reportV2Data).mockResolvedValueOnce({
        contract_id: "sli.report-result.v2", report_key: "file-audit.audit-state", state: "empty",
        items: [], has_more: false, next_cursor: null, filtered_count: 0, coverage: {}, metrics: [],
        series: {}, filter_options: {}, limitations: [], window: {},
      });
    }
    await renderShell(path);
    const main = within(screen.getByRole("main"));
    expect(await main.findByRole("heading", { name: title })).toBeTruthy();
    if (firstTab === null) {
      expect(main.queryByRole("tablist")).toBeNull();
      expect(await main.findByText("Модуль не входит в бету")).toBeTruthy();
    } else {
      expect(await main.findByRole("tab", { name: firstTab, selected: true })).toBeTruthy();
      expect(main.getAllByRole("tab")[0]).toBe(main.getByRole("tab", { name: firstTab }));
    }
    if (id === "sli.workstations") {
      expect(await main.findByRole("tab", { name: "Отчёты" })).toBeTruthy();
      expect(main.getByRole("tab", { name: "Проверки" })).toBeTruthy();
    }
    if (id === "sli.workstations" || id === "sli.file-audit") {
      expect(main.queryByRole("tab", { name: "Подключение" })).toBeNull();
    }
    expect(main.queryByText("В разработке")).toBeNull();
  });

  it("keeps file servers in the sidebar and opens unavailable VPN only by direct URL", async () => {
    state.access = adminAccess;
    registryState.preview = true;
    registryState.disabled = ["sli.file-audit"];
    vi.mocked(api.plugins).mockResolvedValueOnce({ items: [{
      plugin_id: "sli.remote-access", package_version: "1.0.0", installed: true, configured: false, enabled: false,
      receiving_data: false, component_runtime: "stopped", queue_state: "idle", revision: 1, last_data_at_utc: null,
    }], can_manage: false });
    await renderShell("/admin/status");
    const nav = screen.getByRole("navigation", { name: "Разделы" });
    await userEvent.click(await within(nav).findByRole("link", { name: "Все модули" }));
    expect(await screen.findByRole("heading", { name: "Модули" })).toBeTruthy();
    expect(within(nav).queryByRole("link", { name: "VPN / NPS" })).toBeNull();
    await userEvent.click(within(nav).getByRole("link", { name: "Файловые серверы" }));
    expect(await screen.findByRole("heading", { name: "Файловые серверы" })).toBeTruthy();
    cleanup();

    await renderShell("/admin/plugins/sli.remote-access");
    expect(await screen.findByText("Модуль не входит в бету")).toBeTruthy();
    expect(screen.queryByRole("link", { name: "VPN / NPS" })).toBeNull();
  });

  it("validates password fields, shows the server error, and confirms a saved change", async () => {
    const user = userEvent.setup();
    const current = "synthetic-current-example";
    const next = "synthetic-replacement-example";
    vi.mocked(api.changePassword)
      .mockRejectedValueOnce(new ApiResponseError(401, "invalid_current_password"))
      .mockResolvedValueOnce({ status: "ok" });
    await renderShell();
    const profile = await screen.findByRole("button", { name: "test.operator" });
    await user.click(profile);
    const menu = within(screen.getByRole("menu"));
    const change = menu.getByRole("menuitem", { name: "Сменить пароль" });
    expect(menu.getByRole("menuitem", { name: "Общие" }).compareDocumentPosition(change))
      .toBe(Node.DOCUMENT_POSITION_FOLLOWING);
    expect(change.compareDocumentPosition(menu.getByRole("menuitem", { name: "Выйти из системы" })))
      .toBe(Node.DOCUMENT_POSITION_FOLLOWING);
    await user.click(change);
    const dialog = within(await screen.findByRole("dialog", { name: "Сменить пароль" }));
    const currentField = dialog.getByLabelText("Текущий пароль");
    const newField = dialog.getByLabelText("Новый пароль");
    const repeatField = dialog.getByLabelText("Повторите новый пароль");
    const save = dialog.getByRole("button", { name: "Сохранить" });
    await user.click(currentField);
    await user.paste(current);
    await user.click(newField);
    await user.paste(next);
    await user.click(repeatField);
    await user.paste(current);
    await user.click(save);
    expect(dialog.getByRole("alert").textContent).toBe("Пароли не совпадают.");
    expect(repeatField.getAttribute("aria-invalid")).toBe("true");
    expect(api.changePassword).not.toHaveBeenCalled();

    await user.clear(repeatField);
    await user.paste(next);
    await user.click(save);
    expect((await dialog.findByRole("alert")).textContent).toBe("Неверный текущий пароль.");
    expect(currentField.getAttribute("aria-invalid")).toBe("true");
    await user.click(save);
    expect(api.changePassword).toHaveBeenLastCalledWith({ current_password: current, new_password: next, repeat_password: next });
    expect(await screen.findByText(/Сохранено в \d\d:\d\d/)).toBeTruthy();
    expect(screen.queryByRole("dialog")).toBeNull();
    await waitFor(() => expect(document.activeElement).toBe(profile));
  });

  it("keeps the administration menu on Status without the related sections expander", async () => {
    state.access = { ...adminAccess, reports: [{ report_key: "operations.readiness", allowed: true }] };
    await renderShell("/admin/status");
    const main = within(screen.getByRole("main"));
    await main.findByRole("heading", { name: "Состояние системы" });
    expect(main.queryByText("Связанные разделы")).toBeNull();
    const nav = screen.getByRole("navigation", { name: "Разделы" });
    expect(within(nav).getByRole("link", { name: "Состояние системы" }).getAttribute("aria-current")).toBe("page");
    expect(within(nav).getByRole("link", { name: "Хранение" }).getAttribute("href")).toBe("/operations");
  });

  it("keeps Status available with a scoped grant and omits the related sections expander", async () => {
    state.access = { ...userAccess, capabilities: [], reports: [{ report_key: "decoys.registry", allowed: true }] };
    await renderShell("/admin/status");
    const main = screen.getByRole("main");
    expect(await within(main).findByRole("heading", { name: "Состояние системы" })).toBeTruthy();
    expect(within(main).queryByText("Связанные разделы")).toBeNull();
  });

  it("removes duplicate administration links from Users and roles", async () => {
    state.access = adminAccess;
    await renderShell("/access");
    const main = screen.getByRole("main");
    expect(within(main).queryByText("Связанные разделы")).toBeNull();
    expect(within(main).queryByRole("link", { name: "Пользователи и доступ" })).toBeNull();
  });

  it("keeps related session settings reachable from Language and time", async () => {
    state.access = adminAccess;
    await renderShell("/admin/language-time");
    const main = screen.getByRole("main");
    const related = await within(main).findByText("Связанные разделы");
    fireEvent.click(related);
    expect(within(related.closest("details")!).getByRole("link").getAttribute("href")).toBe("/settings");
  });

  it("shares one setup request with the status page and clears both views on denial", async () => {
    state.access = adminAccess;
    const setup = vi.mocked(api.setupStatus).mockClear();
    const sample: Awaited<ReturnType<typeof api.setupStatus>> = {
      api_version: "v1", read_only: true, generated_at_utc: "2026-10-13T00:00:00Z", steps: [],
      sources: [], domains: [], domain_controllers: [], domain_controller_source: null, report_domain: null,
      collection: null, agent_collection: { state: "current", checked_at_utc: "2026-10-13T00:00:00Z",
        items: [{ ...fixtureAgent, connection: "online" }], active_agents: 1, current_agents: 1 },
    };
    const original = setup.getMockImplementation();
    try {
      setup.mockResolvedValue(sample);
      const client = await renderShell("/admin/status");
      const count = () => screen.queryByRole("button", { name: "Агенты 1/1" });
      await waitFor(() => expect(count()).not.toBeNull());
      await waitFor(() => expect(screen.getByText(fixtureAgent.name)).toBeTruthy());
      expect(setup).toHaveBeenCalledTimes(1);
      setup.mockRejectedValue(new ApiResponseError(403));
      await client.invalidateQueries({ queryKey: ["setup-status"] });
      await waitFor(() => expect(count()).toBeNull());
      expect(screen.queryByText(fixtureAgent.name)).toBeNull();
      await client.invalidateQueries({ queryKey: ["setup-status"] });
      expect(setup).toHaveBeenCalledTimes(2);

      const nextAgent = { ...fixtureAgent, name: "new-grant-host", connection: "online" as const };
      const next = { ...sample, agent_collection: { ...sample.agent_collection!, items: [nextAgent] } };
      setup.mockResolvedValue(next);
      client.setQueryData(["v4", "access", "shell"], { ...adminAccess, evaluated_at_utc: "2026-10-13T00:02:00Z" });
      await waitFor(() => expect(screen.getByText(nextAgent.name)).toBeTruthy());
      expect(count()).not.toBeNull();
      expect(setup).toHaveBeenCalledTimes(3);
      client.setQueryData(["v4", "access", "shell"], { ...adminAccess, capabilities: ["operations.view"] });
      await waitFor(() => expect(count()).toBeNull());
      expect(screen.queryByText(nextAgent.name)).toBeNull();
      expect(setup).toHaveBeenCalledTimes(3);
    } finally {
      if (original) setup.mockImplementation(original);
    }
  });

  it.each([["online", "0", "1"], ["never_seen", "1", "0"]] as const)("links the header count while an agent is %s", async (connection, silent, online) => {
    state.access = adminAccess;
    vi.mocked(api.setupStatus).mockResolvedValueOnce({ api_version: "v1", read_only: true,
      generated_at_utc: "2026-10-13T00:00:00Z", steps: [], sources: [], domains: [], domain_controllers: [],
      domain_controller_source: null, report_domain: null, collection: null, agent_collection: { state: "error", checked_at_utc: "2026-10-13T00:00:00Z",
        items: [{ ...fixtureAgent, connection }], active_agents: 1, current_agents: 0 },
    });
    await renderShell();
    const header = within(screen.getByRole("banner"));
    const link = await header.findByRole("button", { name: `Агенты ${online}/1` });
    fireEvent.click(link);
    expect(header.getByRole("link", { name: /Все агенты/ }).getAttribute("href")).toBe("/agents");
    expect(link.getAttribute("data-silent")).toBe(silent === "1" ? "true" : null);
    expect(header.queryByRole("status")).toBeNull();
    expect(header.queryByRole("button", { name: /fixture-host/ })).toBeNull();
    expect(screen.queryByRole("dialog")).toBeNull();
  });

  it("computes header agent age from setup checked_at_utc rather than browser clock", async () => {
    state.access = adminAccess;
    for (const skew of [-600_000, 600_000]) {
      cleanup();
      vi.spyOn(Date, "now").mockReturnValue(Date.parse("2026-10-13T00:05:00Z") + skew);
      vi.mocked(api.setupStatus).mockResolvedValueOnce({ api_version: "v1", read_only: true,
        generated_at_utc: "2026-10-13T00:05:00Z", steps: [], sources: [], domains: [], domain_controllers: [],
        domain_controller_source: null, report_domain: null, collection: null,
        agent_collection: { state: "current", checked_at_utc: "2026-10-13T00:05:00Z",
          items: [{ ...fixtureAgent, connection: "online", last_seen: "2026-10-13T00:02:00Z" }], active_agents: 1, current_agents: 1 },
      });
      await renderShell();
      const header = within(screen.getByRole("banner"));
      const pill = await header.findByRole("button", { name: "Агенты 1/1" });
      expect(pill.textContent).toContain("3 мин");
    }
  });

  it("exposes the search icon as a visible keyboard submit action", async () => {
    await renderShell();
    const search = screen.getByRole("search");
    const submit = within(search).getByRole("button", { name: "Выполнить поиск" });
    expect(submit.getAttribute("type")).toBe("submit");
    expect(submit.classList.contains("sli-ds-sr-only")).toBe(false);
    expect(submit.classList.contains("sli-ds-shell__search-submit")).toBe(true);
    submit.focus();
    expect(document.activeElement).toBe(submit);
  });

  it("opens a permitted object directly and preserves a custom period in the event journal link", async () => {
    state.access = { ...userAccess, capabilities: ["objects.view", "events.view"] };
    const objects = { computer: ["41", "Example computer"], user: ["42", "Example user"], ad_group: ["43", "Example group"] };
    const read = vi.mocked(api.v4Objects).mockImplementation(async (params) => {
      const type = params?.get("type") as keyof typeof objects;
      const [id, label] = objects[type];
      return { api_version: "v4", query: params?.get("q") ?? "", items: [{
        object_id: id, object_type: type === "computer" ? "ad_computer" : type, display_name: label, source: "fixture",
      }], state: "available", has_more: false, limits: {} };
    });
    await renderShell("/report/events.journal?period=custom&from=2026-11-26&to=2026-11-28&tz=UTC");
    const header = within(screen.getByRole("search"));
    const input = header.getByRole("searchbox");
    fireEvent.change(input, { target: { value: "Example" } });
    const computers = await header.findByRole("group", { name: "Компьютеры" });
    expect(within(computers).getByRole("link").getAttribute("href")).toBe("/entities/41?computer=true");
    expect(within(await header.findByRole("group", { name: "Пользователи" })).getByRole("link").getAttribute("href")).toBe("/entities/42");
    const group = within(await header.findByRole("group", { name: "Группы" })).getByRole("link");
    const journal = new URL(header.getByRole("link", { name: "Искать в журнале событий" }).getAttribute("href")!, "https://example.test");
    expect(Object.fromEntries(journal.searchParams)).toEqual({ period: "custom", from: "2026-11-26", to: "2026-11-28", tz: "UTC", q: "Example" });
    expect(read.mock.calls.map(([params]) => params?.get("limit"))).toEqual(["5", "5", "5"]);
    group.focus();
    await userEvent.keyboard("{Enter}");
    expect(await screen.findByRole("heading", { name: "Object 43" })).toBeTruthy();
    read.mockReset();
  });

  it("renders the GPO section separately and removes it when GPO is disabled", async () => {
    state.access = { ...userAccess, reports: [...userAccess.reports, { report_key: "ad.gpo.v2", allowed: true }] };
    const client = await renderShell();
    const nav = screen.getByRole("navigation", { name: "Разделы" });
    const gpo = await within(nav).findByRole("region", { name: "Групповые политики" });
    expect(within(gpo).getByRole("link", { name: "Групповые политики" }).getAttribute("href")).toBe("/report/ad.gpo.v2");
    const ad = within(nav).getByRole("region", { name: "Active Directory" });
    expect(within(ad).queryByRole("link", { name: "Групповые политики" })).toBeNull();
    registryState.disabled = ["sli.gpo"];
    await client.invalidateQueries({ queryKey: ["report-v2"] });
    await waitFor(() => expect(within(nav).queryByRole("region", { name: "Групповые политики" })).toBeNull());
    expect(within(nav).getByRole("link", { name: "Пользователи" })).toBeTruthy();
  });
  it("updates menu visibility when the shared report catalog is invalidated", async () => {
    const client = await renderShell();
    const nav = screen.getByRole("navigation", { name: "Разделы" });
    await waitFor(() => expect(within(nav).getByRole("link", { name: "Пользователи" })).toBeTruthy());
    registryState.disabled = ["sli.ad"];
    await client.invalidateQueries({ queryKey: ["report-v2"] });
    await waitFor(() => expect(within(nav).queryByRole("link", { name: "Пользователи" })).toBeNull());
    expect(within(nav).getByRole("link", { name: "Проблемы" })).toBeTruthy();
  });
  it("hides the disabled AD section while keeping permitted core navigation", async () => {
    registryState.disabled = ["sli.ad"];
    await renderShell();
    const nav = screen.getByRole("navigation", { name: "Разделы" });
    await waitFor(() => expect(within(nav).getByRole("link", { name: "Проблемы" })).toBeTruthy());
    expect(within(nav).queryByRole("link", { name: "Пользователи" })).toBeNull();
    expect(within(nav).queryByText("Active Directory")).toBeNull();
  });

  it("builds navigation only from sections the access allows and marks the active item", async () => {
    await renderShell();
    const nav = screen.getByRole("navigation", { name: "Разделы" });
    await waitFor(() => expect(within(nav).getByRole("link", { name: "Пользователи" })).toBeTruthy());
    expect(within(nav).getByRole("link", { name: "Проблемы" }).getAttribute("aria-current")).toBe("page");
    expect(within(nav).getByRole("link", { name: "Проблемы" })).toBeTruthy();
    expect(within(nav).queryByRole("link", { name: "VPN-подключения" })).toBeNull();
    expect(within(nav).queryByRole("link", { name: "Доступ" })).toBeNull();
    expect(screen.queryByRole("button", { name: /Администрирование/ })).toBeNull();
  });

  it("keeps landmarks, skip link and global search", async () => {
    await renderShell();
    expect(screen.getByRole("link", { name: "К основному содержимому" }).getAttribute("href")).toBe("#main");
    expect(screen.getByRole("main")).toBeTruthy();
    expect(screen.getByRole("search")).toBeTruthy();
    expect(screen.getByRole("searchbox", { name: "Глобальный поиск" })).toBeTruthy();
  });

  it("keeps an event context out of the workspace period and opens a normal journal from the menu", async () => {
    state.access = { ...userAccess, capabilities: ["problem.view", "events.view"],
      reports: [{ report_key: "events.journal", allowed: true }] };
    sessionStorage.setItem("sli.workspacePeriod", "period=7d");
    await renderShell("/report/events.journal?event_context=1&period=custom&from=2026-11-26T12%3A00%3A00Z&to=2026-11-26T12%3A20%3A00Z");
    const nav = screen.getByRole("navigation", { name: "Разделы" });
    const journal = await within(nav).findByRole<HTMLAnchorElement>("link", { name: "Журнал событий" });
    const target = new URL(journal.href);
    expect(Object.fromEntries(target.searchParams)).toEqual({ period: "24h" });
    const home = new URL(within(nav).getByRole<HTMLAnchorElement>("link", { name: "Проблемы" }).href);
    expect(home.searchParams.get("period")).toBe("7d");
    expect(sessionStorage.getItem("sli.workspacePeriod")).toBe("period=7d");
  });

  it("requests journal data once with the server time zone after bootstrap", async () => {
    localStorage.setItem("sli.timeZone", "host");
    state.access = { ...userAccess, capabilities: ["problem.view", "events.view"],
      reports: [{ report_key: "events.journal", allowed: true }] };
    type Bootstrap = Awaited<ReturnType<typeof api.bootstrap>>;
    let finishBootstrap!: (response: Bootstrap) => void;
    vi.mocked(api.bootstrap).mockReturnValueOnce(new Promise<Bootstrap>((resolve) => { finishBootstrap = resolve; }));
    const reportData = vi.mocked(api.reportV2Data).mockClear().mockResolvedValue({
      contract_id: "sli.report-result.v2", report_key: "events.journal", state: "ok", items: [],
      has_more: false, next_cursor: null, filtered_count: 0, metrics: [], series: {}, filter_options: {},
      state_details: { reason: "query_completed" }, limitations: [], coverage: { domain_id: 7 }, window: {},
      journal_counts: { all: 19, authentication: 19, failures: 18, service: 0 },
    });
    const previousUrl = window.location.href;
    try {
      await renderShell("/app/report/events.journal?domain=7", false, false, true);
      await screen.findByRole("main");
      expect(reportData).not.toHaveBeenCalled();
      finishBootstrap({ api_version: "v1", effective_role: "viewer", navigation: [],
        api_time_contract: "utc", server_time_zone: "UTC" });
      await screen.findByRole("tab", { name: "Все 19" });
      expect(reportData.mock.calls.map(([key, params]) => [key, params.get("tz")])).toEqual([["events.journal", "UTC"]]);
    } finally {
      window.history.replaceState(null, "", previousUrl);
    }
  });

  it("uses a period picked in the event context for normal journal navigation", async () => {
    state.access = { ...userAccess, capabilities: ["problem.view", "events.view"],
      reports: [{ report_key: "events.journal", allowed: true }] };
    vi.mocked(api.reportV2Data).mockResolvedValue({
      contract_id: "sli.report-result.v2", report_key: "events.journal", state: "ok", items: [],
      has_more: false, next_cursor: null, filtered_count: 0, metrics: [], series: {}, filter_options: {},
      state_details: { reason: "query_completed" }, limitations: [], coverage: { domain_id: 7 }, window: {},
      journal_counts: { all: 19, authentication: 19, failures: 18, service: 0 },
    });
    const previousUrl = window.location.href;
    try {
      await renderShell("/app/report/events.journal?domain=7&event_context=1&period=custom&from=2026-11-26T12%3A00%3A00Z&to=2026-11-26T12%3A20%3A00Z", false, true, true);
      await screen.findByRole("tab", { name: "Все 19" });
      await userEvent.click(await screen.findByLabelText(/Период · Свой период/));
      await userEvent.click(await screen.findByRole("radio", { name: "Последние 2 часа" }));
      const nav = screen.getByRole("navigation", { name: "Разделы" });
      const journal = within(nav).getByRole<HTMLAnchorElement>("link", { name: "Журнал событий" });
      await waitFor(() => {
        expect(sessionStorage.getItem("sli.workspacePeriod")).toBe("period=2h");
        expect(new URLSearchParams(window.location.search).has("event_context")).toBe(false);
        expect(new URL(journal.href).searchParams.get("period")).toBe("2h");
      });
    } finally {
      window.history.replaceState(null, "", previousUrl);
    }
  });

  it.each([
    ["Enter", "/", "24h", 24],
    ["submit", "/?period=2h&domain=7", "2h", 2],
    ["submit", "/?period=custom&from=2026-11-26&to=2026-11-28&tz=Asia%2FBangkok", "custom", 72],
  ])("shows grouped global results after %s from %s", async (method, path, period, hours) => {
    const groups = ["ad.gpo.v2", "security.problems", "events.journal"];
    state.access = { ...userAccess, capabilities: ["problem.view", "events.view"],
      reports: ["ad.gpo.v2", "security.queue", "events.explorer"].map((report_key) => ({ report_key, allowed: true })) };
    const policyGuid = "41700000-0000-4000-8000-000000000002";
    const getDefinition = (key: string) => (key === "ad.gpo.v2" ? gpoMetadata.declaration
      : reportDefinitions.find((report) => report.key === key)!) as unknown as ReportDefinitionDto;
    const definition = vi.spyOn(api, "reportV2Definition").mockImplementation(async (key) => getDefinition(key));
    const read = vi.mocked(api.reportV2Data).mockClear().mockImplementation(async (key, params) => {
      const declared = getDefinition(key);
      const preset = declared.params.find((param) => param.kind === "period");
      const allowed = new Set(["limit", "tz", ...declared.params.map(({ key }) => key), ...(preset ? ["from", "to"] : [])]);
      if (key === "ad.gpo.v2") { allowed.add("domain"); allowed.add("tab"); }
      for (const name of params!.keys()) if (!allowed.has(name)) throw new Error(`report_parameter_unknown:${name}`);
      if (params!.has("period") && !preset?.presets?.some((value) => value === params!.get("period"))) throw new Error("report_period_invalid");
      return {
        contract_id: "sli.report-result.v2", report_key: key, state: "ok",
        has_more: false, next_cursor: null, filtered_count: null, metrics: [], series: {}, filter_options: {},
        state_details: { reason: "query_completed" }, limitations: [], window: {},
        items: key === "ad.gpo.v2" ? [{ guid: policyGuid, display_name: "Example policy" }]
          : key === "security.problems" ? [{ id: 41, title_text: "Example problem" }]
          : [{ id: 42, title_text: "Example event", journal_evidence_available: true },
              { id: 43, title_text: "Restricted event", journal_evidence_available: false }],
        coverage: { domain_id: 7 },
      };
    });
    await renderShell(path);
    const input = screen.getByRole("searchbox", { name: "Глобальный поиск" });
    await userEvent.type(input, "Example");
    if (method === "Enter") await userEvent.keyboard("{Enter}");
    else await userEvent.click(screen.getByRole("button", { name: "Выполнить поиск" }));
    expect((await screen.findByRole("link", { name: "Example policy" })).getAttribute("href")).toContain("domain=7&policy=" + policyGuid);
    expect((await screen.findByRole("link", { name: /Example problem.*#41/ })).getAttribute("href")).toContain("id=41");
    expect((await screen.findByRole("link", { name: "Example event" })).getAttribute("href")).toContain("/events/42?");
    const queue = read.mock.calls.find(([key]) => key === "security.problems")![1]!;
    expect(Date.parse(queue.get("time_to")!) - Date.parse(queue.get("time_from")!)).toBe(hours * 3_600_000);
    if (period === "custom") {
      expect(queue.get("time_from")).toBe("2026-11-25T17:00:00.000Z");
      expect(queue.get("time_to")).toBe("2026-11-28T17:00:00.000Z");
    }
    expect(read.mock.calls.find(([key]) => key === "events.journal")![1]!.get("period")).toBe(period);
    if (period === "2h") for (const key of groups) expect(read.mock.calls.find(([report]) => report === key)![1]!.get("domain")).toBe("7");
    expect(screen.queryByText("Restricted event")).toBeNull();
    expect(screen.getByRole("heading", { name: "Главная страница" })).toBeTruthy();
    await userEvent.click(screen.getByRole("link", { name: "Искать в журнале событий" }));
    expect(await screen.findByRole("heading", { name: "Журнал событий" })).toBeTruthy();
    expect(screen.getByLabelText("Journal query").textContent).toBe("Example");
    definition.mockRestore();
  });

  it("opens the navigation from the mobile toggle and closes it on Escape", async () => {
    await renderShell();
    const shell = document.querySelector("[data-sli-shell]") as HTMLElement;
    const toggle = screen.getByRole("button", { name: "Открыть меню" });
    expect(shell.dataset.menuOpen).toBe("false");
    expect(toggle.getAttribute("aria-expanded")).toBe("false");
    fireEvent.click(toggle);
    expect(shell.dataset.menuOpen).toBe("true");
    expect(toggle.getAttribute("aria-expanded")).toBe("true");
    fireEvent.keyDown(document, { key: "Escape" });
    expect(shell.dataset.menuOpen).toBe("false");
  });

  it("shows the profile menu with logout", async () => {
    await renderShell();
    const profile = await screen.findByRole("button", { name: /test\.operator/ });
    fireEvent.click(profile);
    expect(screen.getByRole("menuitem", { name: "Выйти из системы" })).toBeTruthy();
    fireEvent.keyDown(document, { key: "Escape" });
    expect(screen.queryByRole("menu")).toBeNull();
  });

  it("sets the theme from the profile menu and remembers it", async () => {
    await renderShell();
    fireEvent.click(await screen.findByRole("button", { name: /test\.operator/ }));
    expect(screen.getByRole("menuitemradio", { name: "Тёмная" }).getAttribute("aria-checked")).toBe("true");
    fireEvent.click(screen.getByRole("menuitemradio", { name: "Тёмная" }));
    expect(document.documentElement.getAttribute("data-theme")).toBe("dark");
    expect(localStorage.getItem("sli.theme")).toBe("dark");
    expect(screen.getByRole("menuitemradio", { name: "Тёмная" }).getAttribute("aria-checked")).toBe("true");
    fireEvent.click(screen.getByRole("menuitemradio", { name: "Светлая" }));
    expect(document.documentElement.getAttribute("data-theme")).toBe("light");
    expect(localStorage.getItem("sli.theme")).toBe("light");
    fireEvent.click(screen.getByRole("menuitemradio", { name: "Как в системе" }));
    expect(document.documentElement.getAttribute("data-theme")).toBe("system");
    expect(localStorage.getItem("sli.theme")).toBe("system");
  });

  it("renders the shell in English when the locale is en", async () => {
    setLocaleQuiet("en");
    state.access = { ...userAccess, reports: [...userAccess.reports, { report_key: "ad.gpo.v2", allowed: true }] };
    await renderShell();
    const nav = screen.getByRole("navigation", { name: "Sections" });
    await waitFor(() => expect(within(nav).getByRole("link", { name: "Users" })).toBeTruthy());
    expect(within(nav).getByText("Active Directory")).toBeTruthy();
    const gpo = within(nav).getByRole("region", { name: "Group policies" });
    expect(within(gpo).getByRole("link", { name: "Group policies" }).getAttribute("href")).toBe("/report/ad.gpo.v2");
    expect(within(nav).queryByRole("link", { name: "Home" })).toBeNull();
    expect(screen.getByRole("searchbox", { name: "Global search" })).toBeTruthy();
    fireEvent.click(await screen.findByRole("button", { name: /test\.operator/ }));
    expect(screen.getByRole("menuitem", { name: "Sign out" })).toBeTruthy();
  });

  it.each(["ru", "en"] as const)("opens all permitted admin groups from the work sidebar and returns on mobile in %s", async (locale) => {
    setLocaleQuiet(locale);
    state.access = { ...adminAccess, capabilities: [...adminAccess.capabilities, "reports.design"],
      reports: [...adminAccess.reports, { report_key: "operations.readiness", allowed: true }] };
    await renderShell();
    const nav = screen.getByRole("navigation", { name: locale === "ru" ? "Разделы" : "Sections" });
    const entry = await within(nav).findByRole("link", { name: locale === "ru" ? "Администрирование" : "Administration" });
    expect(entry.getAttribute("href")).toBe("/admin/status");
    fireEvent.click(screen.getByRole("button", { name: locale === "ru" ? "Открыть меню" : "Open menu" }));
    fireEvent.click(entry);
    const titles = locale === "ru" ? ["Система", "Модули"] : ["System", "Modules"];
    for (const title of titles) expect(await within(nav).findByRole("group", { name: title })).toBeTruthy();
    const system = within(await within(nav).findByRole("group", { name: titles[0] }));
    expect(system.getByRole("link", { name: locale === "ru" ? "Хранение" : "Storage" }).getAttribute("href")).toBe("/operations");
    expect(system.getByRole("link", { name: locale === "ru" ? "Общие" : "General" }).getAttribute("href")).toBe("/settings");
    const plugins = within(await within(nav).findByRole("group", { name: titles[1] }));
    expect(plugins.getByRole("link", { name: "Active Directory" }).getAttribute("href")).toBe("/admin/plugins/sli.ad");
    expect(plugins.getByRole("link", { name: locale === "ru" ? "Все модули" : "All modules" }).getAttribute("href")).toBe("/plugins");
    expect(within(nav).getAllByRole("link").filter((link) => link.getAttribute("aria-current") === "page").map((link) => link.getAttribute("href"))).toEqual(["/admin/status"]);
    expect(document.querySelector<HTMLElement>("[data-sli-shell]")?.dataset.menuOpen).toBe("false");
    fireEvent.click(screen.getByRole("button", { name: locale === "ru" ? "Открыть меню" : "Open menu" }));
    const back = within(nav).getByRole("link", { name: locale === "ru" ? /К работе/ : /Back to work/ });
    expect(back.textContent).not.toContain("←");
    fireEvent.click(back);
    await within(nav).findByRole("link", { name: locale === "ru" ? "Администрирование" : "Administration" });
    expect(document.querySelector<HTMLElement>("[data-sli-shell]")?.dataset.menuOpen).toBe("false");
  });

  it("links scoped notification readers only to their permitted admin destination", async () => {
    state.access = { ...userAccess, capabilities: [], reports: [{ report_key: "notifications.deliveries", allowed: true }] };
    await renderShell();
    const nav = screen.getByRole("navigation", { name: "Разделы" });
    const entry = await within(nav).findByRole("link", { name: "Администрирование" });
    expect(entry.getAttribute("href")).toBe("/notifications");
    fireEvent.click(entry);
    await within(nav).findByRole("link", { name: /К работе/ });
    expect(within(nav).getAllByRole("group").map((group) => group.getAttribute("aria-label"))).toEqual(["Система"]);
    expect(within(nav).queryByRole("link", { name: "Доступ" })).toBeNull();
    expect(within(nav).queryByRole("link", { name: "Агенты" })).toBeNull();
  });

  it.each(["ru", "en"] as const)("opens General from the user menu in %s", async (locale) => {
    setLocaleQuiet(locale);
    state.access = adminAccess;
    await renderShell();
    const profile = await screen.findByRole("button", { name: "admin.user" });
    fireEvent.click(profile);
    const menu = within(screen.getByRole("menu"));
    const link = menu.getByRole("menuitem", { name: locale === "ru" ? "Общие" : "General" });
    expect(link.getAttribute("href")).toBe("/settings");
    expect(menu.queryByRole("menuitem", { name: locale === "ru" ? "Оповещения" : "Notifications" })).toBeNull();
    expect(menu.queryByRole("menuitemradio", { name: /Русский|English/ })).toBeNull();
    expect(menu.getByRole("menuitem", { name: /Выйти|Sign out/ })).toBeTruthy();
    fireEvent.click(link);
    await waitFor(() => expect(profile.getAttribute("aria-expanded")).toBe("false"));
    const nav = within(screen.getByRole("navigation", { name: locale === "ru" ? "Разделы" : "Sections" }));
    const settings = nav.getByRole("link", { name: locale === "ru" ? "Общие" : "General" });
    expect(settings.getAttribute("aria-current")).toBe("page");
    const icon = (label: string) => nav.getByRole("link", { name: label }).querySelector("use")?.getAttribute("href");
    expect(icon(locale === "ru" ? "Оповещения" : "Notifications")).not.toBe(icon(locale === "ru" ? "Агенты" : "Agents"));
    expect(icon(locale === "ru" ? "Хранение" : "Storage")).toBe("#i-database");
  });

  it("closes the user menu with Escape or an outside click", async () => {
    state.access = adminAccess;
    await renderShell();
    const profile = await screen.findByRole("button", { name: "admin.user" });
    fireEvent.click(profile);
    expect(profile.getAttribute("aria-expanded")).toBe("true");
    fireEvent.keyDown(document, { key: "Escape" });
    expect(screen.queryByRole("menu")).toBeNull();
    fireEvent.click(profile);
    fireEvent.mouseDown(screen.getByRole("main"));
    expect(screen.queryByRole("menu")).toBeNull();
  });

  for (const path of ["/access", "/access/42", "/access-requests", "/admin", "/settings", "/setup", "/project-readiness", "/notifications"]) {
    it(`renders the admin sidebar with the way back on ${path}`, async () => {
      state.access = { ...adminAccess, reports: [...adminAccess.reports, { report_key: "operations.readiness", allowed: true }] };
      await renderShell(path);
      const nav = screen.getByRole("navigation", { name: "Разделы" });
      await waitFor(() => expect(within(nav).getByRole("link", { name: "Состояние системы" })).toBeTruthy());
      expect(new URL((within(nav).getByRole("link", { name: /К работе/ }) as HTMLAnchorElement).href).pathname).toBe("/");
      expect(within(nav).getByRole("link", { name: "Пользователи и роли" })).toBeTruthy();
      const activeHref = ["/access", "/access/42", "/admin", "/access-requests"].includes(path) ? "/access" : path === "/settings" ? "/settings" : ["/setup", "/project-readiness"].includes(path) ? "/admin/status" : path;
      expect(within(nav).getAllByRole("link").filter((link) => link.getAttribute("aria-current") === "page").map((link) => link.getAttribute("href"))).toEqual([activeHref]);
      expect(within(nav).queryByRole("link", { name: "Проблемы" })).toBeNull();
      expect(within(nav).queryByRole("link", { name: "Пользователи" })).toBeNull();
    });
  }

  it("keeps pages outside the navigation in the work zone", async () => {
    state.access = adminAccess;
    await renderShell("/objects");
    const nav = screen.getByRole("navigation", { name: "Разделы" });
    await waitFor(() => expect(within(nav).getByRole("link", { name: "Проблемы" })).toBeTruthy());
    expect(within(nav).queryByRole("link", { name: /К работе/ })).toBeNull();
    expect(within(nav).getByRole("link", { name: "Администрирование" })).toBeTruthy();
  });

  it("hides administration from users without administration entries", async () => {
    await renderShell();
    await screen.findByRole("button", { name: /test\.operator/ });
    expect(screen.queryByRole("button", { name: "Администрирование" })).toBeNull();
    expect(screen.queryByRole("link", { name: "Администрирование" })).toBeNull();
    expect(screen.queryByRole("link", { name: "Оповещения" })).toBeNull();
  });

  it("shows the zone sidebar in the mobile menu", async () => {
    state.access = adminAccess;
    await renderShell("/access");
    fireEvent.click(screen.getByRole("button", { name: "Открыть меню" }));
    const nav = screen.getByRole("navigation", { name: "Разделы" });
    await waitFor(() => expect(within(nav).getByRole("link", { name: /К работе/ })).toBeTruthy());
  });
});
