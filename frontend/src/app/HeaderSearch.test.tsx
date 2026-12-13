// @vitest-environment jsdom
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { createMemoryHistory, createRootRoute, createRoute, createRouter, RouterProvider } from "@tanstack/react-router";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import gpoMetadata from "../../../server-dotnet/src/Sli.Server/Gpo/declaration.json";
import reportDefinitions from "../../../server-dotnet/src/Sli.Server/Reporting/V2/report-definitions.json";
import { api } from "../api/client";
import type { ReportDefinitionDto } from "../api/report-v2-types";
import { localeRuntime, setLocale } from "../i18n";
import { TimeZoneContext } from "../shared/time-zone";
import { HeaderSearch } from "./HeaderSearch";

beforeEach(() => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale("ru");
});
afterEach(() => { cleanup(); vi.restoreAllMocks(); });

it("distinguishes identical problem and event titles and navigates via SPA canonical routes", async () => {
  const user = userEvent.setup();
  const policyGuid = "41700000-0000-4000-8000-000000000002";
  const getDefinition = (key: string) => (key === "ad.gpo.v2" ? gpoMetadata.declaration
    : reportDefinitions.find((report) => report.key === key)!) as unknown as ReportDefinitionDto;
  vi.spyOn(api, "reportV2Definition").mockImplementation(async (key) => getDefinition(key));
  vi.spyOn(api, "v4Objects").mockResolvedValue({
    api_version: "v4", query: "агент", object_type: null, state: "empty", items: [], has_more: false, scope_filtered: false, limits: {},
  });
  vi.spyOn(api, "reportV2Data").mockImplementation(async (key) => ({
    contract_id: "sli.report-result.v2", report_key: key, state: "ok",
    has_more: false, next_cursor: null, filtered_count: null, metrics: [], series: {}, filter_options: {},
    limitations: [], window: {}, coverage: { domain_id: 7 },
    items: key === "ad.gpo.v2" ? [{ guid: policyGuid, display_name: "Default Domain Policy" }]
      : key === "security.problems" ? [
        { id: 101, title_text: "Агент SLI остановлен или отключён", queue_participant: "DC01.example.test" },
        { id: 102, title_text: "Агент SLI остановлен или отключён", entity_text: "FS02.example.test" },
      ]
      : [
        { id: 501, title_text: "Успешный вход", journal_evidence_available: true, time_created_utc: "2026-12-12T10:15:00Z", journal_account: "alice", journal_computer: "DC01" },
        { id: 502, title_text: "Успешный вход", journal_evidence_available: true, time_created_utc: "2026-12-12T10:20:00Z", journal_account: "bob", journal_computer: "DC02" },
      ],
  }));

  const root = createRootRoute({
    component: () => <TimeZoneContext.Provider value={{ timeZone: "UTC", setTimeZone: () => undefined }}>
      <HeaderSearch currentSearch="?domain=7" journalQuery={null} onHome canSearchObjects={false}
        reports={new Set(["ad.gpo.v2", "security.queue", "events.explorer"])} onNavigate={() => undefined}/>
    </TimeZoneContext.Provider>,
  });
  const home = createRoute({ getParentRoute: () => root, path: "/", component: () => null });
  const report = createRoute({ getParentRoute: () => root, path: "/report/$reportKey", component: () => null });
  const event = createRoute({ getParentRoute: () => root, path: "/events/$eventId", component: () => null });
  const entity = createRoute({ getParentRoute: () => root, path: "/entities/$entityId", component: () => null });
  const router = createRouter({
    routeTree: root.addChildren([home, report, event, entity]),
    basepath: "/app",
    history: createMemoryHistory({ initialEntries: ["/app/"] }),
  });
  await router.load();
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><RouterProvider router={router}/></QueryClientProvider>);

  const input = screen.getByRole("searchbox", { name: "Глобальный поиск" });
  await user.type(input, "агент");
  await user.keyboard("{Enter}");

  const problems = within(await screen.findByRole("group", { name: "Проблемы" }));
  const p1 = problems.getByRole("link", { name: /#101 · DC01\.example\.test/ });
  const p2 = problems.getByRole("link", { name: /#102 · FS02\.example\.test/ });
  expect(p1.getAttribute("href")).toBe("/app/?domain=7&id=101");
  expect(p2.getAttribute("href")).toBe("/app/?domain=7&id=102");

  const events = within(screen.getByRole("group", { name: "События" }));
  const e1 = events.getByRole("link", { name: /Успешный вход.*12\.12, 10:15 · alice · DC01/ });
  const e2 = events.getByRole("link", { name: /Успешный вход.*12\.12, 10:20 · bob · DC02/ });
  expect(e1.getAttribute("href")).toContain("/app/events/501?");
  expect(e2.getAttribute("href")).toContain("/app/events/502?");

  const policies = within(screen.getByRole("group", { name: "Групповые политики" }));
  expect(policies.getByRole("link", { name: "Default Domain Policy" }).getAttribute("href")).toBe(`/app/report/ad.gpo.v2?domain=7&policy=${policyGuid}`);

  // Clicking a problem link navigates via SPA router directly to "/" without full reload.
  await user.click(p1);
  expect(router.state.location.pathname).toBe("/");
  expect(new URLSearchParams(router.state.location.searchStr).get("id")).toBe("101");
});
