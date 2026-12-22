// @vitest-environment jsdom
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { chooseOption } from "../../../tests/select-option";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { ReportDefinitionDto, ReportResultDto } from "../../api/report-v2-types";
import { ReportRenderer } from "../../app/report-v2/ReportRenderer";
import { ComputerChecks, computerRole } from "./ComputerChecks";
import { OverlayProvider } from "../../design-system";
import { localeRuntime, setLocale, t } from "../../i18n";

const effective = vi.hoisted(() => ({ reports: [] as { report_key: string; allowed: boolean }[], capabilities: [] as string[] }));
vi.mock("../../app/App", async (load) => ({
  ...(await load<typeof import("../../app/App")>()),
  useEffectiveAccess: () => effective,
}));

const columns: ReportDefinitionDto["columns"] = [
  { key: "display_name", path: "display_name", label: "Компьютер", kind: "text", link: "/app/entities/{entity_id}" },
  { key: "computer_type", path: "computer_type", label: "Тип", kind: "state", labels: { server: "Сервер", domain_controller: "Контроллер домена" } },
  { key: "operating_system", path: "operating_system", label: "ОС", kind: "text" },
  { key: "laps_state", path: "laps_state", label: "LAPS", kind: "state", hidden_by_default: true },
];
const definition: ReportDefinitionDto = {
  key: "ad.computers.v6", title: "Компьютеры", description: "", section: "reports/computers", archetype: "inventory-status",
  params: [{ key: "view", label: "Срез", kind: "choice", hidden: true, default: "all" },
    { key: "domain_id", label: "Домен", kind: "domain", hidden: true }, { key: "q", label: "Поиск", kind: "text" },
    { key: "type", label: "Тип", kind: "choice", options: [{ value: "domain_controller", label: "Контроллер домена" }] }],
  columns, views: [{ key: "checks", title: "Требуют проверки", kind: "table", source: "checks" },
    { key: "changes", title: "Изменения", kind: "table", source: "changes", note: "Synthetic computer changes note", columns: [...columns.slice(0, 2),
      { key: "change_type", path: "change_type", label: "Изменение", kind: "text" },
      { key: "before", path: "before", label: "Было", kind: "text" }, { key: "after", path: "after", label: "Стало", kind: "text" }] },
    { key: "computers", title: "Все компьютеры", kind: "table" }],
  row_key: "entity_id", detail: { kind: "inline", key: "entity_id", title: "Почему на проверке", inline: "reasons", row_links: [],
    columns: [{ key: "label", path: "label", label: "Причина", kind: "text" }] },
  export: true, limits: { default: 50, max: 200 }, presets: [], row_links: [], filter_options: {},
};
const host = { entity_id: 1, domain_id: 8, object_guid: "00000000-0000-0000-0000-000000000001", display_name: "synthetic-host", domain_name: "example.test", computer_type: "domain_controller", operating_system: "unknown", reasons: [] };
const check = { id: "computers:laps", key: "laps", title: "Synthetic LAPS check", severity: "medium", severity_text: "Средняя",
  status: "not_evaluated", status_text: "Не оценено", total: 4, new_count: null, is_lower_bound: true, remaining_objects: 1,
  why: "Synthetic reason", action: "Synthetic action", remediation: "Synthetic remediation",
  objects: [{ name: "synthetic-preview", domain_name: "example.test", computer_type: "server" }] };
const page = (overrides: Partial<ReportResultDto> = {}): ReportResultDto => ({
  contract_id: "sli.report-result.v2", report_key: definition.key, state: "partial", items: [check],
  filtered_count: 1, has_more: false, next_cursor: null, metrics: [], series: {}, limitations: [], filter_options: {}, window: {},
  coverage: { population: 4, affected_objects: 4, not_evaluated_count: 1,
    domains: [{ domain_id: 8, domain_name: "example.test", state: "complete", observed_at_utc: new Date().toISOString() }] }, ...overrides,
});
const requests: URLSearchParams[] = [];
let respond: (params: URLSearchParams) => ReportResultDto;
let respondTo: (url: URL) => unknown;
function show(props: Partial<Parameters<typeof ReportRenderer>[0]> = {}) {
  return render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><OverlayProvider><ReportRenderer reportKey={definition.key} {...props}/></OverlayProvider></QueryClientProvider>);
}
beforeEach(() => {
  requests.length = 0;
  effective.reports = [];
  effective.capabilities = [];
  respondTo = () => undefined;
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale("ru");
  window.history.replaceState(null, "", "/app/report/ad.computers.v6?domain_id=8&tab=checks");
  respond = (params) => params.get("tab") === "checks" ? page() : params.get("tab") === "changes"
    ? page({ items: [{ ...host, row_id: "new:1", change_type: "new_object", field: "presence", before: false, after: true }] })
    : page({ state: "ok", items: [host], metrics: [{ key: "all", label: "All", value: 1 }], coverage: {} });
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    const params = new URL(url, "http://example.test").searchParams;
    if (url.includes("/data?")) requests.push(params);
    const response = await (respondTo(new URL(url, "http://example.test")) ?? (url.includes("/data?") ? respond(params) : definition));
    return new Response(JSON.stringify(response));
  }));
});
afterEach(() => { cleanup(); setLocale("ru"); vi.restoreAllMocks(); vi.unstubAllGlobals(); });

it("keeps the destination computer URL when a late logons response pins the period", async () => {
  const key = "ad.computer-logons";
  const logons = { ...definition, key, default_domain_id: 8, views: [], row_key: "computer_key",
    params: [{ key: "domain_id", label: "Домен", kind: "domain" },
      { key: "period", label: "Период", kind: "period", default: "30d", required: true }] };
  let finish!: (result: ReportResultDto) => void;
  const pending = new Promise<ReportResultDto>((resolve) => { finish = resolve; });
  respondTo = (url) => url.pathname.endsWith("/data") ? pending : logons;
  window.history.replaceState(null, "", "/app/report/ad.computer-logons?domain=8&period=custom");
  show({ reportKey: key });
  await waitFor(() => expect(requests[0]?.get("period")).toBe("30d"));
  window.history.replaceState(null, "", "/app/entities/1?computer=true");
  finish(page({ report_key: key, state: "empty", items: [], filtered_count: 0,
    window: { from_utc: "2026-11-01T00:00:00Z", to_utc_exclusive: "2026-12-01T00:00:00Z" } }));
  await screen.findByText(t("reports.computers.logons_empty"));
  expect(window.location.pathname + window.location.search).toBe("/app/entities/1?computer=true");
});

it("opens check deep links, preserves unknown counts and shows no warning for a fresh complete source", async () => {
  const { container } = show();
  await screen.findByText(check.title, { selector: "strong" });
  expect(screen.getAllByRole("tab").map((tab) => tab.textContent)).toEqual(["Требуют проверки", "Изменения", "Все компьютеры"]);
  expect(screen.getByRole("tab", { name: "Требуют проверки" }).getAttribute("aria-selected")).toBe("true");
  expect(container.querySelector(".sli-ds-review-list__item")?.hasAttribute("open")).toBe(false);
  expect(container.querySelector(".sli-ds-review-list__new")?.textContent).toBe("—");
  expect(container.querySelector(".sli-ds-review-list__total")?.textContent).toBe("4");
  expect(container.querySelectorAll('.sli-ds-callout[data-tone="warning"]')).toHaveLength(0);
  expect(requests).toHaveLength(1);
  expect(requests[0].get("tab")).toBe("checks");
  expect(screen.queryByText(/Нет компьютеров/)).toBeNull();
});

it.each(["ru", "en"] as const)("omits missing assessments and removes data commentary in %s", async (locale) => {
  setLocale(locale);
  respond = () => page({ items: [{ ...check, key: "missing", title: "Missing check", status: "not_evaluated", status_text: t("reports.ad.checks.status.not_evaluated"), total: null }, check],
    coverage: { not_evaluated_count: 50, observed_at_utc: "2026-11-13T12:00:00Z" },
    limitations: [{ code: "synthetic", text: "Synthetic removed limitation" }] });
  const { container } = show();
  await screen.findByText(check.title, { selector: "strong" });
  const summary = container.querySelector(".sli-ds-review-list__summary")!;
  expect(screen.queryByText("Missing check")).toBeNull();
  expect(summary.querySelector(".sli-ds-review-list__total")?.textContent).toBe("4");
  expect(summary.textContent).not.toContain("synthetic-preview");
  expect(container.querySelector(".sli-ds-review-list__heading")?.textContent).toBe([
    "severity", "title", "status_text", "new_count", "total",
  ].map((key) => t(`reports.ad.checks.column.${key}` as Parameters<typeof t>[0])).join(""));
  expect(summary.textContent).toContain(check.status_text);
  expect(summary.textContent).not.toContain("2026");
  expect(container.textContent).not.toMatch(/Компьютер может попадать|A computer may/);
  expect(container.textContent).not.toContain("Synthetic removed limitation");
  expect(screen.queryByText(t("reports.passport.more"))).toBeNull();
  expect(container.querySelectorAll(".sli-ds-state--banner, .sli-ds-callout")).toHaveLength(0);
  fireEvent.click(summary);
  expect(screen.getByRole("button", { name: "synthetic-preview" })).toBeTruthy();
});

it("keeps workspace navigation in the report tab strip", async () => {
  const onAdditionalTab = vi.fn();
  show({ additionalTabs: [{ key: "logons", label: "Входы на компьютеры" }], onAdditionalTab });
  await screen.findByText(check.title, { selector: "strong" });
  expect(screen.getAllByRole("tablist")).toHaveLength(1);
  expect(screen.getAllByRole("tab").map((tab) => tab.textContent)).toEqual([
    "Требуют проверки", "Изменения", "Все компьютеры", "Входы на компьютеры",
  ]);
  fireEvent.click(screen.getByRole("tab", { name: "Входы на компьютеры" }));
  expect(onAdditionalTab).toHaveBeenCalledExactlyOnceWith("logons", expect.any(URLSearchParams));
});

it("opens the exact entity from its name and from the preview with the report filters in the return link", async () => {
  effective.capabilities = ["objects.computers"];
  show();
  await screen.findByText(check.title, { selector: "strong" });
  fireEvent.click(screen.getByText(check.title, { selector: "strong" }).closest("summary")!);
  fireEvent.click(screen.getByRole("button", { name: "synthetic-preview" }));
  expect(screen.getByRole("dialog", { name: "synthetic-preview" })).toBeTruthy();
  fireEvent.click(screen.getByRole("tab", { name: "Все компьютеры" }));
  const name = await screen.findByRole("link", { name: "synthetic-host" });
  const entity = new URL(name.getAttribute("href")!, "http://example.test");
  expect(entity.pathname).toBe("/app/entities/1");
  expect(entity.searchParams.get("computer")).toBe("true");
  const returnUrl = new URL(entity.searchParams.get("return_to")!, "http://example.test");
  expect(returnUrl.pathname).toBe("/app/report/ad.computers.v6");
  expect(returnUrl.searchParams.get("tab")).toBe("computers");
  expect(returnUrl.searchParams.get("domain_id")).toBe("8");
  fireEvent.click(screen.getByRole("row", { name: /synthetic-host/ }));
  const drawer = screen.getByRole("dialog", { name: "synthetic-host" });
  expect(within(drawer).getByRole("link", { name: t("reports.computers.expand") }).getAttribute("href")).toBe(name.getAttribute("href"));
  expect(within(drawer).getByText("Контроллер домена")).toBeTruthy();
});

it("opens inventory in the same domain without a preselected computer and searches while typing", async () => {
  window.history.replaceState(null, "", "/app/report/ad.computers.v6?domain_id=8");
  respond = (params) => params.get("tab") === "checks" ? page()
    : page({ state: "ok", items: [{ ...host, dns_host_name: params.has("q") ? "synthetic-host.example.test" : null }] });
  show();
  await screen.findByText(check.title, { selector: "strong" });
  expect(screen.getByRole("tab", { name: "Требуют проверки", selected: true })).toBeTruthy();
  fireEvent.click(screen.getByRole("tab", { name: "Все компьютеры" }));
  await screen.findByRole("button", { name: "synthetic-host" });
  expect(screen.queryByRole("complementary")).toBeNull();
  fireEvent.change(screen.getByRole("searchbox", { name: t("reports.computers.search") }), { target: { value: "example" } });
  await screen.findByText("example", { selector: "mark" });
  expect(requests.at(-1)?.get("q")).toBe("example");
  expect(requests.at(-1)?.get("cursor")).toBeNull();
  expect(requests.every((request) => (request.get("domain") ?? request.get("domain_id")) === "8")).toBe(true);
  expect(screen.queryByRole("columnheader", { name: "ОС" })).toBeNull();
  expect(screen.queryByText(t("reports.ad.state.not_collected"))).toBeNull();
});

it("retains cursor pagination on inventory and never shows another tab's rows", async () => {
  respond = (params) => params.get("tab") === "computers"
    ? page({ state: "ok", items: [{ ...host, entity_id: params.get("cursor") ? 2 : 1, display_name: params.get("cursor") ? "synthetic-next" : host.display_name }],
      has_more: !params.get("cursor"), next_cursor: params.get("cursor") ? null : "opaque" }) : page();
  show();
  await screen.findByText(check.title, { selector: "strong" });
  fireEvent.click(screen.getByRole("tab", { name: "Все компьютеры" }));
  await screen.findByRole("button", { name: "synthetic-host" });
  fireEvent.click(screen.getByRole("button", { name: t("table.next") }));
  await screen.findByRole("button", { name: "synthetic-next" });
  expect(requests.at(-1)?.get("cursor")).toBe("opaque");
  fireEvent.click(screen.getByRole("tab", { name: "Требуют проверки" }));
  await waitFor(() => expect(screen.queryByRole("button", { name: "synthetic-next" })).toBeNull());
});

it("keeps checks selected after URL persistence and restores tabs through browser history", async () => {
  const first = show();
  await screen.findByText(check.title, { selector: "strong" });
  expect(new URLSearchParams(window.location.search).get("tab")).toBe("checks");
  first.unmount();
  show();
  await screen.findByText(check.title, { selector: "strong" });
  fireEvent.click(screen.getByRole("tab", { name: "Все компьютеры" }));
  await screen.findByRole("button", { name: "synthetic-host" });
  window.history.back();
  await waitFor(() => expect(screen.getByRole("tab", { name: "Требуют проверки" }).getAttribute("aria-selected")).toBe("true"));
});

it("shows observed snapshot changes and the empty state without the explanatory paragraph", async () => {
  window.history.replaceState(null, "", "/app/report/ad.computers.v6?tab=changes&domain_id=8");
  const screenWithChanges = show();
  expect(await screen.findByRole("cell", { name: "Впервые обнаружен" })).toBeTruthy();
  expect(screen.getByRole("tab", { name: "Изменения", selected: true })).toBeTruthy();
  expect(screen.queryByText("Synthetic computer changes note")).toBeNull();
  expect(requests.map((params) => params.get("tab"))).toEqual(["changes"]);

  screenWithChanges.unmount();
  respond = () => page({ state: "partial", state_details: { reason: "history_missing" }, items: [] });
  show();
  expect((await screen.findByText(t("reports.ad.directory.history_missing"))).closest("tbody")).toBeTruthy();
  expect(screen.queryByText(t("reports.states.empty.text"))).toBeNull();
  expect(screen.queryByText("Synthetic computer changes note")).toBeNull();
});

it("opens the server-filtered computer list for the count instead of the full inventory", async () => {
  const noAgent = { ...check, key: "no_sli_agent", title: "Enabled computers without an SLI agent" };
  respond = (params) => params.get("check") ? page({ items: [{ name: "synthetic-match", entity_id: 4, domain_id: 8 }] }) : page({ items: [noAgent] });
  show();
  fireEvent.click((await screen.findByText(noAgent.title, { selector: "strong" })).closest("summary")!);
  expect(screen.queryByText(t("reports.ad.computers.actor"))).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: t("reports.ad.computers.show_matches", { count: 4 }) }));
  expect(await screen.findByRole("button", { name: "synthetic-match" })).toBeTruthy();
  expect(requests.at(-1)?.get("check")).toBe("no_sli_agent");
  expect(requests.at(-1)?.get("tab")).toBe("checks");
  expect(requests.at(-1)?.get("domain") ?? requests.at(-1)?.get("domain_id")).toBe("8");
});

it.each([
  ["en", "No computers need review"],
  ["ru", "Нет компьютеров, требующих проверки"],
] as const)("shows the checks empty phrase without a review list (%s)", async (locale, message) => {
  setLocale(locale);
  const evaluated = { ...check, status: "no_comparison", status_text: null, total: 0, is_lower_bound: false, objects: [] };
  respond = () => page({ state: "ok", coverage: { affected_objects: 0, not_evaluated_count: 0 },
    items: [evaluated, { ...evaluated, id: "low", key: "low", severity: "low" }] });
  const { container } = show();
  expect((await screen.findByText(message)).getAttribute("role")).toBe("status");
  expect(container.querySelector(".sli-ds-review-list")).toBeNull();
});

it.each(["ok", "partial"] as const)("hides checks without an assessment and keeps the %s result unknown", (state) => {
  const client = new QueryClient();
  const result = page({ state, coverage: { affected_objects: 0, not_evaluated_count: state === "partial" ? 1 : 0 },
    items: [{ ...check, total: null }] });
  const { container } = render(<QueryClientProvider client={client}><ComputerChecks result={result} onSelect={vi.fn()} params="domain=8"/></QueryClientProvider>);
  expect(screen.queryByText(check.title)).toBeNull();
  expect(screen.getByRole("status").textContent).toBe(t("reports.ad.directory.incomplete"));
  expect(screen.queryByText(t("reports.ad.computers.no_checks"))).toBeNull();
  expect(container.querySelector(".sli-ds-review-list")).toBeNull();
  expect(computerRole("unknown")).toBe("—");
});

it("does not infer a complete review from zeros in a partial computer result", () => {
  const result = page({ coverage: { affected_objects: 0, not_evaluated_count: 0 },
    items: [{ ...check, status: "no_comparison", status_text: null, total: 0, objects: [] }] });
  render(<QueryClientProvider client={new QueryClient()}><ComputerChecks result={result} onSelect={vi.fn()} params="domain=8"/></QueryClientProvider>);
  expect(screen.getByRole("status").textContent).toBe(t("reports.ad.directory.incomplete"));
  expect(screen.queryByText(t("reports.ad.computers.no_checks"))).toBeNull();
  expect(screen.queryByRole("button", { name: t("reports.v2.ad.computers.v6.views.computers.title") })).toBeNull();
});

it("shows server filter counts and reloads the inventory with the selected role", async () => {
  window.history.replaceState(null, "", "/app/report/ad.computers.v6?domain_id=8&tab=computers");
  respond = (params) => page({ state: "ok", items: [{ ...host, display_name: params.has("type") ? "synthetic-matching-host" : host.display_name }],
    coverage: { agents: { enabled: 43, installed: 1, silent: 0, absent: 42 } },
    filter_options: { type: [{ value: "domain_controller", label: "Controller", count: 4 }] } });
  show();
  expect(await screen.findByText("1/43")).toBeTruthy();
  await chooseOption(await screen.findByLabelText("Тип", { selector: "button" }), "domain_controller");
  expect(screen.getByLabelText("Тип", { selector: "button" }).textContent).toContain("Контроллер домена (4)");
  await screen.findByRole("button", { name: "synthetic-matching-host" });
  expect(requests.at(-1)?.get("type")).toBe("domain_controller");
});

it("uses exact computer scope for problems and sends workstation logons to the full report", async () => {
  const computer = { ...host, computer_type: "workstation", dns_host_name: "synthetic-host.example.test" };
  effective.reports = ["ad.computer-logons", "security.queue", "events.explorer", "security.events.chains"].map((report_key) => ({ report_key, allowed: true }));
  respond = (params) => params.has("object_guid")
    ? page({ state: "ok", items: [{ row_id: "event:1", change_type: "membership_added", group_name: "synthetic-group", source_event_id: 9 }] })
    : page({ state: "ok", items: [computer] });
  respondTo = (url) => {
    if (url.pathname.endsWith("/security.problems/data")) return page({ coverage: { open_by_severity: { critical: 2 } } });
    if (url.pathname.endsWith("/rows/1/detail")) return page({ items: [
      { source_event_id: 15, user_name: "synthetic-user", observed_at_utc: "2026-11-22T07:13:00Z" },
      { source_event_id: 14, user_name: "synthetic-user", observed_at_utc: "2026-11-22T07:12:00Z" },
    ], computer_logon_activity: { days: [], total: 2, typical: 2, top: { account: "synthetic-user", count: 2 } } });
  };
  window.history.replaceState(null, "", "/app/report/ad.computers.v6?domain_id=8&tab=computers");
  show();
  fireEvent.click(await screen.findByRole("button", { name: "synthetic-host" }));
  const card = await screen.findByRole("dialog", { name: "synthetic-host" });
  const problems = (await within(card).findByText("Открытые проблемы")).parentElement!;
  const count = await within(problems).findByRole("link", { name: /Критическая 2/ });
  const target = new URL(count.getAttribute("href")!, "http://example.test");
  expect(target.pathname).toBe("/app/report/security.problems");
  expect(Object.fromEntries(target.searchParams)).toMatchObject({ domain: "8", entity_id: "1", population: "open" });
  expect(within(card).getByRole("link", { name: "Открыть журнал событий" }).getAttribute("href")).toContain("synthetic-host.example.test");
  expect(within(card).queryByRole("tab", { name: "Изменения" })).toBeNull();
  expect(within(card).queryByRole("tab", { name: "Входы" })).toBeNull();
  const logons = new URL(within(card).getByRole("link", { name: t("reports.computers.logons_link") }).getAttribute("href")!, target.origin);
  expect(logons.pathname).toBe("/app/report/ad.computer-logons");
  expect(logons.searchParams.get("station")).toBe("1");
});

it("opens every open state for the computer and keeps the scope in the queue request", async () => {
  effective.reports = [{ report_key: "security.queue", allowed: true }];
  window.history.replaceState(null, "", "/app/report/ad.computers.v6?domain_id=8&tab=computers");
  const finding = (id: number, status: string, title_text: string) => ({
    id, status, title_text, severity: "high", entity_text: "synthetic-host",
  });
  const related = [finding(21, "new", "Synthetic new"), finding(22, "active", "Synthetic active"), finding(23, "review", "Synthetic review")];
  respondTo = (url) => {
    if (url.pathname.endsWith("/security.problems/data")) {
      if (url.searchParams.get("limit") === "1") return page({ coverage: { open_by_severity: { high: 3 } } });
      const { searchParams: params } = url;
      const scoped = params.get("domain") === "8" && params.get("entity_id") === "1" && params.get("population") === "open";
      const items = scoped ? related : [...related, finding(24, "closed", "Synthetic closed")];
      return page({ state: "ok", items, filtered_count: items.length, coverage: { open_by_severity: { high: items.length } } });
    }
    if (url.pathname.endsWith("/security.problems")) return {
      ...definition, key: "security.problems", title: "Проблемы", archetype: "queue", export: false, views: [],
      params: [{ key: "entity_id", kind: "text" }, { key: "population", kind: "choice" }, { key: "queue_view", kind: "choice" }],
    };
  };
  const computer = show();
  fireEvent.click(await screen.findByRole("button", { name: "synthetic-host" }));
  const card = await screen.findByRole("dialog", { name: "synthetic-host" });
  const link = await within(card).findByRole("link", { name: /Высокая 3/ });
  const target = new URL(link.getAttribute("href")!, "http://example.test");
  computer.unmount();
  show({ reportKey: "security.problems", initialSearch: target.search });
  for (const name of [/Synthetic new/, /Synthetic active/, /Synthetic review/])
    expect(await screen.findByRole("link", { name })).toBeTruthy();
  // The card's number is the number of rows of the list its link opens.
  expect(screen.getAllByRole("link", { name: /Synthetic (new|active|review|closed)/ })).toHaveLength(3);
  expect(target.searchParams.has("fold")).toBe(false);
  expect(screen.queryByRole("link", { name: /Synthetic closed/ })).toBeNull();
  const count = requests.find((params) => params.get("entity_id") === "1" && params.get("limit") === "1");
  const queue = requests.find((params) => params.get("entity_id") === "1" && params.get("limit") === "50");
  for (const params of [count, queue]) {
    expect(params?.get("domain")).toBe("8");
    expect(params?.get("population")).toBe("open");
    expect(params?.get("queue_view")).toBe("all");
    // Folded like the queue, so one line there is one problem here.
    expect(params?.has("fold")).toBe(false);
    expect(params?.has("time_from")).toBe(false);
    expect(params?.has("time_to")).toBe(false);
  }
});

const logons: ReportDefinitionDto = { ...definition, key: "ad.computer-logons", title: "Входы на компьютеры", export: false,
  params: [{ key: "period", label: "Период", kind: "period", default: "30d", required: true },
    { key: "domain_id", label: "Домен", kind: "domain", hidden: true }, { key: "user", label: "Пользователь", kind: "text" },
    { key: "with_logons", label: "Только ПК со входами", kind: "choice", hidden: true },
    { key: "service_logons", label: "Сетевые и служебные входы", kind: "choice" }],
  views: [{ key: "table", kind: "table" }],
  row_key: "computer_key",
  columns: [{ key: "name", label: "Компьютер", kind: "text", path: "display_name" },
    { key: "domain", label: "Домен", kind: "text", path: "domain_name" },
    { key: "count", label: "Входов за период", kind: "number", path: "login_count" },
    { key: "last", label: "Последний вход", kind: "datetime", path: "last_observed_logon_at_utc" },
    { key: "observation_state", label: "Наблюдения", kind: "state", path: "observation_state" }],
};

it.each(["en", "ru"] as const)("shows a local account with either domain scope in %s", async (locale) => {
  setLocale(locale);
  const definition = { ...logons, default_domain_id: 8,
    filter_options: { domain: [{ value: "8", label: "example.test" }, { value: "9", label: "second.example.test" }] } };
  const station = { computer_key: "server:21", outside_ad: true, display_name: "TEST-PC21", login_count: 5 };
  respondTo = (url) => url.pathname.endsWith("/detail")
    ? page({ report_key: logons.key, state: "ok", items: [{ row_id: "daily", user_name: "TEST-PC21\\local-user", repeat_count: 5,
      first_seen_utc: "2026-11-10T00:00:00Z", observed_at_utc: "2026-11-10T00:05:00Z" }] })
    : url.pathname.endsWith("/data")
      ? page({ report_key: logons.key, state: "ok", items: [station], coverage: {},
        window: { from_utc: "2026-11-01T00:00:00Z", to_utc_exclusive: "2026-12-01T00:00:00Z" } })
      : definition;
  window.history.replaceState(null, "", "/app/report/ad.computers.v6?nav_view=logons&domain=9");
  show({ reportKey: logons.key });
  const row = await screen.findByRole("row", { name: /TEST-PC21/ });
  const label = locale === "en" ? "No AD match" : "Не сопоставлен с AD";
  expect(within(row).getByRole("cell", { name: label })).toBeTruthy();
  expect(requests[0].get("domain")).toBe("9");
  fireEvent.click(row);
  const local = await screen.findByRole("row", { name: /local-user/ });
  expect(within(local).getByRole("cell", { name: /TEST-PC21\\local-user ×5/ })).toBeTruthy();
  expect(within(local).queryByRole("link")).toBeNull();
  await chooseOption(screen.getByRole("button", { name: /second.example.test/ }), "");
  await waitFor(() => expect(requests.at(-1)?.has("domain")).toBe(false));
  expect(await screen.findByRole("cell", { name: label })).toBeTruthy();
});

it("pins the first logon window and restores the station after a source event", async () => {
  const key = logons.key;
  const details: URLSearchParams[] = [];
  const from = "2026-11-01T00:00:00.123456Z";
  const to = "2026-12-01T00:00:00.123456Z";
  const at = "2026-11-21T12:00:00Z";
  respondTo = (url) => {
    if (url.pathname.endsWith(key)) return logons;
    if (url.pathname.endsWith("/detail")) {
      details.push(url.searchParams);
      return page({ report_key: key, state: "ok", items: [
        { row_id: "observation-20", source_event_id: 20, observed_at_utc: at, user_name: "EXAMPLE\\alice", user_display_name: "Alice Morgan" },
        { row_id: "observation-21", observed_at_utc: at, user_name: "EXAMPLE\\admin" },
      ] });
    }
    if (url.pathname.endsWith("/data")) {
      const next = url.searchParams.has("cursor");
      const workstation = { computer_key: next ? "12" : "11", computer_type: "workstation", login_count: 2,
        display_name: next ? "LAB-WS02" : "LAB-WS01", observation_state: "observed" };
      const items = url.searchParams.get("with_logons") === "yes" || next ? [workstation] : [workstation,
        { computer_key: "13", login_count: 0, display_name: "LAB-WS03", observation_state: "empty_unverified" },
        { computer_key: "14", login_count: 0, display_name: "LAB-WS04", observation_state: "not_collected" }];
      return page({ report_key: key, state: "ok", items, has_more: !next, next_cursor: next ? null : "opaque",
        window: { from_utc: from, to_utc_exclusive: to } });
    }
  };
  window.history.replaceState(null, "", "/app/report/ad.computers.v6?nav_view=logons&domain_id=8&period=30d");
  const screenWithLogons = show({ reportKey: key });
  const station = await screen.findByRole("row", { name: /LAB-WS01/ });
  expect(requests[0].get("period")).toBe("30d");
  expect(window.location.search).toContain("period=custom");
  expect(requests[0].get("with_logons")).toBe("yes");
  expect(screen.queryByRole("row", { name: /LAB-WS03|LAB-WS04/ })).toBeNull();
  const onlyObserved = screen.getByRole("checkbox", { name: t("reports.v2.ad.computer-logons.params.with_logons.label") });
  expect(screen.queryByRole("checkbox", { name: /Сетевые/ })).toBeNull();
  fireEvent.click(onlyObserved);
  const uncollected = await screen.findByRole("row", { name: /LAB-WS04/ });
  expect(within(uncollected).queryByRole("cell", { name: "0" })).toBeNull();
  fireEvent.click(uncollected);
  expect(screen.queryByRole("complementary")).toBeNull();
  expect(details).toHaveLength(0);
  fireEvent.click(onlyObserved);
  await waitFor(() => expect(screen.queryByRole("row", { name: /LAB-WS03/ })).toBeNull());

  fireEvent.click(await screen.findByRole("row", { name: /LAB-WS01/ }));
  const eventLink = await screen.findByRole("link", { name: "#20" });
  const event = new URL(eventLink.getAttribute("href")!, "http://example.test");
  expect(event.pathname).toBe("/app/events/20");
  const returnTo = event.searchParams.get("return_to")!;
  expect(new URL(returnTo, "http://example.test").searchParams.get("station")).toBe("11");
  expect(within(screen.getByRole("row", { name: /EXAMPLE\\admin/ })).queryByRole("link")).toBeNull();
  expect(screen.getByRole("cell", { name: "Alice Morgan" })).toBeTruthy();

  screenWithLogons.unmount();
  window.history.replaceState(null, "", returnTo);
  show({ reportKey: key });
  expect(await screen.findByRole("complementary", { name: "LAB-WS01" })).toBeTruthy();
  const nextPage = screen.getAllByRole<HTMLButtonElement>("button", { name: t("table.next") }).find((button) => !button.disabled)!;
  fireEvent.click(nextPage);
  await screen.findByRole("row", { name: /LAB-WS02/ });
  expect(requests.at(-1)?.get("cursor")).toBe("opaque");
  for (const params of [...requests.slice(1), ...details]) {
    expect(params.get("period")).toBe("custom");
    expect(params.get("from")).toBe(from);
    expect(params.get("to")).toBe(to);
    expect(params.get("domain")).toBe("8");
  }
  expect(station.textContent).toContain("LAB-WS01");
});

it("shows the logons empty state in the table without a detail request", async () => {
  const details = vi.fn();
  respondTo = (url) => {
    if (url.pathname.endsWith(logons.key)) return logons;
    if (url.pathname.endsWith("/detail")) return details();
    if (url.pathname.endsWith("/data")) {
      return page({ report_key: logons.key, state: "empty", items: [], filtered_count: 0, coverage: {} });
    }
  };
  window.history.replaceState(null, "", "/app/report/ad.computers.v6?nav_view=logons&domain_id=8&with_logons=yes");
  show({ reportKey: logons.key });
  expect(await screen.findByText(t("reports.computers.logons_empty"))).toBeTruthy();
  expect(screen.getByText(t("reports.computers.logons_empty")).closest("tbody")).toBeTruthy();
  expect(screen.getByRole<HTMLInputElement>("checkbox", { name: t("reports.v2.ad.computer-logons.params.with_logons.label") }).checked).toBe(true);
  expect(details).not.toHaveBeenCalled();
});
