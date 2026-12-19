// @vitest-environment jsdom
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import userEvent from "@testing-library/user-event";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { ReportDefinitionDto, ReportResultDto } from "../../api/report-v2-types";
import { localeRuntime, setLocale, t } from "../../i18n";
import { ReportRenderer } from "./ReportRenderer";

const titles = { checks: "Требуют проверки", privileged: "Привилегированные", changes: "Изменения", all: "Все учётные записи", disabled_active: "Активность отключённых учётных записей" };
const visibleTitles = Object.values(titles);
const definition: ReportDefinitionDto = {
  key: "ad.users.v2", section: "reports/identity", title: "Пользователи", description: "", archetype: "inventory-status",
  params: [{ key: "q", kind: "text", label: "Поиск" }, { key: "domain", kind: "domain", label: "Домен", hidden: true },
    { key: "account_rows", kind: "text", label: "Account rows", hidden: true },
    { key: "check", kind: "text", label: "Check", hidden: true },
    { key: "as_of", kind: "text", label: "Состав на дату", hidden: true },
    { key: "department", kind: "choice", label: "Подразделение", options: [{ value: "Ops", label: "Ops" }] },
    { key: "ou", kind: "choice", label: "OU", options: [{ value: "Support", label: "Support" }] },
    { key: "account_state", kind: "choice", label: "Состояние", options: [{ value: "disabled", label: "Отключена" }, { value: "unknown", label: "Нет данных" }] }],
  columns: [{ key: "name", label: "Пользователь", path: "display_name", kind: "text", link: "/app/entities/{entity_id}" },
    { key: "state", label: "Включена", path: "enabled", kind: "boolean" },
    { key: "activity", path: "activity_at", label: "Последняя активность", kind: "datetime" },
    { key: "reason", path: "reason_text", label: "Отклонение", kind: "text" },
    { key: "department", path: "department", label: "Подразделение", kind: "text" },
    { key: "last_workplace", path: "last_workplace", label: "Последний ПК", kind: "text" },
    { key: "privilege_basis", label: "Основание привилегий", path: "privilege_basis", kind: "list" }],
  views: Object.entries(titles).map(([key, title]) => ({ key, title, kind: "table", source: key === "checks" || key === "changes" ? key : "items",
    ...(key === "changes" ? { columns: [{ key: "name", path: "display_name", label: "Пользователь", kind: "text" as const },
      { key: "change", path: "label", label: "Изменение", kind: "text" as const }] } : {}),
    ...(key === "disabled_active" ? { source: key, columns: [
      { key: "name", path: "account_label", label: "Учётная запись", kind: "text" as const },
      { key: "disabled_at", path: "disabled_at", label: "Отключена", kind: "datetime" as const },
      { key: "successful_count", path: "successful_count", label: "Успешных после отключения", kind: "number" as const },
      { key: "refused_count", path: "refused_count", label: "Отклонённых после отключения", kind: "number" as const },
      { key: "last_attempt_at", path: "last_attempt_at", label: "Последняя попытка", kind: "datetime" as const },
      { key: "last_source", path: "last_source", label: "Откуда", kind: "text" as const },
    ] } : {}) })),
  row_key: "id", detail: "fields", export: true, limits: { default: 50, max: 500 }, presets: [], row_links: [], filter_options: {},
};
const calls: URLSearchParams[] = [];
const account = (id: number, name = `Synthetic account ${id}`) => ({ id, entity_id: id, domain_id: 8, display_name: name, sam: `synthetic-${id}`, enabled: true });
const mainReason = { key: "reversible_password", label: "Synthetic primary deviation", severity: "high" };
const otherReason = { key: "password_never_expires", label: "Synthetic secondary deviation", severity: "low" };
const reviewAccount = { ...account(1), severity: "high", review_reasons: [mainReason, otherReason] };
const checkOptions = [
  { value: mainReason.key, label: mainReason.label, count: 7 },
  { value: otherReason.key, label: otherReason.label, count: 1 },
  { value: "disabled_logon", label: "Вход отключённой учётной записи", count: 1 },
  { value: "zero", label: "Zero check", count: 0 },
];

it("puts the selected lockout first on an account with a higher-ranked deviation", async () => {
  const lock = { key: "locked_out", label: "Account lockouts", severity: "high" };
  window.history.replaceState(null, "", "/app/report/ad.users.v2?tab=checks&check=locked_out");
  mock(() => Response.json(page("checks", { items: [{ ...reviewAccount, review_reasons: [{ ...mainReason, severity: "critical" }, lock] }],
    filter_options: { check: [{ value: lock.key, label: lock.label, count: 1 }] } })));
  show();
  const row = (await screen.findByRole("link", { name: "synthetic-1" })).closest("tr")!;
  expect(within(row).getByText(t("reports.ad.users.deviation.locked_out"))).toBeTruthy();
  expect(within(row).queryByText(mainReason.label)).toBeNull();
});

it("uses the OU filter and shared density controls and hides empty optional columns", async () => {
  window.history.replaceState(null, "", "/app/report/ad.users.v2?tab=all&department=Ops");
  const { container } = show();
  const table = await screen.findByRole("table", { name: titles.all });
  expect(screen.getByLabelText("OU", { selector: "button" })).toBeTruthy();
  expect(screen.getByLabelText("Подразделение", { selector: "button" })).toBeTruthy();
  expect(within(table).queryByRole("columnheader", { name: /Подразделение|Последнее рабочее место/ })).toBeNull();
  expect(calls[0].get("department")).toBe("Ops");
  expect(calls[0].get("limit")).toBe("50");
  const density = within(screen.getByRole("group", { name: t("table.density") }));
  fireEvent.click(density.getByRole("button", { name: t("table.density.comfortable") }));
  expect(density.getByRole("button", { name: t("table.density.comfortable"), pressed: true })).toBeTruthy();
  expect(container.querySelector('.sli-ds-table[data-density="comfortable"] [data-sticky]')?.contains(table)).toBe(true);
});
function page(tab: string, overrides: Partial<ReportResultDto> = {}): ReportResultDto {
  return { contract_id: "sli.report-result.v2", report_key: definition.key, state: "ok",
    items: tab === "checks" ? [reviewAccount] : [account(1, `Synthetic ${tab}`)], filtered_count: 1,
    has_more: false, next_cursor: null, metrics: [], series: {},
    coverage: { population: 7, affected_objects: 7, not_evaluated_count: 2 }, filter_options: tab === "checks" ? { check: checkOptions } : {}, limitations: [], window: {},
    collections: tab === "changes" ? { changes: [{ ...account(1), label: "Synthetic change" }] } : {}, ...overrides };
}
function mock(response: (params: URLSearchParams) => Response | Promise<Response> = (params) => new Response(JSON.stringify(page(params.get("tab") ?? "checks"))), raw = definition) {
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = String(input);
    if (url.includes("/security.problems/data?")) {
      const params = new URL(url, "http://example.test").searchParams;
      const counts = params.get("entity_id") === "1" && params.get("domain") === "8" && params.get("population") === "open"
        && params.get("queue_view") === "all" && params.get("limit") === "1" ? { high: 3, medium: 1 } : undefined;
      return new Response(JSON.stringify(page("all", { coverage: { open_by_severity: counts } })));
    }
    if (url.includes("/rows/1/detail?")) return new Response(JSON.stringify(page("all", { items: [{
      ...account(1, "Synthetic all"),
      direct_memberships: [{ id: "group:2", name: "Synthetic team" }],
      privilege_paths: [{
        groupId: "group:2", relation: "direct", nodes: [{ id: "user:1" }, { id: "group:2", name: "Synthetic team" }],
      }, { groupId: "group:3", relation: "nested",
        nodes: [{ id: "user:1", name: "synthetic-1" }, { id: "group:2", name: "Synthetic team" }, { id: "group:3", name: "Synthetic admins" }] }],
      timeline: [
        { id: 1, event_id: 4625, at_utc: "2026-11-20T11:57:00Z", first_seen_utc: "2026-11-20T11:57:00Z", event_count: 1, actor: "synthetic-1", source: "fe80::1" },
        { id: 4, event_id: 4624, at_utc: "2026-11-20T11:53:00Z", event_count: 1, actor: "synthetic-1", source: "::ffff:192.0.2.1" },
        { id: 2, event_id: 4625, at_utc: "2026-11-20T11:51:00Z", first_seen_utc: "2026-11-20T11:51:00Z", event_count: 1, actor: "synthetic-1", source: "fe80::1" },
        { id: 3, event_id: 4728, at_utc: "2026-11-19T11:00:00Z", actor: "synthetic-admin", member: "synthetic-1", target: "Synthetic team" },
      ],
      changes: [{ id: 3, event_id: 4728, at_utc: "2026-11-19T11:00:00Z", actor: "synthetic-admin", member: "synthetic-1", target: "Synthetic team" }],
      computers: [{ computer: "test-ws", at_utc: "2026-11-18T11:00:00Z" }],
    }] })));
    if (url.includes("/rows/2/detail?")) return new Response(JSON.stringify(page("all", { items: [{
      ...account(2),
      direct_memberships: [{ id: "group:2", name: "Synthetic team" }],
      privilege_paths: [{ groupId: "group:2", relation: "direct", nodes: [{ id: "user:2" }, { id: "group:2", name: "Synthetic team" }] }],
    }] })));
    if (!url.includes("/data?")) return new Response(JSON.stringify(raw));
    const params = new URL(url, "http://example.test").searchParams;
    calls.push(params); return response(params);
  }));
}
function show() {
  return render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}><ReportRenderer reportKey={definition.key}/></QueryClientProvider>);
}
beforeEach(() => {
  calls.length = 0;
  window.history.replaceState(null, "", "/app/report/ad.users.v2");
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale("ru"); mock();
});
afterEach(() => { cleanup(); setLocale("ru"); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

it("starts with account rows, filters by nonempty checks, and opens the filtered account", async () => {
  mock((params) => new Response(JSON.stringify(page("checks", params.has("check")
    ? { items: [{ ...account(2), review_reasons: [otherReason] }] } : {}))));
  show();
  const table = await screen.findByRole("table", { name: titles.checks });
  const row = within(table).getByRole("row", { name: /synthetic-1/ });
  expect(within(row).getByText(mainReason.label)).toBeTruthy();
  expect(within(row).queryByText(t("reports.ad.users.list.password_no_expiry"))).toBeNull();
  const more = within(row).getByRole("button", { name: t("reports.ad.users.list.more_deviations", { count: 1 }) });
  fireEvent.click(more);
  expect(within(row).getByText(t("reports.ad.users.list.password_no_expiry"))).toBeTruthy();
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(screen.queryByRole("button", { name: /Zero check/ })).toBeNull();
  expect(calls[0].get("account_rows")).toBe("yes");
  fireEvent.click(screen.getByRole("button", { name: new RegExp(otherReason.label) }));
  const filtered = await screen.findByRole("row", { name: /synthetic-2/ });
  expect(screen.queryByRole("row", { name: /synthetic-1/ })).toBeNull();
  expect(new URLSearchParams(window.location.search).get("check")).toBe(otherReason.key);
  fireEvent.click(filtered);
  const card = within(await screen.findByRole("dialog"));
  expect(card.getByRole("heading", { name: "Synthetic account 2" })).toBeTruthy();
  expect(card.getByText(t("reports.ad.users.list.password_no_expiry"))).toBeTruthy();
  expect(calls.some((params) => params.get("limit") === "1")).toBe(false);
});

it.each([
  ["en", /^AD data as of .*21.*2026/],
  ["ru", /^Данные AD на .*21.*2026/],
] as const)("shows the collection time in the Users header in %s", async (locale, label) => {
  setLocale(locale);
  window.history.replaceState(null, "", "/app/report/ad.users.v2?tab=all&domain=8");
  mock(() => Response.json(page("all", { coverage: { observed_at_utc: "2026-11-21T12:00:00Z" } })));
  show();
  expect(await screen.findByText(label)).toBeTruthy();
});

it("preserves an enabled or disabled filter without offering unknown status", async () => {
  window.history.replaceState(null, "", "/app/report/ad.users.v2?tab=all");
  show();
  await screen.findByRole("table");
  const filter = screen.getByLabelText(t("reports.v2.ad.users.v2.params.account_state.label"), { selector: "button" });
  await userEvent.click(filter);
  const options = await screen.findAllByRole("option");
  expect(options.map((option) => option.dataset.key)).not.toContain("unknown");
  await userEvent.click(options.find((option) => option.dataset.key === "disabled")!);
  await waitFor(() => expect(calls.some((params) => params.get("account_state") === "disabled")).toBe(true));
});

it("links identical logins to their own entities and preserves the filter on return", async () => {
  window.history.replaceState(null, "", "/app/report/ad.users.v2?tab=all&q=synthetic&department=Ops");
  const rows = [
    { ...account(1), sam: "shared", display_name: "east.example.test" + String.fromCharCode(92) + "shared", domain_name: "east.example.test" },
    { ...account(2), sam: "shared", display_name: "west.example.test" + String.fromCharCode(92) + "shared", domain_name: "west.example.test", domain_id: 9 },
  ];
  mock(() => Response.json(page("all", { items: rows, filtered_count: 2 })));
  show();
  const links = await screen.findAllByRole("link", { name: /example.test.*shared/ });
  expect(links.map((link) => new URL(link.getAttribute("href")!, location.origin).pathname)).toEqual(["/app/entities/1", "/app/entities/2"]);
  const href = new URL(links[1].getAttribute("href")!, location.origin);
  const returned = new URL(href.searchParams.get("return_to")!, location.origin);
  expect(Object.fromEntries(returned.searchParams)).toMatchObject({ q: "synthetic", department: "Ops", tab: "all" });
});

it("shows nested privilege paths and links to account-scoped reports", async () => {
  window.history.replaceState(null, "", "/app/report/ad.users.v2?tab=all&domain=8"); show();
  fireEvent.click((await screen.findByRole("link", { name: "synthetic-1" })).closest("tr")!);
  const card = within(await screen.findByRole("dialog"));
  expect(card.getByRole("tab", { name: t("reports.ad.users.card.important"), selected: true })).toBeTruthy();
  const problems = new URL((await card.findByRole("link", { name: "Открытые проблемы: 4 →" })).getAttribute("href")!, window.location.origin);
  expect(problems.pathname).toBe("/app/report/security.problems");
  expect(Object.fromEntries(problems.searchParams)).toMatchObject({ entity_id: "1", domain: "8", population: "open" });
  const changes = new URL(card.getByRole("link", { name: "Изменения объекта →" }).getAttribute("href")!, window.location.origin);
  expect(changes.pathname).toBe("/app/report/security.events.chains");
  expect(Object.fromEntries(changes.searchParams)).toMatchObject({ entity_id: "1", domain: "8", return_to: expect.stringContaining("tab=all") });
  expect(card.queryByRole("tab", { name: "Изменения" })).toBeNull();
  fireEvent.click(card.getByRole("tab", { name: t("reports.ad.users.card.account") }));
  expect(await card.findByRole("heading", { name: "Компьютеры за 30 дней" })).toBeTruthy();
  fireEvent.click(card.getByRole("tab", { name: "Права" }));
  expect((await card.findByRole("link", { name: "Synthetic admins" })).getAttribute("href")).toContain("/app/entities/3");
  expect(card.getAllByRole("list").at(-1)?.querySelectorAll("li")).toHaveLength(3);
  expect(card.getAllByRole("link", { name: "Synthetic team" })).toHaveLength(1);
  fireEvent.click(card.getByRole("tab", { name: "Активность" }));
  expect(await card.findByText(/Отказ во входе · synthetic-1 ×2/)).toBeTruthy();
  expect(card.getByText(/Успешный вход · synthetic-1 · 192\.0\.2\.1/)).toBeTruthy();
  expect(card.queryByText(/fe80:|::ffff:/)).toBeNull();
  expect(card.queryByText(/Добавление в группу/)).toBeNull();
  fireEvent.click(card.getByRole("checkbox", { name: "Свернуть повторы" }));
  expect(card.queryByText(/×2/)).toBeNull();
  expect(card.getByRole("link", { name: "События пользователя" }).getAttribute("href")).toContain("/app/report/events.journal?q=synthetic-1");
});

it("pages fifty at a time, supports back and resets after filtering", async () => {
  window.history.replaceState(null, "", "/app/report/ad.users.v2?tab=all&domain=8");
  mock((params) => new Response(JSON.stringify(page("all", params.get("cursor") === "50"
    ? { items: [account(51)], filtered_count: 51 }
    : { items: Array.from({ length: 50 }, (_, i) => account(i + 1)), filtered_count: 51, has_more: true, next_cursor: "50" }))));
  show(); expect(await screen.findByText("1–50 из 51")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Вперёд" })); expect(await screen.findByText("51–51 из 51")).toBeTruthy();
  expect(screen.queryByRole("link", { name: "synthetic-1" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Назад" })); expect(await screen.findByText("1–50 из 51")).toBeTruthy();
  expect(calls.every((params) => params.get("domain") === "8")).toBe(true);
  fireEvent.click(screen.getByRole("button", { name: "Вперёд" })); await screen.findByText("51–51 из 51");
  fireEvent.change(screen.getByLabelText("Поиск"), { target: { value: "synthetic" } }); fireEvent.submit(screen.getByLabelText("Поиск").closest("form")!);
  expect(await screen.findByText("1–50 из 51")).toBeTruthy();
});

it("requests composition on a date and preserves that date in CSV", async () => {
  window.history.replaceState(null, "", "/app/report/ad.users.v2?tab=privileged&domain=8"); show();
  await screen.findByRole("table", { name: "Привилегированные" });
  fireEvent.change(screen.getByLabelText("Состав на дату"), { target: { value: "2026-10-17" } });
  await waitFor(() => expect(calls.some((params) => params.get("as_of") === "2026-10-17")).toBe(true));
  expect(screen.getByRole("link", { name: "Экспорт CSV" }).getAttribute("href")).toContain("as_of=2026-10-17");
});

it("uses account units on server counts and keeps disabled logons in the review filters", async () => {
  window.history.replaceState(null, "", "/app/report/ad.users.v2?tab=all&domain=8");
  mock((params) => new Response(JSON.stringify(params.get("tab") === "checks"
    ? page("checks", params.get("check") === "disabled_logon" ? { items: [account(2)] } : {})
    : page("all", { coverage: { privileged_accounts: 2 }, filtered_count: 12 }))));
  show();
  expect(await screen.findByRole("tab", { name: "Все учётные записи 12 учётных записей" })).toBeTruthy();
  expect(screen.getByRole("tab", { name: "Привилегированные 2 учётные записи" })).toBeTruthy();
  expect(screen.getByRole("tab", { name: titles.disabled_active })).toBeTruthy();
  expect(screen.getByRole("tab", { name: titles.changes })).toBeTruthy();
  fireEvent.click(screen.getByRole("tab", { name: titles.checks }));
  expect(await screen.findByRole("tab", { name: "Требуют проверки 7 учётных записей" })).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Вход отключённой учётной записи 1" }));
  await screen.findByRole("link", { name: "synthetic-2" });
  expect(calls.some((params) => params.get("tab") === "checks" && params.get("check") === "disabled_logon")).toBe(true);
  fireEvent.click(within(screen.getByRole("radiogroup", { name: "Строк на странице" })).getByRole("radio", { name: "25" }));
  await waitFor(() => expect(calls.some((params) => params.get("tab") === "checks" && params.get("limit") === "25")).toBe(true));
});

it("shows direct memberships without a duplicate privilege path", async () => {
  mock(() => new Response(JSON.stringify(page("checks", { items: [account(2)] }))));
  show();
  fireEvent.click((await screen.findByRole("link", { name: "synthetic-2" })).closest("tr")!);
  const card = within(await screen.findByRole("dialog"));
  expect(card.queryByRole("link", { name: /Открытые проблемы: 0/ })).toBeNull();
  fireEvent.click(card.getByRole("tab", { name: "Права" }));
  expect(await card.findByRole("link", { name: "Synthetic team" })).toBeTruthy();
  expect(card.queryByRole("heading", { name: "Путь привилегии" })).toBeNull();
});

it.each(["active", "disabled", "risk", "semantic"])("normalizes legacy %s links", async (legacy) => {
  window.history.replaceState(null, "", `/app/report/ad.users.v2?tab=${legacy}&q=synthetic`); show();
  await waitFor(() => expect(calls.length).toBeGreaterThan(0)); expect(calls.some((params) => params.get("tab") === legacy)).toBe(false);
  expect(screen.getAllByRole("tab").map((tab) => tab.textContent?.replace(/ \d+ учётн.*$/, ""))).toEqual(visibleTitles); expect(new URLSearchParams(window.location.search).get("q")).toBe("synthetic");
});

it("keeps denied tabs visible without querying or exporting them", async () => {
  mock(undefined, { ...definition, views: definition.views.map((view) => view.key === "privileged" ? { ...view, access: { allowed: false } } : view) });
  show(); await screen.findByRole("table", { name: titles.checks }); fireEvent.click(screen.getByRole("tab", { name: "Привилегированные" }));
  expect(within(await screen.findByRole("alert")).getByText("Нет доступа")).toBeTruthy();
  expect(screen.queryByRole("link", { name: "Экспорт CSV" })).toBeNull(); expect(calls.some((params) => params.get("tab") === "privileged")).toBe(false);
});

it.each(["ru", "en"] as const)("shows partial results without source warnings or invented totals (%s)", async (locale) => {
  setLocale(locale); mock(() => new Response(JSON.stringify(page("checks", { state: "partial", coverage: { not_evaluated_count: null,
    domains: [{ domain_id: 8, domain_name: "example.test", state: "complete", observed_at_utc: "2020-01-01T00:00:00Z" }] },
    state_details: { reason: "freshness_exceeded", source: "dc01.example.test", stale_since_utc: "2020-01-01T00:00:00Z" },
  }))));
  const { container } = show(); await screen.findByRole("table", { name: t("reports.v2.ad.users.v2.views.checks.title") });
  expect(screen.queryByRole("status")).toBeNull();
  expect(container.querySelector(".sli-ds-state--banner")).toBeNull();
  expect(screen.getByRole("link", { name: "synthetic-1" })).toBeTruthy();
  expect(screen.queryByText(/(?:Не оценено|Not evaluated): 0/)).toBeNull();
  expect(screen.queryByText("Полнота не подтверждена")).toBeNull();
});

it("uses all review accounts and SID-selected groups even on a single-row inventory page", async () => {
  window.history.replaceState(null, "", "/app/report/ad.users.v2?tab=all");
  mock(params => Response.json(params.get("tab") === "checks"
    ? page("checks", { coverage: { population: 50, affected_objects: 7, tier0_accounts: 1,
      tier0_groups: [{ name: "Renamed admins", count: 1 }] } })
    : page("all", { items: [{ ...account(1), direct_groups: ["Interactive"] }] })));
  show();
  const groups = await screen.findByRole("heading", { name: t("flagship.users.privGroups") });
  expect(groups.closest("section")?.textContent).toContain("Renamed admins · 1");
  expect(groups.closest("section")?.textContent).not.toContain("Interactive");
  expect(screen.getByRole("heading", { name: t("flagship.users.risks") }).closest("header")?.textContent).toContain("7");
});

it("filters all accounts on input and preserves and clears the search in the URL", async () => {
  window.history.replaceState(null, "", "/app/report/ad.users.v2?tab=all");
  mock((params) => Response.json(page("all", { items: params.has("q") ? [account(2)] : [account(1), account(2)] })));
  show(); await screen.findByRole("table", { name: titles.all });
  const search = screen.getByRole("searchbox", { name: "Поиск" });
  fireEvent.change(search, { target: { value: "synthetic-2" } });
  await waitFor(() => expect(screen.queryByRole("link", { name: "synthetic-1" })).toBeNull());
  await waitFor(() => expect(calls.filter(params => params.get("q") === "synthetic-2")
    .map(params => params.get("tab")).sort()).toEqual(["all", "checks"]));
  expect(new URLSearchParams(window.location.search).get("q")).toBe("synthetic-2");
  fireEvent.change(search, { target: { value: "" } });
  expect(await screen.findByRole("link", { name: "synthetic-1" })).toBeTruthy();
  expect(new URLSearchParams(window.location.search).has("q")).toBe(false);
});

it.each(["users", "temporary_memberships"])("reduces the server tabs and normalizes the removed %s link", async (tab) => {
  window.history.replaceState(null, "", `/app/report/ad.users.v2?tab=${tab}&domain=8`);
  mock(undefined, { ...definition, views: [...definition.views,
    { key: "users", title: "Пользователи", kind: "table", source: "items" },
    { key: "temporary_memberships", title: "Краткое членство в контрольных группах", kind: "table", source: "temporary_memberships" },
  ] });
  show(); await waitFor(() => expect(calls.length).toBeGreaterThan(0));
  expect(screen.getAllByRole("tab").map((item) => item.textContent?.replace(/ \d+ учётн.*$/, ""))).toEqual(visibleTitles);
  expect(calls.every((params) => params.get("tab") === (tab === "users" ? "all" : "checks") && params.get("domain") === "8")).toBe(true);
});


it("requests 25 from the server, keeps the selected sort, and shows the next disjoint page", async () => {
  window.history.replaceState(null, "", "/app/report/ad.users.v2?tab=all&domain=8&sort=state&direction=desc");
  mock((params) => {
    const offset = Number(params.get("cursor") ?? 0);
    const limit = Number(params.get("limit"));
    return Response.json(page("all", { items: Array.from({ length: limit }, (_, i) => account(offset + i + 1)),
      filtered_count: 168, has_more: true, next_cursor: String(offset + limit) }));
  });
  show();
  expect(await screen.findByText("1–50 из 168")).toBeTruthy();
  fireEvent.click(within(screen.getByRole("radiogroup", { name: "Строк на странице" })).getByRole("radio", { name: "25" }));
  expect(await screen.findByText("1–25 из 168")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Вперёд" }));
  expect(await screen.findByText("26–50 из 168")).toBeTruthy();
  expect(screen.queryByRole("link", { name: "synthetic-1" })).toBeNull();
  expect(screen.getByRole("link", { name: "synthetic-26" })).toBeTruthy();
  expect(calls.some((params) => params.get("cursor") === "25" && params.get("limit") === "25"
    && params.get("sort") === "state" && params.get("direction") === "desc")).toBe(true);
});

it("shows observed activity and nested privileges independently of direct groups", async () => {
  window.history.replaceState(null, "", "/app/report/ad.users.v2?tab=all&domain=8");
  mock(() => Response.json(page("all", { items: [{
    ...account(1), enabled: false, activity_at: "2026-11-19T01:00:00Z", activity_source: "active_directory",
    last_workplace: { computer: "IT-WS-007", computer_id: 72, at_utc: "2026-11-18T01:00:00Z", kind: "rdp" },
    nested_privilege_groups: ["Server Operators"], direct_groups: ["Tier1-Admins"],
    privilege_paths: [{ relation: "nested", nodes: [{ id: "user:1" }, { name: "Tier1-Admins" }, { name: "Server Operators" }] }],
  }, { ...account(2), enabled: false }] })), { ...definition,
    columns: [...definition.columns, { key: "groups", path: "direct_groups", label: "Прямые группы", kind: "list" }] });
  show();
  const row = (await screen.findByRole("link", { name: "synthetic-1" })).closest("tr")!;
  expect(within(row).getByText("Отключена")).toBeTruthy();
  expect(within(row).queryByText(new RegExp(t("reports.ad.users.card.source_ad")))).toBeNull();
  expect(within(row).queryByText(/lastLogonTimestamp/)).toBeNull();
  expect(within(row).getByText("Server Operators через Tier1-Admins")).toBeTruthy();
  expect(within(row).getByText("Tier1-Admins")).toBeTruthy();
  expect(within(row).getByRole("link", { name: "IT-WS-007" }).getAttribute("href")).toContain("/app/entities/72");
  expect(within(row).getByText(/RDP/)).toBeTruthy();
  expect(within((screen.getByRole("link", { name: "synthetic-2" })).closest("tr")!).queryByText("IT-WS-007")).toBeNull();
});

it("keeps the account table visible until a same-domain filter response arrives", async () => {
  window.history.replaceState(null, "", "/app/report/ad.users.v2?tab=all&domain=8");
  let completeFilter!: (response: Response) => void;
  const pending = new Promise<Response>((resolve) => { completeFilter = resolve; });
  mock((params) => params.get("q") ? pending : Response.json(page("all", { items: [account(1)] })));
  show();
  await screen.findByRole("link", { name: "synthetic-1" });
  const search = screen.getByRole("searchbox", { name: "Поиск" });
  fireEvent.change(search, { target: { value: "synthetic-2" } });
  fireEvent.submit(search.closest("form")!);
  await waitFor(() => expect(calls.some((params) => params.get("q") === "synthetic-2")).toBe(true));
  expect(screen.getByRole("link", { name: "synthetic-1" })).toBeTruthy();
  completeFilter(Response.json(page("all", { items: [account(2)] })));
  await screen.findByRole("link", { name: "synthetic-2" });
  expect(screen.queryByRole("link", { name: "synthetic-1" })).toBeNull();
});

it("counts disabled accounts and names the empty period", async () => {
  window.history.replaceState(null, "", "/app/report/ad.users.v2?tab=disabled_active&domain=8");
  mock(() => Response.json(page("disabled_active", { items: [], filtered_count: 0, state: "empty" })));
  show();
  await screen.findByRole("tab", { name: titles.disabled_active + " 0" });
  expect(screen.queryByText(/Отключены в последнем снимке AD/)).toBeNull();
  expect(screen.getByText(t("reports.ad.users.list.period_empty")).closest("tbody")).toBeTruthy();
  expect(screen.queryByRole("button", { name: t("reports.ad.users.list.details") })).toBeNull();
});

it("shows the disable and opens the paged attempt panel with the list's domain and period", async () => {
  const id = "8:00000000000000000000000000000001";
  const from = "2026-11-20T00:00:00Z", to = "2026-11-27T00:00:00Z";
  const row = { id, domain_id: 8, account_label: "synthetic-refused", disabled_at: "2026-11-23T09:07:20Z",
    disabled_by: "synthetic-admin", successful_count: 0, refused_count: 4, last_attempt_at: "2026-11-23T09:09:28Z",
    last_source: "dc01.example.test" };
  window.history.replaceState(null, "", "/app/report/ad.users.v2?tab=disabled_active&domain=8");
  mock(() => Response.json(page("disabled_active", { items: [], collections: { disabled_active: [row] },
    window: { from_utc: from, to_utc_exclusive: to } })));
  const listFetch = globalThis.fetch;
  const detail = vi.fn((url: URL) => Response.json(page("disabled_active", url.searchParams.has("cursor") ? {
    items: [{ id: "2", event: 4776, outcome: "refused", observed_at: row.last_attempt_at }],
  } : { items: [{ id: "3", event: 4625, outcome: "refused", observed_at: row.last_attempt_at,
    address: row.last_source, logon_type: "3" }], has_more: true, next_cursor: "25" })));
  vi.stubGlobal("fetch", (input: RequestInfo | URL, init: RequestInit) => String(input).includes("/rows/")
    ? detail(new URL(String(input), window.location.origin)) : listFetch(input, init));
  show();
  const table = await screen.findByRole("table", { name: titles.disabled_active });
  expect(within(table).getAllByRole("columnheader").map((header) => header.textContent)).toEqual([
    "Учётная запись", "Отключена", "Успешных после отключения", "Отклонённых после отключения", "Последняя попытка", "Откуда",
  ]);
  expect(within(table).getByText(row.disabled_by)).toBeTruthy();
  expect(within(table).getByText("0")).toBeTruthy();
  expect(within(table).getByText("4")).toBeTruthy();
  fireEvent.click(within(table).getByRole("row", { name: /synthetic-refused/ }));
  const panel = within(await screen.findByRole("dialog", { name: row.account_label }));
  expect(await panel.findByText("4625")).toBeTruthy();
  expect(panel.getByText("Отклонено")).toBeTruthy();
  expect(panel.getByText(row.last_source)).toBeTruthy();
  expect(detail.mock.calls[0][0].searchParams.get("domain")).toBe("8");
  expect(detail.mock.calls[0][0].searchParams.get("from")).toBe(from);
  expect(detail.mock.calls[0][0].searchParams.get("to")).toBe(to);
  fireEvent.click(panel.getByRole("button", { name: t("table.next") }));
  expect(await panel.findByText("4776")).toBeTruthy();
  expect(detail.mock.calls[1][0].searchParams.get("cursor")).toBe("25");
});

it("opens the account panel beside the table and leaves out the facts the panel shows", async () => {
  window.history.replaceState(null, "", "/app/report/ad.users.v2?tab=privileged");
  mock(() => Response.json(page("privileged", { items: [{ ...account(1), department: "Ops", last_workplace: { computer: "WS-1", at_utc: "2026-11-30T09:00:00Z" } }] })));
  const { container } = show();
  const table = await screen.findByRole("table", { name: titles.privileged });
  expect(within(table).getByRole("columnheader", { name: /Подразделение/ })).toBeTruthy();
  fireEvent.click(within(table).getByRole("row", { name: /synthetic-1/ }));
  await screen.findByRole("dialog");
  expect(container.querySelector(".sli-ds-report__split[data-open] > .sli-ds-drawer[data-inline]")).toBeTruthy();
  expect(container.querySelector(".sli-ds-drawer__scrim")).toBeNull();
  expect(within(table).queryByRole("columnheader", { name: /Подразделение/ })).toBeNull();
  expect(within(table).queryByRole("columnheader", { name: t("reports.ad.users.list.computer") })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: t("drawer.close") }));
  expect(within(table).getByRole("columnheader", { name: /Подразделение/ })).toBeTruthy();
});
