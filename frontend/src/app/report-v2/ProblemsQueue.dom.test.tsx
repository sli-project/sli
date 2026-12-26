// @vitest-environment jsdom
import { chooseOption } from "../../../tests/select-option";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { cleanup, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { createRootRoute, createRoute, createRouter, RouterProvider } from "@tanstack/react-router";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { api, ApiResponseError } from "../../api/client";
import type { ReportDefinitionDto, ReportResultDto } from "../../api/report-v2-types";
import definitions from "../../../../server-dotnet/src/Sli.Server/Reporting/V2/report-definitions.json";
import { OverlayProvider } from "../../design-system";
import { localeRuntime, setLocale, t } from "../../i18n";
import { formatNumber } from "../../shared/format";
import { WorkspacePeriodContext } from "../workspace-period";
import { category, ProblemJournal, ProblemsQueue } from "./ProblemsQueue";
import { ReportRenderer } from "./ReportRenderer";

const access = vi.hoisted(() => ({ canManage: true }));
vi.mock("../App", () => ({
  useEffectiveAccess: () => ({ capabilities: access.canManage ? ["investigations.manage"] : [] }),
  useTimeZone: () => ({ timeZone: "UTC" }),
}));

const key = "security.problems";
const definition: ReportDefinitionDto = {
  key, title: "Security problems", section: "investigation", description: "", archetype: "queue",
  params: [{ key: "queue_view", kind: "choice", label: "View" }, { key: "queue_assignee", kind: "text", label: "Assignee" }, { key: "q", kind: "text", label: "Search" }],
  filter_options: { domain: [{ label: "example.test", value: "7" }] }, columns: [], views: [], row_key: "id",
  detail: { title: "Evidence", kind: "sub", key: "id", columns: [], row_links: [] }, export: false,
  presets: [], row_links: [], limits: { default: 50, max: 200 },
};
const page = (items: ReportResultDto["items"], total = items.length): ReportResultDto => ({
  contract_id: "sli.report-result.v2", report_key: key, state: "ok", items, filtered_count: total, has_more: false, next_cursor: null,
  filter_options: {}, metrics: [], window: {}, coverage: {}, limitations: [], series: { show_assignment: true, queue_counts: { all: 3, open: 2, active: 1, deferred: 0, resolved: 0 } },
});

const problem = {
  id: 41, rule_code: "semantic.qw.password-spray", title_text: "Password spray", severity: "high", status: "new", entity_text: "operator.one", actor_text: "192.0.2.28",
  rule_name: "Password attempts across multiple accounts",
  occurrence_count: 2, evidence_total: 64, last_seen_utc: "2026-11-22T11:52:43Z",
  queue_attack: { accounts: ["operator.one", "operator.two"], addresses: ["192.0.2.28"], account_count: 12, event_count: 64 },
};
const second = { ...problem, id: 42, rule_code: "synthetic", rule_name: null, title_text: "Repeated sign-in failures", occurrence_count: 1, queue_attack: null };
const third = { ...second, id: 43, status: "active", title_text: "Audit policy changed" };
const evidence = { event_id: 4625, event_db_id: 712, event_record_id: 120519, evidence_id: 712, channel: "Security", hostname: "example-dc", time_created_utc: "2026-11-22T11:52:43Z" };

async function problemPage(name?: string | RegExp) {
  return (await screen.findByRole("heading", { level: 1, name })).closest("section")!;
}

beforeEach(() => {
  access.canManage = true;
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  vi.spyOn(api, "tableView").mockResolvedValue({ item: {} });
  setLocale("en");
  window.history.replaceState(null, "", "/app/report/security.problems");
});
afterEach(() => { cleanup(); setLocale("ru"); vi.restoreAllMocks(); });

it("categorizes published Home rules in both languages", () => {
  const groups = [
    ["brute", "qw.password-success", "qw.password-brute-force"],
    ["spray", "qw.password-spray"],
    ["privilege", "qw.disabled-account-logon", "qw.privileged-group-addition", "qw.workstation-local-admin"],
    ["kerberos", "qw.kerberoasting"],
    ["kerberosAttack", "qw.asrep-roasting"],
    ["agent", "qw.agent-tamper", "qw.agent-silenced"],
    ["audit", "security.dc_scheduled_task_created", "security.audit_controls_changed", "qw.audit-disabled", "qw.security-log-cleared"],
  ] as const;
  for (const locale of ["en", "ru"] as const) {
    setLocale(locale);
    for (const [key, ...rules] of groups)
      for (const rule of rules) expect(category(`semantic.${rule}`)).toBe(t(`problems.queue.${key}`));
  }
});

function renderQueue(data = (params: URLSearchParams) => {
  if (params.has("id")) return page([{ ...(params.get("id") === "43" ? third : problem), queue_participant: "operator.one" }]);
  if (params.get("fold") === "false") return page([problem, second]);
  return page(params.get("queue_view") === "active" ? [third] : [problem, third]);
}, initialSearch = "domain=7", otherPeriod = false) {
  const report = definitions.find((report) => report.key === key)!;
  vi.spyOn(api, "reportV2Definition").mockResolvedValue({ ...definition, params: report.params as ReportDefinitionDto["params"] });
  vi.spyOn(api, "riskResponsibles").mockResolvedValue({ items: [{ id: 8, username: "reviewer" }] });
  vi.spyOn(api, "reportV2Detail").mockResolvedValue(page([evidence]));
  const reads = vi.spyOn(api, "reportV2Data").mockImplementation(async (_, params) => data(params));
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  const reportView = <ReportRenderer reportKey={key} initialSearch={initialSearch}/>;
  render(<QueryClientProvider client={client}><OverlayProvider>
    {otherPeriod ? <WorkspacePeriodContext.Provider value={{ period: { preset: "7d" }, setPeriod: vi.fn() }}>
      {reportView}
    </WorkspacePeriodContext.Provider> : reportView}
  </OverlayProvider></QueryClientProvider>);
  return reads;
}

it.each(["en", "ru"] as const)("keeps the NTLM workstation title and fact in %s", async locale => {
  setLocale(locale);
  const values = { workstation: "WS-01", account_count: 12, attempts: 64 };
  const title = t("security.problems.presentation.ntlm_spray_title", values);
  const fact = t("security.problems.presentation.ntlm_spray_fact", values);
  renderQueue(() => page([{ ...problem, title_text: title, queue_fact: fact, actor_text: null,
    queue_attack: { ...problem.queue_attack, addresses: [], workstation: "WS-01" } }]));
  const link = await screen.findByRole("link", { name: title });
  expect(link.closest("td")?.textContent).toContain(fact);
});

it("shows the changed directory object and initiator in their own columns", async () => {
  const title = "AdminSDHolder permissions changed";
  renderQueue(() => page([{ ...second, rule_code: "semantic.qw.dc-adminsdholder", title_text: title,
    entity_messages: ["AdminSDHolder", "Administrator", "LAB-DC01"], actor_text: "Administrator" }]));
  const row = (await screen.findByRole("link", { name: title })).closest("tr")!;
  const headers = within(row.closest("table")!).getAllByRole("columnheader");
  const cells = within(row).getAllByRole("cell");
  const column = (label: string) => cells[headers.findIndex(header => header.textContent?.includes(label))];
  expect(column(t("problems.queue.object")).textContent).toMatch(/^AdminSDHolder/);
  expect(column(t("problems.queue.actor")).textContent).toContain("Administrator");
});

it("links the event initiator and computer independently of the reporting host", async () => {
  const user = userEvent.setup();
  renderQueue(() => page([{ ...second, title_text: "Security log cleared", entity_text: "dc01",
    actor_text: "EXAMPLE\\hcadmin", queue_source: "dc01", queue_links: [
      { label: "EXAMPLE\\hcadmin", entity_id: 501, entity_type: "ad_user" },
      { label: "dc01", entity_id: 502, entity_type: "ad_computer" },
    ] }]));
  const title = await screen.findByRole("link", { name: "Security log cleared" });
  expect(within(title.closest("tr")!).getByText("EXAMPLE\\hcadmin")).toBeTruthy();
  await user.click(title);
  const card = within(await problemPage("Security log cleared"));
  expect((await card.findByRole("link", { name: "EXAMPLE\\hcadmin" })).getAttribute("href")).toBe("/app/entities/501");
  expect(card.getByRole("link", { name: "dc01" }).getAttribute("href")).toBe("/app/entities/502?computer=true");
});

it.each([true, false])("uses only confirmed computer links for a password workstation (matched %s)", async (matched) => {
  const user = userEvent.setup();
  renderQueue(() => page([{ ...problem, title_text: "Workstation sign-in failures", actor_text: null,
    entity_text: "station-5", queue_attack: { accounts: ["operator-5"], addresses: [], workstation: "station-5" },
    queue_links: [
      { label: "operator-5", entity_id: 513, entity_type: "ad_user" },
      ...(matched ? [{ label: "station-5", entity_id: 514, entity_type: "ad_computer" }] : []),
    ] }]));
  await user.click(await screen.findByRole("link", { name: "Workstation sign-in failures" }));
  const card = within(await problemPage("Workstation sign-in failures"));
  expect((await card.findByRole("link", { name: "operator-5" })).getAttribute("href")).toBe("/app/entities/513");
  const station = card.getByText("station-5");
  if (matched) expect(station.closest("a")?.getAttribute("href")).toBe("/app/entities/514?computer=true");
  else expect(station.closest("a")).toBeNull();
});

it("shows the source and published totals and labels the missing account names on the card", async () => {
  const user = userEvent.setup();
  renderQueue(() => page([{ ...problem, rule_code: "semantic.qw.password-brute-force",
    queue_attack: { accounts: Array.from({ length: 20 }, (_, i) => "account-" + i), account_count: 499,
      event_count: 1266499, addresses: ["192.0.2.83"], source_attack: true },
    queue_links: [{ label: "192.0.2.83", entity_id: 503, entity_type: "ip_address" }] }]));
  const title = await screen.findByRole("link", { name: "Password spray" });
  const row = within(title.closest("tr")!);
  expect(row.getByText("192.0.2.83")).toBeTruthy();
  expect(row.getByText(/499 accounts · 1,266,499 attempts/)).toBeTruthy();
  await user.click(title);
  const card = within(await problemPage());
  expect(await card.findByText(/and 479 more/)).toBeTruthy();
  expect(card.getByRole("link", { name: "192.0.2.83" }).getAttribute("href")).toBe("/app/entities/503");
});

it("keeps the problem link and its complete details in one cell", async () => {
  renderQueue(() => page([{ ...problem, queue_attack: { ...problem.queue_attack, address_count: 23,
    first: "2026-11-21T00:00:00Z", last: "2026-11-21T18:01:00Z", successful_sign_in_count: 0 } }]));
  const link = await screen.findByRole("link", { name: "Password spray" });
  const cell = link.closest("td")!;
  const full = "12 accounts · 64 attempts · 18 hr 1 min · Successful sign-ins from these addresses: 0";
  const details = within(cell).getByText("· " + full);
  expect(cell.title).toBe(full);
  expect(details.getAttribute("title")).toBe(full);
  expect(details.closest("tr")).toBe(link.closest("tr"));
  expect(within(screen.getByRole("table")).getAllByRole("row")).toHaveLength(2);
});
const auditEvent = (id: number, setting = "9215", delta = "%%8448") => ({
  ...evidence, event_db_id: id, evidence_id: id, event_id: 4719, event_record_id: 5000 + id,
  subcategory_guid: `{0CCE${setting}-69AE-11D9-BED3-505054503030}`, observed_value: delta,
});

it.each([
  ["en", "Logon", "success auditing removed", "failure auditing removed"],
  ["ru", "Вход в систему", "аудит успеха отключён", "аудит отказа отключён"],
] as const)("ties each unlinked 4719 to its own change and account across pages in %s", async (locale, setting, success, failure) => {
  setLocale(locale);
  const user = userEvent.setup();
  renderQueue(undefined, "domain=7&problem=43");
  const first = { ...auditEvent(3), account: "alice", event_link_available: false };
  const second = { ...auditEvent(4, "9215", "%%8450"), account: "bob", event_link_available: false,
    subcategory_guid: first.subcategory_guid.slice(1, -1).toLowerCase(), time_created_utc: "2026-11-22T11:53:46Z" };
  vi.mocked(api.reportV2Detail).mockImplementation(async (_, __, params) => params.get("cursor")
    ? page([second, evidence]) : { ...page([first]), has_more: true, next_cursor: "next" });
  const table = within(await screen.findByRole("table", { name: t("problems.card.events") }));
  const button = table.getByRole("button", { name: setting + ": " + success });
  button.focus();
  await user.keyboard("{Enter}");
  await user.click(screen.getByRole("button", { name: t("table.loadMore") }));
  const record4 = within((await table.findByText("5004")).closest("dl")!);
  const record3 = within(table.getByText("5003").closest("dl")!);
  expect(record3.getByText(success)).toBeTruthy();
  expect(record4.getByText(failure)).toBeTruthy();
  expect(record3.queryByText(failure)).toBeNull();
  expect(record4.queryByText(success)).toBeNull();
  expect(record3.getByText("alice")).toBeTruthy();
  expect(record4.getByText("bob")).toBeTruthy();
  expect(record3.queryByText("bob")).toBeNull();
  expect(record4.queryByText("alice")).toBeNull();
  expect(record3.getByText(/11:52:43/)).toBeTruthy();
  expect(record4.getByText(/11:53:46/)).toBeTruthy();
  for (const record of [record3, record4]) {
    expect(record.getByText("Security")).toBeTruthy();
    expect(record.getByText("example-dc")).toBeTruthy();
  }
  const summary = table.getByRole("button", { name: setting + ": " + success + " · " + failure }).closest("tr")!;
  expect(within(summary).getAllByRole("cell").slice(-2).map(cell => cell.textContent)).toEqual(["—", "example-dc"]);
  expect(table.getAllByRole("button")).toHaveLength(2);
  expect(table.getByText(/4625/)).toBeTruthy();
  expect(table.queryByRole("link")).toBeNull();
});

it.each(["TEST\\alice", "OTHER\\alice"])("keeps original 4719 accounts per record and separates sources and opposing changes (%s)", async other => {
  renderQueue(undefined, "domain=7&problem=43");
  vi.mocked(api.reportV2Detail).mockResolvedValue(page([
    { ...auditEvent(3), source: "dc-a", account: "Alice", account_raw: "TEST\\alice" },
    { ...auditEvent(4, "9215", "%%8449"), source: "dc-b", account: "Alice", account_raw: other },
  ]));
  const table = within(await screen.findByRole("table", { name: t("problems.card.events") }));
  const button = table.getByRole("button", { name: "Logon: success auditing removed · success audit enabled" });
  expect(within(button.closest("tr")!).getAllByRole("cell").slice(-2).map(cell => cell.textContent)).toEqual(["—", "—"]);
  await userEvent.click(button);
  const record3 = within(table.getByText("5003").closest("dl")!);
  const record4 = within(table.getByText("5004").closest("dl")!);
  expect(record3.getByText("dc-a")).toBeTruthy();
  expect(record4.getByText("dc-b")).toBeTruthy();
  expect(record3.getByText("success auditing removed")).toBeTruthy();
  expect(record4.getByText("success audit enabled")).toBeTruthy();
  expect(record3.getByText("TEST\\alice")).toBeTruthy();
  expect(record4.getByText(other)).toBeTruthy();
});

it.each([
  ["en", "alex", "alex"],
  ["ru", "alex", "alex"],
  ["en", "EXAMPLE\\alex", "OTHER\\alex"],
  ["ru", "EXAMPLE\\alex", "OTHER\\alex"],
  ["en", "EXAMPLE\\alex", "EXAMPLE\\alex"],
  ["ru", "EXAMPLE\\alex", "EXAMPLE\\alex"],
] as const)("checks the projected 4719 actor across pages in %s (%s and %s)", async (locale, left, right) => {
  setLocale(locale);
  const user = userEvent.setup();
  renderQueue(undefined, "domain=7&problem=43");
  const first = { ...auditEvent(3), account: left, hostname: "dc-a.example.test", source: "dc-a.example.test",
    event_link_available: false };
  const next = { ...auditEvent(4, "9215", "%%8450"), account: right, hostname: "dc-b.example.test",
    source: "dc-b.example.test", event_link_available: false, time_created_utc: "2026-11-22T11:53:46Z",
    subcategory_guid: first.subcategory_guid.slice(1, -1).toLowerCase() };
  vi.mocked(api.reportV2Detail).mockImplementation(async (_, __, params) => params.get("cursor")
    ? page([next]) : { ...page([first]), has_more: true, next_cursor: "next" });
  const table = within(await screen.findByRole("table", { name: t("problems.card.events") }));
  const button = table.getByRole("button", { name: /^(Logon|Вход в систему):/ });
  expect(within(button.closest("tr")!).getAllByRole("cell").slice(-2).map(cell => cell.textContent))
    .toEqual([left, first.source]);
  await user.click(button);
  await user.click(screen.getByRole("button", { name: t("table.loadMore") }));
  const record4 = within((await table.findByText("5004")).closest("dl")!);
  const record3 = within(table.getByText("5003").closest("dl")!);
  expect(record3.getByText(left)).toBeTruthy();
  expect(record4.getByText(right)).toBeTruthy();
  expect(record3.getByText(first.source)).toBeTruthy();
  expect(record4.getByText(next.source)).toBeTruthy();
  expect(table.queryByRole("link")).toBeNull();
  expect(within(table.getByRole("button").closest("tr")!).getAllByRole("cell").slice(-2).map(cell => cell.textContent))
    .toEqual(["—", "—"]);
});

it("does not borrow missing 4719 fields or decode restricted rows", async () => {
  renderQueue(undefined, "domain=7&problem=43");
  vi.mocked(api.reportV2Detail).mockResolvedValue(page([
    { ...auditEvent(3), source: "dc-a", account: "alice" },
    { ...auditEvent(4), hostname: null, source: null, account: null, note: "private actor" },
    { ...auditEvent(5), subcategory_guid: null, observed_value: null, event_link_available: false },
  ]));
  const table = within(await screen.findByRole("table", { name: t("problems.card.events") }));
  const button = table.getByRole("button", { name: "Logon: success auditing removed" });
  expect(within(button.closest("tr")!).getAllByRole("cell").slice(-2).map(cell => cell.textContent)).toEqual(["—", "—"]);
  await userEvent.click(button);
  const missing = within(table.getByText("5004").closest("dl")!);
  expect(missing.getByText("success auditing removed")).toBeTruthy();
  expect(missing.queryByText(/alice|dc-a|private actor/)).toBeNull();
  expect(table.queryByText("5005")).toBeNull();
  await userEvent.click(table.getByRole("button", { name: "4719" }));
  expect(table.getByText("5005")).toBeTruthy();
  expect(table.queryByRole("link")).toBeNull();
  expect(table.queryByText(/%%84|private actor/)).toBeNull();
});

it("groups copied audit settings across pages and discloses even unlinked members", async () => {
  setLocale("ru");
  renderQueue(undefined, "domain=7&problem=43");
  const first = { ...auditEvent(1), event_link_available: false, event_record_id: null, hostname: "<b>dc</b>" };
  vi.mocked(api.reportV2Detail).mockImplementation(async (_, __, params) => params.get("cursor")
    ? page([{ ...auditEvent(3), subcategory_guid: first.subcategory_guid.slice(1, -1).toLowerCase() },
      auditEvent(4, "9215", "%%8450"), evidence])
    : { ...page([first, auditEvent(2, "9210", "%%8449")]), has_more: true, next_cursor: "next" });
  const table = within(await screen.findByRole("table", { name: t("problems.card.events") }));
  const user = userEvent.setup();
  const logon = "Вход в систему: аудит успеха отключён";
  await user.click(table.getByRole("button", { name: logon }));
  expect(table.getByText("Security")).toBeTruthy();
  expect(table.queryByRole("link")).toBeNull();
  expect(within(table.getByRole("button", { name: logon }).closest("tr")!).getByText("<b>dc</b>").querySelector("b")).toBeNull();
  expect(table.getByText("Security").closest("dl")!.querySelector("b")).toBeNull();
  await user.click(screen.getByRole("button", { name: t("table.loadMore") }));
  expect(await table.findByText("5003")).toBeTruthy();
  expect(table.getByText("5004")).toBeTruthy();
  expect(table.getAllByRole("button", { name: /Вход в систему:/ })).toHaveLength(1);
  expect(table.queryByRole("columnheader", { name: t("problems.queue.account") })).toBeNull();
  expect(table.getByText(logon + " · аудит отказа отключён")).toBeTruthy();
  expect(table.getByText("Изменение состояния безопасности: аудит успеха включён")).toBeTruthy();
  expect(table.getByText(/4625/)).toBeTruthy();
  expect(table.getAllByRole("link").map(a => a.getAttribute("href"))).toEqual(["/app/events/3", "/app/events/4"]);
});

it.each([
  ["en", "dc-b", "—"],
  ["en", "dc-a", "dc-a"],
  ["ru", "dc-b", "—"],
  ["ru", "dc-a", "dc-a"],
] as const)("limits the preview after grouping and keeps unrelated events in %s with second source %s", async (locale, source, expected) => {
  setLocale(locale);
  vi.spyOn(api, "problemsTrend").mockResolvedValue({
    from: "2026-11-22T00:00:00Z", to: "2026-11-23T00:00:00Z", bucket: "hour", kinds: [],
    open_by_severity: { critical: 0, high: 1, medium: 0, low: 0 }, items: [],
  });
  vi.spyOn(api, "reportV2Definition").mockResolvedValue(definition);
  vi.spyOn(api, "reportV2Data").mockResolvedValue(page([third]));
  const account = "EXAMPLE\\alex";
  vi.spyOn(api, "reportV2Detail").mockResolvedValue(page([
    { ...auditEvent(1), source: "dc-a", account }, { ...auditEvent(2), source, account }, evidence,
    auditEvent(3, "9210", "%%8449"), auditEvent(4, "ffff"),
  ]));
  render(<QueryClientProvider client={new QueryClient()}><OverlayProvider>
    <ReportRenderer reportKey={key} startScreen initialSearch="domain=7"/>
  </OverlayProvider></QueryClientProvider>);
  await userEvent.click(await screen.findByRole("link", { name: third.title_text }));
  const preview = within(await screen.findByRole("dialog"));
  const group = await preview.findByText(locale === "en" ? "Logon: success auditing removed" : "Вход в систему: аудит успеха отключён");
  const table = within(group.closest("table")!);
  expect(table.queryByRole("columnheader", { name: t("problems.queue.account") })).toBeNull();
  expect(table.queryByText(/alex/)).toBeNull();
  expect(within(group.closest("tr")!).getByText(expected)).toBeTruthy();
  expect(preview.getByText(locale === "en" ? "Security State Change: success audit enabled"
    : "Изменение состояния безопасности: аудит успеха включён")).toBeTruthy();
  expect(preview.getByText(t("home.event.4625"))).toBeTruthy();
  expect(preview.queryByText(/ffff/)).toBeNull();
});

it("keeps the journal row and link for each repeated 4719", async () => {
  vi.spyOn(api, "reportV2Detail").mockResolvedValue(page([auditEvent(1), auditEvent(2)]));
  render(<QueryClientProvider client={new QueryClient()}>
    <ProblemJournal definition={definition} finding={43} domain="7"/>
  </QueryClientProvider>);
  expect((await screen.findAllByRole("link", { name: "4719" })).map(a => a.getAttribute("href")))
    .toEqual(["/app/events/1", "/app/events/2"]);
});

it("opens a row without a cohort directly and shows its exact evidence", async () => {
  const user = userEvent.setup();
  const reads = renderQueue();
  const attack = await screen.findByRole("link", { name: "Password spray" });
  await user.click(attack);
  const panel = await problemPage("Password spray · 192.0.2.28 · 12 accounts · 64 attempts");
  expect(await within(panel).findByText("Failed logon · 4625")).toBeTruthy();
  expect(within(panel).getByText("Password attempts across multiple accounts")).toBeTruthy();
  expect(reads.mock.calls.some(([, params]) => params.has("cohort"))).toBe(false);
  expect(within(panel).queryByText("120519")).toBeNull();
  await user.click(within(panel).getByRole("button", { name: "Failed logon · 4625" }));
  expect(within(panel).getByText("Security")).toBeTruthy();
  expect(within(panel).getByText("120519")).toBeTruthy();
  expect(within(panel).getByRole("link", { name: t("problems.queue.original") }).getAttribute("href")).toBe("/app/events/712");
  expect(within(panel).getByRole("link", { name: t("problems.drawer.journal") }).getAttribute("href"))
    .toBe("/app/report/events.journal?finding=41&domain=7&hide_open_problem_evidence=off");
  await user.click(within(panel).getByRole("button", { name: "Next problem" }));
  const audit = await problemPage("Audit policy changed");
  const journal = await within(audit).findByRole<HTMLAnchorElement>("link", { name: t("problems.drawer.journal") });
  expect(Object.fromEntries(new URL(journal.href).searchParams)).toEqual({
    finding: "43", domain: "7", view: "all", hide_open_problem_evidence: "off",
  });
  expect(within(audit).getAllByText("Audit policy changed")).toHaveLength(1);
  expect(within(audit).queryByRole("heading", { name: t("problems.queue.rule") })).toBeNull();
  await user.click(screen.getByRole("button", { name: t("problems.queue.closeDetails") }));
});

it.each(["array", "string"])("expands a non-address group by row and title with a cohort as %s", async (format) => {
  const user = userEvent.setup();
  const cohort = ["rule-entity", "synthetic", "a".repeat(64), "b".repeat(64)];
  const group = { ...second, problem_cohort: format === "string" ? JSON.stringify(cohort) : cohort, occurrence_count: 2 };
  const other = { ...second, id: 44, title_text: "Another sign-in problem" };
  const reads = renderQueue((params) => params.has("cohort") ? page([second, other]) : page([group]));
  const title = await screen.findByRole("button", { name: group.title_text });
  await user.click(within(title.closest("tr")!).getByText("operator.one"));
  await screen.findByRole("link", { name: other.title_text });
  expect(reads.mock.calls.find(([, params]) => params.has("cohort"))?.[1].get("cohort")).toBe(JSON.stringify(cohort));
  await user.click(title);
  expect(title.getAttribute("aria-expanded")).toBe("false");
  expect(screen.queryByRole("link", { name: other.title_text })).toBeNull();
});

it("opens a row with an empty cohort directly", async () => {
  const reads = renderQueue(() => page([{ ...problem, problem_cohort: [] }]));
  await userEvent.click(await screen.findByRole("link", { name: "Password spray" }));
  await problemPage("Password spray · 192.0.2.28 · 12 accounts · 64 attempts");
  expect(reads.mock.calls.some(([, params]) => params.has("cohort"))).toBe(false);
});

it("opens all password guessing members and applies a group assignment across pages", async () => {
  const user = userEvent.setup();
  const decide = vi.spyOn(api, "decideProblems").mockResolvedValue({ status: "ok", changed: 3 });
  const title = "Password guessing from 192.0.2.28: 3 accounts";
  const group = {
    ...problem, rule_code: "semantic.qw.password-brute-force", title_text: title, occurrence_count: 3,
    problem_cohort: ["password-guess-address", "a".repeat(64)],
    queue_attack: { ...problem.queue_attack, guess_address_group: true, account_count: 3, event_count: 66 },
  };
  const member = (id: number, account: string, attempts: number) => ({
    ...group, id, problem_cohort: [], occurrence_count: attempts,
    queue_attack: { ...group.queue_attack, guess_address_group: false, accounts: [account], account_count: 1, event_count: attempts },
  });
  const one = member(41, "fixture-one", 21), two = member(42, "fixture-two", 22), three = member(43, "fixture-three", 23);
  const reads = renderQueue((params) => {
    if (params.has("id")) return page([one, two, three].filter(({ id }) => String(id) === params.get("id")));
    if (!params.has("cohort")) return page([group]);
    return params.get("cursor") ? page([three], 3)
      : { ...page([one, two], 3), has_more: true, next_cursor: "members-next" };
  });
  const groupTitle = await screen.findByRole("button", { name: title });
  groupTitle.focus();
  await user.keyboard("{Enter}");
  expect(await screen.findByText("fixture-one")).toBeTruthy();
  expect(screen.getByText("fixture-two")).toBeTruthy();
  await user.click(screen.getByRole("button", { name: "Show more" }));
  expect(await screen.findByText("fixture-three")).toBeTruthy();
  expect(within(screen.getByRole("table")).getAllByRole("row")).toHaveLength(5);
  await user.click(screen.getByRole("checkbox", { name: "Select problem #41" }));
  await user.click(within(screen.getByRole("group", { name: "Selected problems" })).getByRole("button", { name: "Assign" }));
  const dialog = await screen.findByRole("dialog", { name: "Assign" });
  await user.click(await within(dialog).findByRole("button", { name: /Assignee/ }));
  await user.click(await screen.findByRole("option", { name: "reviewer" }));
  await user.click(within(dialog).getByRole("button", { name: "Save decision" }));
  await waitFor(() => expect(decide).toHaveBeenCalledWith({
    ids: [41], assignee_id: 8, password_guess_groups: { "41": [41, 42, 43] },
  }));
  await waitFor(() => expect(screen.queryByRole("dialog", { name: "Assign" })).toBeNull());
  await user.click(screen.getByText("fixture-one"));
  await problemPage(/· fixture-one$/);
  await waitFor(() => expect(reads.mock.calls.some(([, params]) => params.get("id") === "41" && !params.has("fold"))).toBe(true));
  expect(new URLSearchParams(window.location.search).get("group")).toBeNull();
});

it("keeps the grouping switch with the queue filters and restores it from the URL", async () => {
  const user = userEvent.setup();
  const reads = renderQueue();
  await screen.findByRole("link", { name: "Password spray" });
  await user.click(screen.getByText("Table settings"));
  const menu = screen.getByText("Table settings").closest("details")!;
  expect(within(menu).queryByRole("checkbox", { name: "Collapse repeats" })).toBeNull();
  const grouping = screen.getByRole("checkbox", { name: "Collapse repeats" });
  expect(grouping.closest("form")?.contains(screen.getByRole("button", { name: "Open 2" }))).toBe(true);
  await user.click(grouping);
  expect(new URLSearchParams(window.location.search).get("collapse")).toBe("off");
  await waitFor(() => expect(reads.mock.calls.some(([, params]) => params.get("fold") === "false")).toBe(true));

  cleanup();
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><OverlayProvider><ReportRenderer reportKey={key}/></OverlayProvider></QueryClientProvider>);
  expect(await screen.findByRole("checkbox", { name: "Collapse repeats" })).toHaveProperty("checked", false);
  await screen.findByRole("link", { name: "Repeated sign-in failures" });
});

it("keeps copied observations and the journal available after the original event expires", async () => {
  const user = userEvent.setup();
  renderQueue();
  vi.mocked(api.reportV2Detail).mockResolvedValue(page([{ ...evidence, event_link_available: false }]));
  await user.click(await screen.findByRole("link", { name: "Password spray" }));
  const panel = within(await problemPage("Password spray · 192.0.2.28 · 12 accounts · 64 attempts"));
  await user.click(await panel.findByRole("button", { name: "Failed logon · 4625" }));
  expect(panel.getByText("120519")).toBeTruthy();
  expect(panel.getAllByText("—").length).toBeGreaterThan(0);
  expect(panel.queryByRole("link", { name: t("problems.queue.original") })).toBeNull();
  expect(panel.getByRole("link", { name: t("problems.drawer.journal") }).getAttribute("href")).toContain("finding=41");
});

it("hides the journal link when access to previously loaded evidence is removed", async () => {
  vi.spyOn(api, "reportV2Data").mockResolvedValue(page([third]));
  const details = vi.spyOn(api, "reportV2Detail").mockResolvedValue(page([evidence]));
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const card = (report: ReportDefinitionDto) => <QueryClientProvider client={client}><OverlayProvider>
    <ProblemsQueue definition={report} initialSearch="id=43&domain=7"/>
  </OverlayProvider></QueryClientProvider>;
  const view = render(card(definition));
  const journal = { name: t("problems.drawer.journal") };
  expect(await screen.findByRole("link", journal)).toBeTruthy();
  view.rerender(card({ ...definition, detail: "none" }));
  expect(screen.queryByRole("link", journal)).toBeNull();
  expect(details).toHaveBeenCalledTimes(1);
});

it("shows the file episode response without an empty journal events section", async () => {
  const user = userEvent.setup();
  const title = "Mass file changes · Files · 110 files in 1 min";
  const next = "Ask the user; if it was not them, disconnect their computer from the network.";
  renderQueue(() => page([{ ...second, rule_code: "semantic.qw.file-ransom", title_text: title, next_text: next }]));
  await user.click(await screen.findByRole("link", { name: title }));
  const panel = await problemPage(title);
  expect(within(panel).getByText(t("reports.v2.security.problems.columns.next.label"))).toBeTruthy();
  expect(within(panel).getByText(next)).toBeTruthy();
  expect(within(panel).queryByRole("heading", { name: "Events" })).toBeNull();
  expect(within(panel).queryByRole("link", { name: "Open in event journal" })).toBeNull();
  expect(api.reportV2Detail).not.toHaveBeenCalled();
});

it("shows filter counts and requests the selected severity and domain", async () => {
  const user = userEvent.setup();
  const reads = renderQueue();
  await screen.findByRole("button", { name: "Open 2" });
  expect(screen.queryByRole("link", { name: "Export CSV" })).toBeNull();
  await chooseOption(screen.getByLabelText("Severity", { selector: "button" }), "high");
  await user.click(await screen.findByRole("button", { name: "In progress 1" }));
  expect(reads.mock.calls.some(([, params]) => params.get("queue_view") === "active" && params.get("severity") === "high")).toBe(true);
  await chooseOption(screen.getByLabelText("Domain", { selector: "button" }), "");
  await waitFor(() => {
    const params = reads.mock.lastCall?.[1];
    expect(params?.has("domain")).toBe(false);
    expect(params?.has("scope")).toBe(false);
  });
});

const bruteFinding = {
  ...problem, rule_code: "semantic.qw.password-brute-force", occurrence_count: 1293339,
  queue_attack: { accounts: ["Administrator"], addresses: ["198.51.100.10"], address_count: 387,
    event_count: 1293339, successful_sign_in: false, successful_sign_in_count: 0 },
};

async function openBruteDrawer(finding: ReportResultDto["items"][number], canEvidence = true,
  details: Promise<ReportResultDto> = Promise.resolve(page([finding]))) {
  vi.spyOn(api, "problemsTrend").mockRejectedValue(new ApiResponseError(500));
  vi.spyOn(api, "reportV2Detail").mockResolvedValue(page([evidence]));
  vi.spyOn(api, "reportV2Data").mockImplementation(async (_, params) => params.has("id") ? details : page([finding]));
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><OverlayProvider>
    <ProblemsQueue definition={canEvidence ? definition : { ...definition, detail: "none" }} startScreen initialSearch="domain=7"/>
  </OverlayProvider></QueryClientProvider>);
  await userEvent.click(await screen.findByRole("link", { name: name =>
    name === t("security.problems.presentation.brute_title") || name === t("problems.queue.bruteSuccessTitle") }));
  return screen.findByRole("dialog");
}

for (const locale of ["en", "ru"] as const) {
  it.each([0, 3, null])(`matches sign-ins in the drawer and full page (${locale}, count %s)`, async count => {
    setLocale(locale);
    const finding = { ...bruteFinding, queue_attack: { ...bruteFinding.queue_attack,
      successful_sign_in: count !== 0, successful_sign_in_count: count } };
    const expected = t("problems.queue.successTotal", { count: count === null ? t("problems.queue.successObserved") : String(count) });
    const dialog = await openBruteDrawer(finding, false);
    expect(dialog.textContent).toContain(expected);
    expect(dialog.textContent).toContain(formatNumber(1293339));
    expect(within(dialog).queryByRole("link", { name: t("problems.drawer.journal") })).toBeNull();
    expect(api.reportV2Detail).not.toHaveBeenCalled();
    cleanup();
    renderQueue(() => page([finding]), "domain=7&id=41");
    await screen.findByText(expected, { exact: false });
    expect((await problemPage()).textContent).toContain(expected);
  });
}

it.each([
  { successful_sign_in: null, successful_sign_in_count: null, addresses: null, address_count: null },
  { successful_sign_in: false, successful_sign_in_count: null },
  {},
])("omits unavailable sign-ins in the drawer (%j)", async fields => {
  const dialog = await openBruteDrawer({ ...bruteFinding, next_text: "Check the source address.",
    queue_attack: { ...problem.queue_attack, ...fields } });
  expect(dialog.textContent).not.toContain("Successful sign-ins");
  expect(dialog.textContent).toContain("Check the source address.");
  expect(await within(dialog).findByRole("link", { name: t("problems.drawer.journal") })).toBeTruthy();
});

it("replaces the listed zero when drawer details report success without a count", async () => {
  let resolve!: (result: ReportResultDto) => void;
  const details = new Promise<ReportResultDto>(done => { resolve = done; });
  const dialog = await openBruteDrawer(bruteFinding, true, details);
  expect(dialog.textContent).toContain("Successful sign-ins from these addresses: 0");
  resolve(page([{ ...bruteFinding, queue_attack: { ...bruteFinding.queue_attack,
    successful_sign_in: true, successful_sign_in_count: null } }]));
  await waitFor(() => expect(dialog.textContent).toContain("Successful sign-ins from these addresses: observed"));
  expect(dialog.textContent).not.toContain("Successful sign-ins from these addresses: 0");
});

it("shows a 14-account spray and a distinct brute-force problem with 38 sources", async () => {
  const user = userEvent.setup();
  const accounts = Array.from({ length: 14 }, (_, index) => `test-user${String(index + 1).padStart(2, "0")}`);
  const addresses = Array.from({ length: 38 }, (_, index) => `198.51.100.${index + 10}`);
  const spray = { ...problem, id: 1694, rule_code: "semantic.qw.password-brute-force", occurrence_count: 15120,
    queue_attack: { source_attack: true, accounts, addresses: ["192.0.2.23"], address_count: 1, account_count: 14, event_count: 15120 } };
  const brute = { ...problem, id: 1689, rule_code: "semantic.qw.password-brute-force", occurrence_count: 880435, severity: "medium",
    first_seen_utc: "2026-11-22T09:50:00Z",
    queue_attack: { accounts: ["Administrator", "ADMINISTRATOR", "administrator"], addresses, address_count: 38, event_count: 880435,
      successful_sign_in: false, successful_sign_in_count: 0 } };
  renderQueue((params) => {
    const result = page(params.has("id") ? [params.get("id") === "1694" ? spray : brute] : [brute, spray]);
    return { ...result, series: { ...result.series, show_assignment: false } };
  });

  vi.mocked(api.reportV2Detail).mockResolvedValue(page([
    evidence,
    { ...evidence, event_id: 4776, evidence_id: 713, event_db_id: 713, source: "n7e0278", subject: "S-1-0-0" },
  ]));
  const bruteLink = await screen.findByRole("link", { name: t("security.problems.presentation.brute_title") });
  const bruteRow = within(bruteLink.closest("tr")!);
  expect(bruteRow.getByText("+37").closest("td")?.textContent).toBe("198.51.100.10+37");
  expect(bruteRow.getAllByText("Administrator")).toHaveLength(1);
  expect(bruteRow.getByRole("button", { name: "Attempts: 880,435" })).toBeTruthy();
  expect(bruteRow.getByText(/Successful sign-ins from these addresses: 0/)).toBeTruthy();
  expect(screen.getByRole("columnheader", { name: "Accounts" })).toBeTruthy();
  expect(screen.queryByRole("columnheader", { name: "Assignee" })).toBeNull();
  await user.click(bruteLink);
  const panel = await problemPage();
  expect(within(panel).queryByText(/Block .* at the firewall/)).toBeNull();
  const more = within(panel).getByText(t("problems.queue.moreSources", { count: 35 }));
  expect(more.closest("details")?.hasAttribute("open")).toBe(false);
  await user.click(more);
  expect(more.closest("details")?.hasAttribute("open")).toBe(true);
  expect(within(panel).queryByRole("button", { name: "Assign" })).toBeNull();
  await within(panel).findByRole("table", { name: "Events" });
  expect(within(panel).getByText("n7e0278")).toBeTruthy();
  await user.click(screen.getByRole("button", { name: t("problems.queue.closeDetails") }));
  const sprayLink = screen.getByRole("link", { name: "Password spray" });
  expect(sprayLink.getAttribute("href")).toContain("problem=1694");
  await user.click(sprayLink);
  expect(await problemPage("Password spray · 192.0.2.23 · 14 accounts · 15,120 attempts")).toBeTruthy();
});

it("omits the evidence column if a password finding has only a retained sample count", async () => {
  renderQueue(() => page([{ ...problem, evidence_total: 50, queue_attack: { ...problem.queue_attack, event_count: null } }]));
  await screen.findByRole("link", { name: "Password spray" });
  expect(screen.queryByRole("columnheader", { name: "Evidence" })).toBeNull();
});

it("opens the exact grouped problem from Home even when it is absent from the queue page", async () => {
  const grouped = { ...problem, id: 89, severity: "critical", queue_attack: {
    accounts: ["Example Administrator"], addresses: ["192.0.2.28"], event_count: 64, successful_sign_in: true,
  }, rule_code: "semantic.qw.password-brute-force" };
  const detail = vi.spyOn(api, "reportV2Data").mockImplementation(async (_, params) =>
    page(params.get("id") === "89" && params.get("fold") === "true" ? [second, grouped] : [second]));
  vi.spyOn(api, "reportV2Definition").mockResolvedValue(definition);
  vi.spyOn(api, "reportV2Detail").mockResolvedValue(page([{ ...evidence, event_id: 4624, account: "Example Administrator" }]));
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><OverlayProvider>
    <ReportRenderer reportKey={key} initialSearch="domain=7&problem=89&group=1&queue_view=open"/>
  </OverlayProvider></QueryClientProvider>);
  const panel = await problemPage("Sign-in after repeated password attempts · Example Administrator");
  expect(await within(panel).findByText(/4624/)).toBeTruthy();
  expect(detail.mock.calls.some(([, params]) => params.get("id") === "89" && params.get("fold") === "true")).toBe(true);
  expect(vi.mocked(api.reportV2Detail).mock.calls[0][1]).toBe("89");
});

it("focuses Events when the count opens a card and hides an entirely missing source column", async () => {
  const user = userEvent.setup();
  renderQueue();
  await user.click(await screen.findByRole("button", { name: "Attempts: 64" }));
  await screen.findByRole("table", { name: "Events" });
  expect(document.activeElement?.textContent).toBe("Events");
  expect(screen.getByRole("columnheader", { name: t("problems.queue.source") })).toBeTruthy();
  expect(screen.getByRole("cell", { name: "example-dc" })).toBeTruthy();
});

it("keeps a loaded card usable when the grouped detail request fails", async () => {
  const reads = renderQueue((params) => {
    if (params.get("id") && params.get("fold") === "true") throw new ApiResponseError(500);
    return page([problem]);
  }, "domain=7&problem=41&group=1");
  await screen.findByRole("table", { name: "Events" });
  await waitFor(() => expect(reads.mock.calls.some(([, params]) => params.has("id") && !params.has("fold"))).toBe(true));
  expect(screen.queryByText(t("problems.queue.detailsFailed"))).toBeNull();
  expect(screen.getAllByText("Events", { exact: true })).toHaveLength(1);
});

it("keeps the published interval independent of the evidence sample and distinguishes listed sources from the total", async () => {
  const user = userEvent.setup();
  renderQueue(() => page([{ ...problem, first_seen_utc: "2026-11-22T10:53:59Z",
    queue_attack: { accounts: ["Operator.One", "operator.one"], address_count: 67,
      addresses: ["192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4"] } }]));
  const link = await screen.findByRole("link", { name: "Password spray" });
  expect(screen.queryByText(/Attempts: —|Successful sign-ins from these addresses: —/)).toBeNull();
  await user.click(link);
  const table = await screen.findByRole("table", { name: "Events" });
  const firstTime = within(within(table).getAllByRole("row")[1]).getAllByRole("cell")[0].textContent!;
  expect(screen.getByText(t("problems.queue.first")).nextElementSibling?.textContent).not.toBe(firstTime);
  expect(screen.getByText(t("problems.queue.first")).nextElementSibling?.textContent).toContain("10:53");
  expect(screen.getByText("Showing 4 of 67 addresses")).toBeTruthy();
  expect(screen.queryByText(/Attempts: —|Successful sign-ins from these addresses: —/)).toBeNull();
  expect(screen.queryByText("operator.one", { exact: true })).toBeNull();
});

it("opens the finding's evidence period and links back to the same problem", async () => {
  const journalKey = "events.journal";
  const journalDefinition = { ...definitions.find((item) => item.key === journalKey), filter_options: {} } as ReportDefinitionDto;
  vi.spyOn(api, "reportV2Definition").mockResolvedValue(journalDefinition);
  const readJournal = vi.spyOn(api, "reportV2Data").mockResolvedValue({
    ...page([{ id: 712, event_id: 4625, title_text: "Logon failed", time_created_utc: evidence.time_created_utc }]),
    report_key: journalKey,
  });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  render(<QueryClientProvider client={client}>
    <WorkspacePeriodContext.Provider value={{
      period: { preset: "custom", from: "2026-11-23T00:00:00Z", to: "2026-11-23T01:00:00Z" }, setPeriod: vi.fn(),
    }}>
      <ReportRenderer reportKey={journalKey} initialSearch="finding=41&domain=7"/>
    </WorkspacePeriodContext.Provider>
  </QueryClientProvider>);

  const eventLink = await screen.findByRole<HTMLAnchorElement>("link", { name: "4625" });
  expect(new URL(eventLink.href).pathname).toBe("/app/events/712");
  expect(within(eventLink.closest("td")!).getByText("Logon failed")).toBeTruthy();
  expect(screen.getByRole("link", { name: "Problem #41" }).getAttribute("href")).toBe("/app/report/security.problems?id=41&domain=7");
  expect(readJournal).toHaveBeenCalledWith(journalKey, expect.any(URLSearchParams), expect.any(AbortSignal));
  expect(Object.fromEntries(readJournal.mock.calls[0][1])).toMatchObject({ finding: "41", domain: "7", view: "failures" });
  expect(readJournal.mock.calls[0][1].get("period")).not.toBe("custom");
  expect(new URLSearchParams(window.location.search).has("period")).toBe(false);
});

it("submits a classified decision and shows who changed state", async () => {
  const user = userEvent.setup();
  let status = "new";
  const decide = vi.spyOn(api, "decideProblems").mockImplementation(async (input) => {
    if (input.state) status = input.state;
    return { status: "ok", changed: input.ids.length };
  });
  renderQueue((params) => params.has("id") ? page([{ ...problem, status, status_history: status === "closed" ? [{ id: 6,
    changed_at: "2026-11-22T11:55:00Z", changed_by: "reviewer", old_status: "new", new_status: "closed",
    note: 'sli.queue:{"classification":"fixed","comment":"Reset password"}' }] : [] }]) : page([{ ...problem, status }, third]));
  await user.click(await screen.findByRole("link", { name: /Password spray/ }));
  const panel = await problemPage("Password spray · 192.0.2.28 · 12 accounts · 64 attempts");
  await user.click(within(panel).getByRole("button", { name: t("problems.drawer.resolve") }));
  const dialog = screen.getByRole("dialog", { name: "Change state" });
  await chooseOption(within(dialog).getByLabelText("Resolution reason", { selector: "button" }), "fixed");
  await user.type(within(dialog).getByRole("textbox"), "Reset password");
  await user.click(within(dialog).getByRole("button", { name: "Save decision" }));
  expect(decide).toHaveBeenCalledWith({ ids: [41], state: "closed", classification: "fixed", comment: "Reset password" });
  expect(await within(panel).findByText(/Real problem \(fixed\).*Reset password/)).toBeTruthy();
  expect(within(panel).getByText("reviewer")).toBeTruthy();
});

it("shows the automatic closure reason in the closed problem's decision history", async () => {
  const closed = { ...problem, status: "closed", status_history: [{
    id: 7, old_status: "active", new_status: "closed", changed_by: "SLI",
    changed_at: "2026-11-22T11:55:00Z", note: "problem_autoclose:14",
  }] };
  renderQueue(() => page([closed]));
  await userEvent.click(await screen.findByRole("link", { name: /Password spray/ }));
  const panel = await problemPage("Password spray · 192.0.2.28 · 12 accounts · 64 attempts");
  expect(await within(panel).findByText("Closed automatically: no new events for 14 days")).toBeTruthy();
  expect(within(panel).getByText("SLI")).toBeTruthy();
});

it("assigns the selected findings to the chosen user", async () => {
  const user = userEvent.setup();
  const decide = vi.spyOn(api, "decideProblems").mockResolvedValue({ status: "ok", changed: 2 });
  renderQueue();
  await user.click(await screen.findByRole("checkbox", { name: "Select problem #41" }));
  await user.click(screen.getByRole("checkbox", { name: "Select problem #43" }));
  await user.click(within(screen.getByRole("group", { name: "Selected problems" })).getByRole("button", { name: "Assign" }));
  const assignment = await screen.findByRole("dialog", { name: "Assign" });
  await user.click(await within(assignment).findByRole("button", { name: /Assignee/ }));
  await user.click(await screen.findByRole("option", { name: "reviewer" }));
  await user.click(within(assignment).getByRole("button", { name: "Save decision" }));
  expect(decide).toHaveBeenLastCalledWith({ ids: [41, 43], assignee_id: 8 });
});

it.each([["7 days", 7], ["24 hours", 1]] as const)("moves the open queue window on refresh after choosing %s", async (label, days) => {
  const user = userEvent.setup();
  const incoming = { ...third, last_seen_utc: new Date(Date.now() + 30_000).toISOString() };
  const reads = renderQueue(params => page(Date.parse(params.get("time_to")!) >= Date.parse(incoming.last_seen_utc)
    ? [second, incoming] : [second]), "queue_view=open&period=30d");
  await user.click(await screen.findByLabelText(/^Period ·/));
  await user.click(screen.getByRole("radio", { name: label }));
  await waitFor(() => {
    const params = reads.mock.lastCall![1];
    expect(Date.parse(params.get("time_to")!) - Date.parse(params.get("time_from")!)).toBe(days * 86_400_000);
  });
  const before = Date.parse(reads.mock.lastCall![1].get("time_to")!);
  expect(screen.queryByRole("checkbox", { name: "Select problem #43" })).toBeNull();
  vi.spyOn(Date, "now").mockReturnValue(before + 60_000);
  await user.click(screen.getByRole("button", { name: "Refresh" }));
  await waitFor(() => expect(Date.parse(reads.mock.lastCall![1].get("time_to")!)).toBeGreaterThan(before));
  await screen.findByRole("checkbox", { name: "Select problem #43" });
  expect(screen.getByLabelText(`Period · ${label}`)).toBeTruthy();
});

it("keeps the check, domain and original instants across queue pages and refresh", async () => {
  const user = userEvent.setup();
  const bounds = { time_from: "2026-10-24T22:00:00Z", time_to: "2026-10-25T23:00:00Z", tz: "Europe/Berlin" };
  const filters = { ...bounds, domain: "7", queue_view: "open", rule_code: "semantic.qw.file-ransom", file_check: "write" };
  const reads = renderQueue(params => params.has("cursor") ? page([{ ...second, id: 51 }], 51)
    : { ...page([{ ...second, id: 1 }], 51), has_more: true, next_cursor: "second-page" },
    new URLSearchParams({ ...filters, period: "custom" }).toString(), true);
  await screen.findByRole("checkbox", { name: "Select problem #1" });
  await user.click(screen.getByRole("button", { name: "Next" }));
  await screen.findByRole("checkbox", { name: "Select problem #51" });
  const before = reads.mock.calls.length;
  await user.click(screen.getByRole("button", { name: "Refresh" }));
  await waitFor(() => expect(reads.mock.calls.length).toBeGreaterThan(before));
  for (const [, params] of reads.mock.calls) expect(Object.fromEntries(params)).toMatchObject(filters);
});

it("assigns only the selected row on the first page after refreshing from page two", async () => {
  const user = userEvent.setup();
  const decide = vi.spyOn(api, "decideProblems").mockResolvedValue({ status: "ok", changed: 1 });
  renderQueue((params) => params.has("cursor") ? page([{ ...second, id: 51 }], 51)
    : { ...page([{ ...second, id: 1 }], 51), has_more: true, next_cursor: "second-page" });
  await screen.findByRole("checkbox", { name: "Select problem #1" });
  await user.click(screen.getByRole("button", { name: "Next" }));
  await user.click(await screen.findByRole("checkbox", { name: "Select problem #51" }));
  await user.click(screen.getByRole("button", { name: "Refresh" }));
  await user.click(await screen.findByRole("checkbox", { name: "Select problem #1" }));
  expect(screen.queryByRole("checkbox", { name: "Select problem #51" })).toBeNull();
  await user.click(within(screen.getByRole("group", { name: "Selected problems" })).getByRole("button", { name: "Assign" }));
  const assignment = await screen.findByRole("dialog", { name: "Assign" });
  await user.click(within(assignment).getByRole("button", { name: "Save decision" }));
  await waitFor(() => expect(decide).toHaveBeenCalledWith({ ids: [1], assignee_id: null }));
});

it.each(["closed", "created"])("replaces a %s-date link with the chosen observation period", async (kind) => {
  const user = userEvent.setup();
  const reads = renderQueue(() => page([second]),
    `domain=7&${kind}_from=2026-10-01T00:00:00Z&${kind}_to=2026-10-02T00:00:00Z`);
  await screen.findByRole("table");
  expect(reads.mock.lastCall?.[1].get(`${kind}_from`)).toBe("2026-10-01T00:00:00Z");
  await user.click(screen.getByLabelText("Period · 24 hours"));
  await user.click(screen.getByRole("radio", { name: "7 days" }));
  await waitFor(() => {
    const params = reads.mock.lastCall![1];
    expect(params.has(`${kind}_from`)).toBe(false);
    expect(params.has(`${kind}_to`)).toBe(false);
    expect(Date.parse(params.get("time_to")!) - Date.parse(params.get("time_from")!)).toBe(7 * 86_400_000);
  });
});

it.each([
  ["status=closed", [1]],
  ["population=all", [1, 2, 3, 4]],
  ["status=active", [3]],
  ["severity=high&tz=America%2FSantiago", [3, 4]],
])("opens a report link with the exact selection for %s", async (filter, expectedIds) => {
  const findings = [
    { ...second, id: 1, status: "closed", title_text: "Closed fixture" },
    { ...second, id: 2, status: "false_positive", title_text: "False positive fixture" },
    { ...third, id: 3, title_text: "Active fixture" },
    { ...third, id: 4, status: "review", title_text: "Review fixture" },
  ];
  const reads = renderQueue((params) => page(findings.filter((row) => {
    if (params.has("status") && params.get("status") !== row.status) return false;
    if (params.get("queue_view") === "resolved") return ["closed", "false_positive"].includes(row.status);
    if (params.get("queue_view") === "active") return ["active", "review"].includes(row.status);
    return params.get("population") === "all" || params.has("status") || !["closed", "false_positive"].includes(row.status);
  })), `${filter}&time_from=2026-11-22T11:52:43.250Z&time_to=2026-11-22T11:52:43.750Z`);
  await screen.findByRole("table");
  expect(reads.mock.lastCall?.[1].has("queue_view")).toBe(false);
  expect(Object.fromEntries(reads.mock.lastCall![1])).toMatchObject({
    ...Object.fromEntries(new URLSearchParams(filter)),
    time_from: "2026-11-22T11:52:43.250Z", time_to: "2026-11-22T11:52:43.750Z",
  });
  expect(screen.getAllByRole("checkbox", { name: /^Select problem #/ })
    .map((row) => Number(row.getAttribute("aria-label")?.split("#").at(-1)))).toEqual(expectedIds);
});

it("sends severity ordering and page size to the server and keeps the size in the address", async () => {
  const user = userEvent.setup();
  const reads = renderQueue();
  await user.click(within(await screen.findByRole("table")).getByRole("button", { name: /^Severity/ }));
  await waitFor(() => expect(Object.fromEntries(reads.mock.lastCall![1])).toMatchObject({ sort: "severity", direction: "asc" }));
  await user.click(screen.getByText("100", { selector: "label" }));
  expect(new URLSearchParams(window.location.search).get("limit")).toBe("100");
  await waitFor(() => expect(reads.mock.lastCall?.[1].get("limit")).toBe("100"));
});

it("renders the retained ACL evidence alongside exact events", async () => {
  const user = userEvent.setup();
  renderQueue();
  vi.mocked(api.reportV2Detail).mockResolvedValue(page([evidence, {
    storage_kind: "file_audit_snapshot", evidence_key: "acl-1", observed_at_utc: evidence.time_created_utc,
    availability: "available", grants: [{ path: "Shared/Finance", layer: "ntfs" }],
  }, {
    storage_kind: "file_audit_snapshot", evidence_key: "acl-2", observed_at_utc: evidence.time_created_utc,
    availability: "unavailable", grants: [],
  }]));
  await user.click(await screen.findByRole("link", { name: "Password spray" }));
  const panel = await problemPage();
  expect(await within(panel).findByRole("button", { name: "Failed logon · 4625" })).toBeTruthy();
  expect(within(panel).getByText("Shared/Finance")).toBeTruthy();
  expect(within(panel).getByText(t("evidence.acl.unavailable"))).toBeTruthy();
});

it("shows available evidence to a reader without offering workflow actions", async () => {
  const user = userEvent.setup();
  access.canManage = false;
  renderQueue();
  await user.click(await screen.findByRole("link", { name: "Password spray" }));
  const panel = await problemPage();
  expect(await within(panel).findByRole("button", { name: "Failed logon · 4625" })).toBeTruthy();
  expect(within(panel).queryByRole("button", { name: "Change state" })).toBeNull();
  expect(within(panel).queryByRole("button", { name: "Defer" })).toBeNull();
  expect(screen.queryByText("Export CSV")).toBeNull();
});

it("hides the empty owner filter, drops the broken toolbar Open button, and avoids duplicate state controls", async () => {
  const user = userEvent.setup();
  renderQueue((params) => params.has("id")
    ? page([{ ...problem, next_text: "Reset the password for operator.one.", presentation_messages: { next_text: { code: "security.problems.presentation.password_next" } } }])
    : page([problem, third]));
  await screen.findByRole("link", { name: "Password spray" });
  expect(screen.queryByRole("button", { name: "Open problem" })).toBeNull();
  expect(screen.queryByLabelText("Assignee", { selector: "button" })).toBeNull();

  await user.click(screen.getByRole("link", { name: "Password spray" }));
  const panel = await problemPage("Password spray · 192.0.2.28 · 12 accounts · 64 attempts");
  expect(within(panel).queryByRole("button", { name: "Change state" })).toBeNull();
  const next = within(panel).getByRole("button", { name: "Next problem" });
  const close = within(panel).getByRole("button", { name: t("problems.queue.closeDetails") });
  const take = within(panel).getByRole("button", { name: t("problems.drawer.take") });
  const defer = within(panel).getByRole("button", { name: t("problems.drawer.defer") });
  const resolve = within(panel).getByRole("button", { name: t("problems.drawer.resolve") });
  expect(await within(panel).findByText("Reset the password for operator.one.")).toBeTruthy();
  next.focus();
  for (const control of [close, take, defer, resolve]) {
    await user.tab();
    expect(document.activeElement).toBe(control);
  }
});

it("shows the owner filter once assigned operators exist", async () => {
  renderQueue(() => ({
    ...page([{ ...problem, assigned_to: "reviewer" }]),
    filter_options: { queue_assignee: [{ value: "reviewer", label: "reviewer" }] },
  }));
  await screen.findByRole("link", { name: "Password spray" });
  expect(screen.getByLabelText("Assignee", { selector: "button" })).toBeTruthy();
});

// A link from Telegram or mail names the problem only, so the screen starts from the default domain.
function openLink(search: string, single: (params: URLSearchParams) => ReportResultDto) {
  window.history.replaceState(null, "", `/app/report/security.problems?${search}`);
  vi.spyOn(window, "scrollTo").mockImplementation(() => undefined);
  const report = definitions.find((report) => report.key === key)!;
  vi.spyOn(api, "reportV2Definition").mockResolvedValue({ ...definition, default_domain_id: 7, params: report.params as ReportDefinitionDto["params"] });
  vi.spyOn(api, "reportV2Detail").mockResolvedValue(page([evidence]));
  const reads = vi.spyOn(api, "reportV2Data").mockImplementation(async (_, params) => params.has("id") ? single(params) : page([problem]));
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  const root = createRootRoute();
  const route = createRoute({ getParentRoute: () => root, path: "/report/security.problems",
    component: () => <ReportRenderer reportKey={key}/> });
  const router = createRouter({ routeTree: root.addChildren([route]), basepath: "/app" });
  render(<QueryClientProvider client={client}><OverlayProvider><RouterProvider router={router}/></OverlayProvider></QueryClientProvider>);
  return () => reads.mock.calls.map(([, params]) => params).filter((params) => params.has("id"));
}
const onlyOutsideDomains = (status: string) => (params: URLSearchParams) =>
  page(params.has("domain") ? [] : [{ ...third, status }]);
const journalQuery = async () => {
  const panel = await problemPage("Audit policy changed");
  const link = await within(panel).findByRole<HTMLAnchorElement>("link", { name: t("problems.drawer.journal") });
  return Object.fromEntries(new URL(link.href).searchParams);
};
const evidenceDomain = () => vi.mocked(api.reportV2Detail).mock.calls.map(([, , params]) => params.get("domain"));

it.each([
  ["id=43", "active"],
  ["id=43&domain=8", "closed"],
])("opens a linked problem found outside the selected domain for %s", async (search, status) => {
  const singles = openLink(search, onlyOutsideDomains(status));
  expect(await journalQuery()).toEqual({ finding: "43", view: "all", hide_open_problem_evidence: "off" });
  expect(singles().map((params) => params.get("domain"))).toEqual([new URLSearchParams(search).get("domain") ?? "7", null]);
  expect(evidenceDomain()).toEqual([null]);
  expect(window.location.search).toBe(`?${search}`);
});

it("keeps the selected domain for a linked problem found in it", async () => {
  const singles = openLink("id=43", () => page([third]));
  expect(await journalQuery()).toEqual({ finding: "43", domain: "7", view: "all", hide_open_problem_evidence: "off" });
  expect(singles().map((params) => params.get("domain"))).toEqual(["7"]);
  expect(evidenceDomain()).toEqual(["7"]);
});

it("asks once without a domain when all domains are selected", async () => {
  const singles = openLink("id=43&scope=all", () => page([third]));
  await problemPage("Audit policy changed");
  expect(singles().map((params) => params.get("domain"))).toEqual([null]);
});

it("says a linked problem was not found without presenting a failure", async () => {
  const singles = openLink("id=43", () => page([]));
  expect((await screen.findByText(t("problem.case.err.finding_not_found"))).getAttribute("role")).toBe("status");
  expect(screen.getByRole("heading", { level: 1, name: t("problems.queue.problemNumber", { id: 43 }) })).toBeTruthy();
  expect(screen.getByRole("button", { name: t("problems.queue.closeDetails") })).toBeTruthy();
  expect(screen.queryByText(t("state.unavailable.text"))).toBeNull();
  expect(screen.queryByText(t("problems.queue.detailsFailed"))).toBeNull();
  expect(screen.queryByRole("button", { name: t("state.retry") })).toBeNull();
  expect(screen.queryByRole("alert")).toBeNull();
  expect(singles()).toHaveLength(2);
});

it("keeps a server failure as an error that repeats the same request", async () => {
  const singles = openLink("id=43", () => { throw new ApiResponseError(500); });
  expect(await screen.findByText(t("reports.states.error.title"))).toBeTruthy();
  expect(singles().map((params) => params.get("domain"))).toEqual(["7"]);
  await userEvent.click(screen.getByRole("button", { name: t("state.retry") }));
  await waitFor(() => expect(singles().map((params) => params.get("domain"))).toEqual(["7", "7"]));
});

it.each([401, 403])("shows a refused linked problem as no access for %i", async (code) => {
  const singles = openLink("id=43", () => { throw new ApiResponseError(code); });
  expect(await screen.findByText(t("state.denied.title"))).toBeTruthy();
  expect(screen.queryByRole("button", { name: t("state.retry") })).toBeNull();
  expect(singles()).toHaveLength(1);
});

async function openQuickView(single: (params: URLSearchParams) => ReportResultDto) {
  let gone = false;
  vi.spyOn(api, "problemsTrend").mockRejectedValue(new ApiResponseError(500));
  vi.spyOn(api, "reportV2Definition").mockResolvedValue({ ...definition, default_domain_id: 7 });
  vi.spyOn(api, "reportV2Detail").mockResolvedValue(page([evidence]));
  vi.spyOn(api, "reportV2Data").mockImplementation(async (_, params) =>
    !gone ? page([problem]) : params.has("id") ? single(params) : page([]));
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><OverlayProvider>
    <ReportRenderer reportKey={key} startScreen initialSearch="domain=7"/>
  </OverlayProvider></QueryClientProvider>);
  await userEvent.click(await screen.findByRole("link", { name: "Password spray" }));
  await screen.findByRole("dialog");
  gone = true;
  await client.refetchQueries({ queryKey: ["report-v2", "data"] });
}

it("says in the quick view that a problem which has gone was not found", async () => {
  await openQuickView(() => page([]));
  const text = await screen.findByText(t("problem.case.err.finding_not_found"));
  expect(text.getAttribute("role")).toBe("status");
  const drawer = within(text.closest<HTMLElement>('[role="dialog"]')!);
  expect(drawer.queryByRole("alert")).toBeNull();
  expect(drawer.queryByRole("button", { name: t("state.retry") })).toBeNull();
});

it("does not name the selected domain for a problem found outside it", async () => {
  await openQuickView((params) => page(params.has("domain") ? [] : [problem]));
  const drawer = within(await screen.findByRole("dialog"));
  const journal = await drawer.findByRole("link", { name: t("problems.drawer.journal") });
  await waitFor(() => expect(journal.getAttribute("href")).not.toContain("domain="));
  expect(drawer.queryByText(/\(example\.test\)/)).toBeNull();
});

it.each(["ru", "en"] as const)("T79: quick view shows ordered explanation sections, omits facts passport, and keeps actions in footer (%s)", async (locale) => {
  setLocale(locale);
  const full = {
    ...second, id: 791, title_text: "AdminSDHolder permissions changed",
    what_happened: "Administrator changed AdminSDHolder permissions on dc-01.example.test.",
    why_text: "AD copies these permissions to administrator accounts.",
    own_text: "Verify whether Exchange setup or planned maintenance ran.",
    next_text: "1) Open Users and Computers. 2) Remove the unexpected entry.",
  };
  vi.spyOn(api, "problemsTrend").mockResolvedValue({ from: "2026-11-22T00:00:00Z", to: "2026-11-23T00:00:00Z", bucket: "hour", kinds: [], open_by_severity: { critical: 0, high: 1, medium: 0, low: 0 }, items: [] });
  vi.spyOn(api, "reportV2Definition").mockResolvedValue(definition);
  vi.spyOn(api, "reportV2Detail").mockResolvedValue(page([evidence]));
  vi.spyOn(api, "reportV2Data").mockResolvedValue(page([full]));
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><OverlayProvider>
    <ReportRenderer reportKey={key} startScreen initialSearch="domain=7"/>
  </OverlayProvider></QueryClientProvider>);
  await userEvent.click(await screen.findByRole("link", { name: full.title_text }));
  const dialog = await screen.findByRole("dialog");
  const drawer = within(dialog);
  await drawer.findByText(full.what_happened);
  expect(drawer.queryByText(/Problem facts|Паспорт фактов/)).toBeNull();
  const headings = [...dialog.querySelectorAll("h3")].map((node) => node.textContent?.trim());
  const expected = locale === "ru"
    ? ["Что случилось", "Чем опасно", "Своё ли это", "Что сделать", "События"]
    : ["What happened", "Why it matters", "Is this expected?", "What to do", "Events"];
  expect(headings).toEqual(expected);
  const footer = dialog.querySelector("footer");
  expect(footer).not.toBeNull();
  expect(within(footer!).getByRole("button", { name: t("problems.drawer.take") })).toBeTruthy();
  expect(within(footer!).getByRole("button", { name: t("problems.drawer.defer") })).toBeTruthy();
  expect(within(footer!).getByRole("button", { name: t("problems.drawer.resolve") })).toBeTruthy();
  expect(within(footer!).getByRole("link", { name: t("problems.drawer.full") })).toBeTruthy();
  expect(dialog.querySelectorAll("ol li")).toHaveLength(2);
});

it("T79: omits empty or default headings and renders untrusted text safely without HTML injection", async () => {
  setLocale("ru");
  const payload = "<img src=x onerror=alert(1)><script>alert(1)</script><b>bold</b>";
  const partial = {
    ...second, id: 792, title_text: `Alert ${payload}`,
    what_happened: `Host ${payload}`,
    why_text: "Practical significance is not qualified.",
    review_hint_text: "Недостаточно фактов",
    is_own_text: "Учётная запись компьютера",
    next_text: "Open evidence and perform manual check.",
    presentation_messages: {
      why_text: { code: "security.problems.presentation.default_why" },
      next_text: { code: "security.problems.presentation.default_next" },
    },
  };
  vi.spyOn(api, "reportV2Detail").mockResolvedValue(page([evidence]));
  vi.spyOn(api, "reportV2Data").mockResolvedValue(page([partial]));
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><OverlayProvider>
    <ProblemsQueue definition={definition} initialSearch="id=792"/>
  </OverlayProvider></QueryClientProvider>);
  const card = (await screen.findByText(`Host ${payload}`)).closest<HTMLElement>("[data-problem-card]")!;
  expect(card.querySelectorAll("img, script, b")).toHaveLength(0);
  const headings = [...card.querySelectorAll("h3")].map((node) => node.textContent?.trim());
  expect(headings).toContain("Что случилось");
  expect(headings).not.toContain("Чем опасно");
  expect(headings).not.toContain("Своё ли это");
  expect(headings).not.toContain("Что сделать");
  expect(card.textContent).not.toContain("Недостаточно фактов");
  expect(card.textContent).not.toContain("Учётная запись компьютера");
});

it("T79 return: ignores review_hint_text/is_own_text in quick view, preserves port numbers in steps, and renders full attack card per mockup", async () => {
  const user = userEvent.setup();
  setLocale("ru");
  const attackWithText = {
    ...problem, id: 795, rule_code: "semantic.qw.password-spray",
    title_text: "Подбирают пароль Administrator",
    what_happened: "С 26.11 на LAB-DC01 пытаются войти под Administrator: 64 попытки.",
    why_text: "Administrator управляет всем доменом.",
    review_hint_text: "Недостаточно фактов",
    is_own_text: "Учётная запись компьютера",
    next_text: "1. Проверьте порт 443. 2. Закройте доступ.",
    presentation_messages: {},
  };
  vi.spyOn(api, "problemsTrend").mockResolvedValue({ from: "2026-11-22T00:00:00Z", to: "2026-11-23T00:00:00Z", bucket: "hour", kinds: [], open_by_severity: { critical: 0, high: 1, medium: 0, low: 0 }, items: [] });
  vi.spyOn(api, "reportV2Definition").mockResolvedValue(definition);
  vi.spyOn(api, "reportV2Detail").mockResolvedValue(page([{ ...evidence, source: "203.0.113.5", hostname: "LAB-DC01" }]));
  vi.spyOn(api, "reportV2Data").mockResolvedValue(page([attackWithText]));

  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const { unmount } = render(<QueryClientProvider client={client}><OverlayProvider>
    <ReportRenderer reportKey={key} startScreen initialSearch="domain=7"/>
  </OverlayProvider></QueryClientProvider>);
  await user.click(await screen.findByRole("link", { name: "Перебор учётных записей" }));
  const drawer = within(await screen.findByRole("dialog"));
  await drawer.findByText(attackWithText.what_happened);
  expect(drawer.queryByText("Своё ли это")).toBeNull();
  expect(drawer.queryByText("Недостаточно фактов")).toBeNull();
  expect(drawer.queryByText("Учётная запись компьютера")).toBeNull();
  expect([...(await screen.findByRole("dialog")).querySelectorAll("ol li")].map((li) => li.textContent?.trim()))
    .toEqual(["Проверьте порт 443.", "Закройте доступ."]);
  unmount();

  const fullClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={fullClient}><OverlayProvider>
    <ProblemsQueue definition={definition} initialSearch="id=795"/>
  </OverlayProvider></QueryClientProvider>);
  const card = (await screen.findByText(attackWithText.what_happened)).closest<HTMLElement>("[data-problem-card]")!;
  expect(within(card).getByRole("button", { name: "Взять в работу" })).toBeTruthy();
  expect(within(card).getByRole("button", { name: "Отложить" })).toBeTruthy();
  expect(within(card).getByRole("button", { name: "Решить" })).toBeTruthy();
  expect(within(card).getByRole("button", { name: "К списку" })).toBeTruthy();
  expect(within(card).queryByRole("button", { name: "Закрыть карточку" })).toBeNull();
  expect(within(card).queryByText("Своё ли это")).toBeNull();
  expect(within(card).queryByText(t("problems.queue.first"), { selector: "dt" })).toBeNull();
  expect(within(card).queryByText(t("problems.queue.latest"), { selector: "dt" })).toBeNull();
  expect(within(card).getByText(t("problems.queue.observations"), { selector: "dt" })).toBeTruthy();
  expect([...card.querySelectorAll("ol li")].map((li) => li.textContent?.trim()))
    .toEqual(["Проверьте порт 443.", "Закройте доступ."]);
  const eventsTable = await within(card).findByRole("table", { name: "События" });
  const headers = within(eventsTable).getAllByRole("columnheader").map((th) => th.textContent?.trim());
  expect(headers).toContain("Источник");
  expect(headers).not.toContain("Откуда");
  expect(within(card).getByRole("link", { name: "Все в Журнале →" })).toBeTruthy();
});

it("T79 return (round 4): keeps attack accounts, addresses, counts and summary on full page with generic or naming text", async () => {
  setLocale("ru");
  const multiAttack = {
    ...problem, id: 796, rule_code: "semantic.qw.password-spray",
    title_text: "Подбор паролей",
    what_happened: "С нескольких адресов пытались войти в разные учётные записи.",
    queue_attack: {
      accounts: ["alice", "bob"], account_count: 2,
      addresses: ["203.0.113.5", "198.51.100.12", "192.0.2.99"], address_count: 3,
      address_counts: [
        { address: "203.0.113.5", count: 40 },
        { address: "198.51.100.12", count: 15 },
        { address: "192.0.2.99", count: 9 },
      ],
      event_count: 64,
    },
    presentation_messages: {
      what_happened: { code: "security.problems.presentation.spray_campaign_what", rendered: true },
    },
  };
  const namedSingle = {
    ...problem, id: 797, rule_code: "semantic.qw.password-brute-force",
    title_text: "Подбор пароля",
    what_happened: "С адреса 203.0.113.5 пытались войти под alice: 64 попытки.",
    queue_attack: {
      accounts: ["alice"], account_count: 1,
      addresses: ["203.0.113.5"], address_count: 1,
      event_count: 64,
    },
    presentation_messages: {},
  };
  vi.spyOn(api, "reportV2Detail").mockResolvedValue(page([evidence]));
  vi.spyOn(api, "reportV2Data").mockImplementation(async (_, params) =>
    params.get("id") === "797" ? page([namedSingle]) : page([multiAttack]));

  const c1 = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const { unmount } = render(<QueryClientProvider client={c1}><OverlayProvider>
    <ProblemsQueue definition={definition} initialSearch="id=796"/>
  </OverlayProvider></QueryClientProvider>);
  const multiCard = (await screen.findByText(multiAttack.what_happened)).closest<HTMLElement>("[data-problem-card]")!;
  expect(within(multiCard).getByText(t("problems.queue.accounts"), { selector: "dt" }).nextElementSibling?.textContent).toBe("alice, bob");
  expect(within(multiCard).getByText(t("problems.queue.sourceCount", { address: "203.0.113.5", count: "40" }))).toBeTruthy();
  expect(within(multiCard).getByText(t("problems.queue.sourceCount", { address: "198.51.100.12", count: "15" }))).toBeTruthy();
  expect(within(multiCard).getByText(t("problems.queue.sourceCount", { address: "192.0.2.99", count: "9" }))).toBeTruthy();
  expect(within(multiCard).queryByText(t("problems.queue.first"), { selector: "dt" })).toBeNull();
  expect(within(multiCard).queryByText(t("problems.queue.latest"), { selector: "dt" })).toBeNull();
  expect(within(multiCard).getAllByText(t("problems.queue.observations"), { selector: "dt" })).toHaveLength(1);
  unmount();

  const c2 = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={c2}><OverlayProvider>
    <ProblemsQueue definition={definition} initialSearch="id=797"/>
  </OverlayProvider></QueryClientProvider>);
  const singleCard = (await screen.findByText(namedSingle.what_happened)).closest<HTMLElement>("[data-problem-card]")!;
  expect(within(singleCard).getByText(t("problems.queue.accounts"), { selector: "dt" }).nextElementSibling?.textContent).toBe("alice");
  expect(within(singleCard).getByText(t("problems.queue.sources"), { selector: "dt" }).nextElementSibling?.textContent).toContain("203.0.113.5");
  expect(within(singleCard).getAllByText(t("problems.queue.observations"), { selector: "dt" })).toHaveLength(1);
  expect(within(singleCard).queryByText(t("problems.queue.first"), { selector: "dt" })).toBeNull();
  expect(within(singleCard).queryByText(t("problems.queue.latest"), { selector: "dt" })).toBeNull();
});

it("T79 return (round 5): avoids substring hiding on attacks and non-attacks, shows attack summary with duration once", async () => {
  // 1) Overlapping IPs and counts in campaign header (203.0.113.1 inside 203.0.113.140, 40 inside 140)
  setLocale("ru");
  const overlapCampaign = {
    ...problem, id: 801, rule_code: "semantic.qw.password-spray",
    title_text: "Подбор паролей",
    what_happened: "С нескольких адресов пытались войти в разные учётные записи.",
    first_seen_utc: "2026-11-22T11:47:43Z",
    last_seen_utc: "2026-11-22T11:52:43Z",
    queue_attack: {
      accounts: ["acc1", "acc2", "acc3", "acc4", "acc5"], account_count: 5,
      addresses: ["203.0.113.140", "203.0.113.1"], address_count: 2,
      address_counts: [
        { address: "203.0.113.140", count: 140 },
        { address: "203.0.113.1", count: 40 },
      ],
      event_count: 180,
      first_seen_utc: "2026-11-22T11:47:43Z",
      last_seen_utc: "2026-11-22T11:52:43Z",
    },
    presentation_messages: {
      what_happened: { code: "security.problems.presentation.spray_campaign_what", rendered: true },
    },
  };
  // 2) English campaign where all 5 account names occur inside prose words
  const proseAccountsCampaign = {
    ...problem, id: 802, rule_code: "semantic.qw.password-spray",
    title_text: "Password spray",
    what_happened: "Several addresses attempted to sign in to multiple accounts.",
    queue_attack: {
      accounts: ["sev", "addr", "temp", "sign", "multi"], account_count: 5,
      addresses: ["198.51.100.7"], address_count: 1,
      event_count: 25,
    },
    presentation_messages: {
      what_happened: { code: "security.problems.presentation.spray_campaign_what", rendered: true },
    },
  };
  // 3) Brute force with brute_threshold_what and duration (5 min)
  const bruteThreshold = {
    ...problem, id: 803, rule_code: "semantic.qw.password-brute-force",
    title_text: "Подбор пароля",
    what_happened: "На учётную запись многократно пытались подобрать пароль.",
    first_seen_utc: "2026-11-22T11:47:43Z",
    last_seen_utc: "2026-11-22T11:52:43Z",
    queue_attack: {
      accounts: ["alice"], account_count: 1,
      addresses: ["203.0.113.5"], address_count: 1,
      event_count: 64,
      first_seen_utc: "2026-11-22T11:47:43Z",
      last_seen_utc: "2026-11-22T11:52:43Z",
    },
    presentation_messages: {
      what_happened: { code: "security.problems.presentation.brute_threshold_what", rendered: true },
    },
  };
  // 4) Non-attack: "adm" inside "admin" -> must stay
  const nonAttackAdm = {
    ...second, id: 804, entity_text: "adm", actor_text: "",
    what_happened: "admin changed policy.",
  };
  // 5) Non-attack: "dc1" inside "dc1.example.test" -> must stay
  const nonAttackDc = {
    ...second, id: 805, entity_text: "dc1", actor_text: "",
    what_happened: "Change on dc1.example.test.",
  };
  // 6) Non-attack: regex metacharacters + trailing period on IP -> matched whole, hidden
  const nonAttackExact = {
    ...second, id: 806, entity_text: "CORP\\svc$ (a+b)", actor_text: "203.0.113.1",
    what_happened: "Account CORP\\svc$ (a+b) modified on 203.0.113.1.",
  };
  const byId = new Map<string, Record<string, unknown>>([
    ["801", overlapCampaign], ["802", proseAccountsCampaign], ["803", bruteThreshold],
    ["804", nonAttackAdm], ["805", nonAttackDc], ["806", nonAttackExact],
  ]);
  vi.spyOn(api, "reportV2Detail").mockResolvedValue(page([evidence]));
  vi.spyOn(api, "reportV2Data").mockImplementation(async (_, params) =>
    page([byId.get(params.get("id") ?? "") ?? overlapCampaign]));

  const renderCard = async (id: string, locale: "ru" | "en", expectedText: string) => {
    setLocale(locale);
    const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
    const rendered = render(<QueryClientProvider client={client}><OverlayProvider>
      <ProblemsQueue definition={definition} initialSearch={`id=${id}`}/>
    </OverlayProvider></QueryClientProvider>);
    const card = (await screen.findByText(expectedText)).closest<HTMLElement>("[data-problem-card]")!;
    return { card, unmount: rendered.unmount };
  };

  const r1 = await renderCard("801", "ru", overlapCampaign.what_happened);
  expect(within(r1.card).getByText(t("problems.queue.sourceCount", { address: "203.0.113.140", count: "140" }))).toBeTruthy();
  expect(within(r1.card).getByText(t("problems.queue.sourceCount", { address: "203.0.113.1", count: "40" }))).toBeTruthy();
  r1.unmount();

  const r2 = await renderCard("802", "en", proseAccountsCampaign.what_happened);
  const accText = within(r2.card).getByText(t("problems.queue.accounts"), { selector: "dt" }).nextElementSibling?.textContent ?? "";
  for (const name of ["sev", "addr", "temp", "sign", "multi"]) expect(accText).toContain(name);
  r2.unmount();

  const r3 = await renderCard("803", "ru", bruteThreshold.what_happened);
  const obsLabels = within(r3.card).getAllByText(t("problems.queue.observations"), { selector: "dt" });
  expect(obsLabels).toHaveLength(1);
  const obsText = obsLabels[0].nextElementSibling?.textContent ?? "";
  expect(obsText).toContain("64");
  const fiveMinutes = formatNumber(5, { style: "unit", unit: "minute" });
  expect(obsText.split(fiveMinutes)).toHaveLength(2);
  expect(obsText).not.toContain("длится");
  expect(obsText).not.toContain(t("problems.queue.duration", { time: t("problems.queue.minutes", { m: 5 }) }));
  expect(within(r3.card).queryByText(t("problems.queue.first"), { selector: "dt" })).toBeNull();
  expect(within(r3.card).queryByText(t("problems.queue.latest"), { selector: "dt" })).toBeNull();
  r3.unmount();

  const r4 = await renderCard("804", "en", nonAttackAdm.what_happened);
  expect(within(r4.card).getByText(t("problems.queue.object"), { selector: "dt" }).nextElementSibling?.textContent).toBe("adm");
  r4.unmount();

  const r5 = await renderCard("805", "en", nonAttackDc.what_happened);
  expect(within(r5.card).getByText(t("problems.queue.object"), { selector: "dt" }).nextElementSibling?.textContent).toBe("dc1");
  r5.unmount();

  const r6 = await renderCard("806", "en", nonAttackExact.what_happened);
  expect(r6.card.querySelectorAll("dt")).toHaveLength(0);
  r6.unmount();
});

it.each(["ru", "en"] as const)("shows password attack duration once in quick view and on full page (%s)", async (locale) => {
  setLocale(locale);
  const attack = {
    ...problem, id: 810, rule_code: "semantic.qw.password-spray",
    title_text: locale === "ru" ? "Перебор учётных записей" : "Password spray",
    first_seen_utc: "2026-11-22T11:47:43Z",
    last_seen_utc: "2026-11-22T11:52:43Z",
    queue_attack: {
      accounts: ["alice", "bob"], account_count: 2,
      addresses: ["203.0.113.5"], address_count: 1,
      event_count: 64,
      first: "2026-11-22T11:47:43Z",
      last: "2026-11-22T11:52:43Z",
    },
  };
  const attemptLabel = t("problems.queue.attemptTotal", { count: formatNumber(64) });
  const fiveMinutes = formatNumber(5, { style: "unit", unit: "minute" });
  const durationParts = t("problems.queue.duration", { time: "\u0000" })
    .split("\u0000")
    .map((part) => part.trim())
    .filter(Boolean);
  expect(durationParts.length).toBeGreaterThan(0);

  const checkSummary = (summary: string) => {
    expect(summary).toContain(attemptLabel);
    expect(summary.split(fiveMinutes)).toHaveLength(2);
    expect(summary.match(/(?<!\d)5\s*(?:мин|min|м|m)(?!\p{L})/giu)).toHaveLength(1);
    if (locale === "ru") expect(summary).not.toContain("длится");
    for (const part of durationParts) expect(summary).not.toContain(part);
  };

  vi.spyOn(api, "problemsTrend").mockResolvedValue({
    from: "2026-11-22T00:00:00Z", to: "2026-11-23T00:00:00Z", bucket: "hour", kinds: [],
    open_by_severity: { critical: 0, high: 1, medium: 0, low: 0 }, items: [],
  });
  vi.spyOn(api, "reportV2Definition").mockResolvedValue(definition);
  vi.spyOn(api, "reportV2Detail").mockResolvedValue(page([evidence]));
  vi.spyOn(api, "reportV2Data").mockResolvedValue(page([attack]));

  const previewClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const preview = render(<QueryClientProvider client={previewClient}><OverlayProvider>
    <ReportRenderer reportKey={key} startScreen initialSearch="domain=7"/>
  </OverlayProvider></QueryClientProvider>);
  await userEvent.click(await screen.findByRole("link", { name: attack.title_text }));
  const drawer = within(await screen.findByRole("dialog"));
  const previewSummary = (await drawer.findByText(attemptLabel, { exact: false })).textContent ?? "";
  checkSummary(previewSummary);
  preview.unmount();

  const fullClient = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={fullClient}><OverlayProvider>
    <ProblemsQueue definition={definition} initialSearch="id=810"/>
  </OverlayProvider></QueryClientProvider>);
  const obsLabel = await screen.findByText(t("problems.queue.observations"), { selector: "dt" });
  const fullSummary = obsLabel.nextElementSibling?.textContent ?? "";
  checkSummary(fullSummary);
});

it("T79+T78: decides collapsed ×4 cohort from new full-page ProblemPanel with group=1", async () => {
  const user = userEvent.setup();
  const decide = vi.spyOn(api, "decideProblems").mockResolvedValue({ status: "ok", changed: 4 });
  const cohort = ["rule-entity", "synthetic", "3".repeat(64)];
  const rep = {
    ...second, id: 794, rule_code: "semantic.qw.adminsdholder",
    title_text: "AdminSDHolder ACL changed", status: "new", problem_cohort: cohort, occurrence_count: 4,
    what_happened: "Administrator changed AdminSDHolder.",
    why_text: "AD propagates AdminSDHolder ACLs to admin accounts.",
    next_text: "1) Open AD Users and Computers. 2) Remove the unexpected ACE.",
  };
  const members = [794, 795, 796, 797].map((id) => ({ ...rep, id, problem_cohort: [], occurrence_count: 1 }));
  vi.spyOn(api, "reportV2Detail").mockResolvedValue(page([evidence]));
  vi.spyOn(api, "reportV2Data").mockImplementation(async (_, params) => {
    if (params.has("id") && params.get("fold") === "true") return page([rep]);
    if (params.has("id")) return page(members.filter((m) => String(m.id) === params.get("id")));
    if (params.has("cohort")) return page(members, 4);
    return page([rep]);
  });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><OverlayProvider>
    <ProblemsQueue definition={definition} initialSearch="problem=794&group=1"/>
  </OverlayProvider></QueryClientProvider>);
  const card = (await screen.findByText(rep.why_text)).closest<HTMLElement>("[data-problem-card]")!;
  expect(card.querySelectorAll("ol li")).toHaveLength(2);
  await user.click(within(card).getByRole("button", { name: t("problems.drawer.defer") }));
  const modal = await screen.findByRole("dialog", { name: "Defer…" });
  expect(modal.querySelector("[data-decision-count]")?.textContent).toContain("4");
  const tomorrow = new Date(Date.now() + 86_400_000).toISOString().slice(0, 16).replace("T", " ");
  await user.type(within(modal).getByLabelText("Defer until"), tomorrow);
  await user.click(within(modal).getByRole("button", { name: "Save decision" }));
  await waitFor(() => expect(decide).toHaveBeenCalledTimes(1));
  expect(decide.mock.calls[0][0]).toMatchObject({
    ids: [794], state: "deferred", cohort_groups: { "794": [794, 795, 796, 797] },
  });
});

it("T78: applies card and bulk decisions to all collapsed non-guess cohort members and shows total count", async () => {
  const user = userEvent.setup();
  const decide = vi.spyOn(api, "decideProblems").mockResolvedValue({ status: "ok", changed: 4 });
  const cohort = ["rule-entity", "synthetic", "c".repeat(64)];
  const rep = { ...second, id: 101, rule_code: "semantic.qw.adminsdholder", title_text: "AdminSDHolder ACL changed", status: "new", problem_cohort: cohort, occurrence_count: 4 };
  const members = [101, 102, 103, 104].map((id) => ({ ...rep, id, problem_cohort: [], occurrence_count: 1 }));
  renderQueue((params) => {
    if (params.has("id")) return page(members.filter((m) => String(m.id) === params.get("id")));
    if (params.has("cohort")) return page(members, 4);
    return page([rep]);
  });

  // Bulk checkbox path: bulk bar shows 4, modal shows 4, payload carries cohort_groups.
  await user.click(await screen.findByRole("checkbox", { name: "Select problem #101" }));
  const bulk = screen.getByRole("group", { name: "Selected problems" });
  expect(bulk.textContent).toContain("Selected 4");
  await user.click(within(bulk).getByRole("button", { name: "Change state" }));
  const dialog = await screen.findByRole("dialog", { name: "Change state" });
  expect(dialog.querySelector("[data-decision-count]")?.textContent).toContain("4");
  await user.click(within(dialog).getByRole("button", { name: "Save decision" }));
  await waitFor(() => expect(decide).toHaveBeenCalledWith({
    ids: [101], state: "active", cohort_groups: { "101": [101, 102, 103, 104] },
  }));
});

it("T78: keeps expanded member decision separate without cohort_groups", async () => {
  const user = userEvent.setup();
  const decide = vi.spyOn(api, "decideProblems").mockResolvedValue({ status: "ok", changed: 1 });
  const cohort = ["rule-entity", "synthetic", "d".repeat(64)];
  const rep = { ...second, id: 201, rule_code: "semantic.qw.adminsdholder", title_text: "AdminSDHolder ACL changed", status: "new", problem_cohort: cohort, occurrence_count: 2 };
  const m1 = { ...rep, id: 201, problem_cohort: [], occurrence_count: 1 };
  const m2 = { ...rep, id: 202, problem_cohort: [], occurrence_count: 1, title_text: "AdminSDHolder member two" };
  renderQueue((params) => {
    if (params.has("id")) return page([m1, m2].filter((m) => String(m.id) === params.get("id")));
    if (params.has("cohort")) return page([m1, m2], 2);
    return page([rep]);
  });

  await user.click(await screen.findByRole("button", { name: "AdminSDHolder ACL changed" }));
  await user.click(await screen.findByRole("checkbox", { name: "Select problem #202" }));
  const bulk = screen.getByRole("group", { name: "Selected problems" });
  expect(bulk.textContent).toContain("Selected 1");
  await user.click(within(bulk).getByRole("button", { name: "Change state" }));
  const dialog = await screen.findByRole("dialog", { name: "Change state" });
  expect(dialog.querySelector("[data-decision-count]")?.textContent).toContain("1");
  await user.click(within(dialog).getByRole("button", { name: "Save decision" }));
  await waitFor(() => expect(decide).toHaveBeenCalledWith({ ids: [202], state: "active" }));
});

it("T78: paginates 405 cohort members into one atomic request and skips mixed states", async () => {
  const user = userEvent.setup();
  const decide = vi.spyOn(api, "decideProblems").mockResolvedValue({ status: "ok", changed: 405 });
  const cohort = ["rule-entity", "synthetic", "e".repeat(64)];
  const rep = { ...second, id: 1001, rule_code: "semantic.qw.task-changed", title_text: "Scheduled task changed", status: "new", problem_cohort: cohort, occurrence_count: 405 };
  const allOpen = Array.from({ length: 405 }, (_, i) => ({ ...rep, id: 1001 + i, problem_cohort: [], occurrence_count: 1 }));
  const closedExtra = { ...rep, id: 2001, status: "closed", problem_cohort: [], occurrence_count: 1 };
  renderQueue((params) => {
    if (params.has("cohort")) {
      const cursor = params.get("cursor");
      if (!cursor) return { ...page([...allOpen.slice(0, 200), closedExtra], 405), has_more: true, next_cursor: "p2" };
      if (cursor === "p2") return { ...page(allOpen.slice(200, 400), 405), has_more: true, next_cursor: "p3" };
      return page(allOpen.slice(400), 405);
    }
    return page([rep]);
  });

  await user.click(await screen.findByRole("checkbox", { name: "Select problem #1001" }));
  await user.click(within(screen.getByRole("group", { name: "Selected problems" })).getByRole("button", { name: "Change state" }));
  const dialog = await screen.findByRole("dialog", { name: "Change state" });
  expect(dialog.querySelector("[data-decision-count]")?.textContent).toContain("405");
  await user.click(within(dialog).getByRole("button", { name: "Save decision" }));
  await waitFor(() => expect(decide).toHaveBeenCalledTimes(1));
  const payload = decide.mock.calls[0][0];
  expect(payload.ids).toEqual([1001]);
  expect(payload.cohort_groups?.["1001"]).toHaveLength(405);
  expect(payload.cohort_groups?.["1001"]).not.toContain(2001);
});

it("T78: aborts with atomic message when a new repeat arrives while the modal is open", async () => {
  const user = userEvent.setup();
  const decide = vi.spyOn(api, "decideProblems").mockResolvedValue({ status: "ok", changed: 4 });
  const cohort = ["rule-entity", "synthetic", "f".repeat(64)];
  const rep = { ...second, id: 301, rule_code: "semantic.qw.adminsdholder", title_text: "AdminSDHolder ACL changed", status: "new", problem_cohort: cohort, occurrence_count: 4 };
  const fiveMembers = [301, 302, 303, 304, 305].map((id) => ({ ...rep, id, problem_cohort: [], occurrence_count: 1 }));
  renderQueue((params) => params.has("cohort") ? page(fiveMembers, 5) : page([rep]));

  await user.click(await screen.findByRole("checkbox", { name: "Select problem #301" }));
  await user.click(within(screen.getByRole("group", { name: "Selected problems" })).getByRole("button", { name: "Change state" }));
  const dialog = await screen.findByRole("dialog", { name: "Change state" });
  await user.click(within(dialog).getByRole("button", { name: "Save decision" }));
  expect((await within(dialog).findByRole("alert")).textContent).toMatch(/nothing was changed/i);
  expect(decide).not.toHaveBeenCalled();
});

it("T78: decides collapsed cohort from problem card preview with full count and shows atomic error on 409/500", async () => {
  const user = userEvent.setup();
  const decide = vi.spyOn(api, "decideProblems")
    .mockRejectedValueOnce(new ApiResponseError(409, "cohort_changed"))
    .mockRejectedValueOnce(new ApiResponseError(500, "internal_error"))
    .mockResolvedValueOnce({ status: "ok", changed: 4 });
  const cohort = ["rule-entity", "synthetic", "1".repeat(64)];
  const rep = { ...second, id: 401, rule_code: "semantic.qw.adminsdholder", title_text: "AdminSDHolder ACL changed", status: "new", problem_cohort: cohort, occurrence_count: 4 };
  const members = [401, 402, 403, 404].map((id) => ({ ...rep, id, problem_cohort: [], occurrence_count: 1 }));
  vi.spyOn(api, "problemsTrend").mockRejectedValue(new ApiResponseError(500));
  vi.spyOn(api, "reportV2Definition").mockResolvedValue({ ...definition, default_domain_id: 7 });
  vi.spyOn(api, "reportV2Detail").mockResolvedValue(page([evidence]));
  vi.spyOn(api, "reportV2Data").mockImplementation(async (_, params) => {
    if (params.has("id") && params.get("fold") === "true") return page([rep]);
    if (params.has("id")) return page(members.filter((m) => String(m.id) === params.get("id")));
    if (params.has("cohort")) return page(members, 4);
    return page([rep]);
  });
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><OverlayProvider>
    <ReportRenderer reportKey={key} startScreen initialSearch="domain=7"/>
  </OverlayProvider></QueryClientProvider>);
  await user.click(await screen.findByRole("link", { name: "AdminSDHolder ACL changed" }));
  const drawer = await screen.findByRole("dialog");
  const footer = drawer.querySelector("footer")!;
  await user.click(within(footer).getByRole("button", { name: "Start work" }));
  const modal = await screen.findByRole("dialog", { name: "Change state" });
  expect(modal.querySelector("[data-decision-count]")?.textContent).toContain("4");
  await user.click(within(modal).getByRole("button", { name: "Save decision" }));
  expect((await within(modal).findByRole("alert")).textContent).toMatch(/changed.*nothing was changed/i);
  await user.click(within(modal).getByRole("button", { name: "Retry" }));
  expect((await within(modal).findByRole("alert")).textContent).toMatch(/nothing was changed/i);
  await user.click(within(modal).getByRole("button", { name: "Retry" }));
  await waitFor(() => expect(decide).toHaveBeenCalledTimes(3));
  expect(decide.mock.calls[2][0]).toEqual({ ids: [401], state: "active", cohort_groups: { "401": [401, 402, 403, 404] } });
});

it("T78: hides checkboxes and decision controls when user lacks manage permission", async () => {
  const cohort = ["rule-entity", "synthetic", "2".repeat(64)];
  const rep = { ...second, id: 501, title_text: "AdminSDHolder ACL changed", status: "new", problem_cohort: cohort, occurrence_count: 4 };
  const orig = access.canManage;
  access.canManage = false;
  try {
    renderQueue(() => page([rep]));
    await screen.findByRole("button", { name: "AdminSDHolder ACL changed" });
    expect(screen.queryByRole("checkbox", { name: /Select problem/ })).toBeNull();
  } finally {
    access.canManage = orig;
  }
});

it.each(["ru", "en"] as const)("omits zero duration on start screen while keeping a 4-minute duration (%s)", async (locale) => {
  setLocale(locale);
  const oneTime = {
    ...second, id: 901, title_text: "One-time event",
    first_seen_utc: "2026-11-22T11:52:43Z",
    last_seen_utc: "2026-11-22T11:52:43Z",
  };
  const fourMinutes = {
    ...second, id: 902, title_text: "Four-minute event",
    first_seen_utc: "2026-11-22T11:48:43Z",
    last_seen_utc: "2026-11-22T11:52:43Z",
  };
  vi.spyOn(api, "problemsTrend").mockResolvedValue({
    from: "2026-11-22T00:00:00Z", to: "2026-11-23T00:00:00Z", bucket: "hour", kinds: [],
    open_by_severity: { critical: 0, high: 2, medium: 0, low: 0 }, items: [],
  });
  vi.spyOn(api, "reportV2Definition").mockResolvedValue(definition);
  vi.spyOn(api, "reportV2Data").mockResolvedValue(page([oneTime, fourMinutes]));
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  render(<QueryClientProvider client={client}><OverlayProvider>
    <ReportRenderer reportKey={key} startScreen initialSearch="domain=7"/>
  </OverlayProvider></QueryClientProvider>);

  const oneTimeRow = (await screen.findByRole("link", { name: oneTime.title_text })).closest("tr")!;
  expect(oneTimeRow.querySelector("[data-queue-time] small")).toBeNull();
  expect(oneTimeRow.textContent).not.toContain("длится");
  expect(oneTimeRow.textContent).not.toContain("lasting");

  const fourMinRow = screen.getByRole("link", { name: fourMinutes.title_text }).closest("tr")!;
  const durationEl = fourMinRow.querySelector("[data-queue-time] small");
  expect(durationEl).not.toBeNull();
  expect(durationEl!.textContent).toBe(t("problems.queue.duration", { time: t("problems.queue.minutes", { m: 4 }) }));
});
