// @vitest-environment jsdom
import { chooseOption } from "../../../tests/select-option";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import definitions from "../../../../server-dotnet/src/Sli.Server/Reporting/V2/report-definitions.json";
import type { ReportDefinitionDto, ReportResultDto } from "../../api/report-v2-types";
import { localeRuntime, setLocale } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";
import { TimeZoneContext } from "../../shared/time-zone";
import { PageHeaderContext } from "../../design-system/PageHeader";
import { ReportRenderer } from "./ReportRenderer";

const key = "security.events.chains";
const definition = {
  ...definitions.find((item) => item.key === key),
  filter_options: {
    domain: [{ value: "7", label: "example.test" }],
    change_operation: [{ value: "4728", label: "4728" }],
  },
} as unknown as ReportDefinitionDto;
const windowBounds = { from_utc: "2026-11-21T01:00:00Z", to_utc_exclusive: "2026-11-21T03:00:00Z" };
const groupChange = {
  event_db_id: 30, event_record_id: 112, event_id: 4728, domain_id: 7, time_created_utc: "2026-11-21T02:30:20Z",
  change_text: "Group member added", change: { kind: "member_added" }, outcome_code: "success",
  actor: { name: "operator", sid: "S-1-5-21-100000001-200000002-300000003-1001" },
  member: { name: "CN=example.user,OU=Users,DC=example,DC=test" }, group: { name: "Administrators" },
  source_host: { hostname: "dc01.example.test" }, channel: "Security",
};
const attributeChange = {
  ...groupChange, event_db_id: 31, event_id: 4738, member: null, group: null, affected_account: { name: "example.user" },
  change_text: "Account changed", change: { kind: "attributes_changed", attributes: { user_principal_name: "<example.user@example.test>" } },
};
const verifiedChange = {
  ...attributeChange, event_db_id: 32,
  change: {
    kind: "attributes_changed", attributes: { user_principal_name: "current@example.test" },
    previous_attributes: { user_principal_name: { value: "previous@example.test", observed_at_utc: windowBounds.from_utc } },
  },
};
const passwordReset = {
  ...attributeChange, event_db_id: 33, event_id: 4724, change_text: "Password reset attempt",
  change: { kind: "password_reset_attempt" }, outcome_code: "unknown",
};

beforeEach(() => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale("en");
  window.history.replaceState(null, "", `/app/report/${key}?period=custom&from=2026-11-21T01:00:00Z&to=2026-11-21T03:00:00Z`);
});
afterEach(() => { cleanup(); setLocale("ru"); vi.restoreAllMocks(); vi.unstubAllGlobals(); });

it("keeps named audit changes paired through collapse, expansion and source facts", async () => {
  setLocale("ru");
  const logon = "{0CCE9215-69AE-11D9-BED3-505054503030}";
  const state = logon.replace("9215", "9210");
  const unknown = logon.replace("9215", "ffff");
  const settings = [
    { subcategory_guid: logon, observed_value: "%%8448" },
    { subcategory_guid: logon.slice(1, -1).toLowerCase(), observed_value: "%%8448" },
    { subcategory_guid: state, observed_value: "%%8449" },
    { subcategory_guid: state, observed_value: "%%8448" },
    { subcategory_guid: unknown, observed_value: "%%8451" },
    { subcategory_guid: "<img src=x>", observed_value: "%%8450" },
    { subcategory_guid: logon, observed_value: "%%9999" },
  ];
  const members = Array.from({ length: 16 }, (_, i) => ({
    ...attributeChange, event_id: 4719, event_db_id: 100 + i, change_text: "Изменение политики аудита",
    change: { kind: "audit_policy_changed", ...(settings[i] ?? settings[0]) },
  }));
  const batch = { ...members[0], repeat_count: 16, audit_problem_batch: true,
    change: { ...members[0].change, audit_settings: settings, observed_values: ["%%8448", "%%8449"] } };
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => new Response(
    JSON.stringify(String(input).includes("/data?") ? {
      contract_id: "sli.report-result.v2", report_key: key, state: "ok",
      items: String(input).includes("batch=") ? members : [batch], has_more: false, window: windowBounds,
    } : definition), { headers: { "Content-Type": "application/json" } },
  )));
  render(<QueryClientProvider client={new QueryClient()}><ReportRenderer reportKey={key}/></QueryClientProvider>);
  const toggle = await screen.findByRole("button", { name: /×16/ });
  const row = toggle.closest("tr")!.textContent!;
  expect(row.match(/Вход в систему/g)).toHaveLength(1);
  expect(row).toContain("Вход в систему: аудит успеха отключён");
  expect(row).toContain("Изменение состояния безопасности: аудит успеха включён · аудит успеха отключён");
  expect(row).toContain(unknown + ": аудит отказа включён");
  expect(row).not.toMatch(/%%|<img/);
  fireEvent.click(toggle);
  const member = await screen.findByText("Изменение состояния безопасности: аудит успеха включён");
  fireEvent.click(member.closest("tr")!);
  const details = within(screen.getByRole("complementary", { name: "Изменение политики аудита" }));
  expect(details.getByText("Изменение состояния безопасности: аудит успеха включён")).toBeTruthy();
  expect(details.getByText("%%8449")).toBeTruthy();
});

function openReport(noValues = false, collection?: ReportResultDto["coverage"],
  emptyFor?: (params: URLSearchParams) => "ok" | "empty" | undefined) {
  const requests: URL[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = new URL(String(input), window.location.origin);
    const { searchParams: params } = url;
    let body: ReportDefinitionDto | ReportResultDto = definition;
    if (url.pathname.endsWith("/data")) {
      requests.push(url);
      const individual = params.get("repeat_mode") === "individual";
      const expanded = params.get("batch") === "30";
      const members = [groupChange, { ...groupChange, event_db_id: 29, member: { name: "other.user" } }];
      const groups = individual || expanded ? members : [{ ...groupChange, repeat_count: 2, first_seen_utc: "2026-11-21T02:30:10Z" }];
      const items = params.get("changes_view") === "accounts" ? [attributeChange, verifiedChange]
        : params.get("changes_view") === "groups" || expanded || params.has("group") ? groups
          : params.get("changes_view") === "passwords" ? [passwordReset] : [...groups, attributeChange, verifiedChange, passwordReset];
      const visibleGroups = individual ? 2 : 1;
      body = {
        contract_id: "sli.report-result.v2", report_key: key, state: "ok", items: noValues ? [{ ...groupChange, change: {}, member: null, outcome_code: "" }] : items,
        change_counts: { all: visibleGroups + 3, accounts: 2, groups: visibleGroups, passwords: 1, audit: 0 },
        has_more: false, next_cursor: null, filtered_count: items.length, metrics: [], series: {},
        filter_options: definition.filter_options, coverage: {}, limitations: [], window: windowBounds,
      };
      if (collection) body = { ...body, state: "not_collected", items: [], filtered_count: 0, coverage: collection };
      const empty = emptyFor?.(params);
      if (empty) body = { ...body, state: empty, items: [], filtered_count: 0,
        change_counts: { all: 0, accounts: 0, groups: 0, passwords: 0, audit: 0 } };
    }
    return new Response(JSON.stringify(body), { headers: { "Content-Type": "application/json" } });
  }));
  render(<QueryClientProvider client={new QueryClient()}>
    <TimeZoneContext.Provider value={{ timeZone: "UTC", setTimeZone: () => undefined }}>
      <ReportRenderer reportKey={key}/>
    </TimeZoneContext.Provider>
  </QueryClientProvider>);
  return requests;
}

it("waits for the granted definition without mounting the workspace domain picker", async () => {
  const workspacePicker = vi.fn(() => null);
  const requests: URL[] = [];
  let grant!: (response: Response) => void;
  const pending = new Promise<Response>((resolve) => { grant = resolve; });
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = new URL(String(input), window.location.origin);
    requests.push(url);
    if (url.pathname === `/api/v2/reports/${key}`) return pending;
    return Response.json({
      contract_id: "sli.report-result.v2", report_key: key, state: "empty", items: [],
      window: windowBounds, has_more: false, filtered_count: 0, coverage: {}, metrics: [], limitations: [], filter_options: {},
    });
  }));
  render(<QueryClientProvider client={new QueryClient()}>
    <PageHeaderContext.Provider value={{ domain: workspacePicker }}>
      <ReportRenderer reportKey={key} initialSearch="?domain=7&period=30d"/>
    </PageHeaderContext.Provider>
  </QueryClientProvider>);
  await waitFor(() => expect(requests.map(({ pathname }) => pathname)).toEqual([`/api/v2/reports/${key}`]));
  expect(workspacePicker).not.toHaveBeenCalled();
  grant(Response.json(definition));
  await screen.findByText("No domain changes in the selected period");
  expect(screen.getByRole("button", { name: /example\.test/ })).toBeTruthy();
  expect(requests).toHaveLength(2);
  const { pathname, searchParams } = requests[1];
  expect(pathname).toBe(`/api/v2/reports/${key}/data`);
  expect(searchParams.get("domain")).toBe("7");
  expect(Date.parse(searchParams.get("to")!) - Date.parse(searchParams.get("from")!)).toBe(30 * 86_400_000);
  expect(workspacePicker).not.toHaveBeenCalled();
});

it.each([
  ["event_id", "4728", "empty"],
  ["q", "synthetic-missing", "ok"],
  ["changes_view", "audit", "empty"],
  ["category", "audit", "empty"],
] as const)("keeps an empty %s result scoped to its filter", async (filter, value, state) => {
  const search = new URLSearchParams(window.location.search);
  search.set(filter, value);
  window.history.replaceState(null, "", `/app/report/${key}?${search}`);
  const requests = openReport(false, undefined, (params) => params.get(filter) === value ? state : undefined);

  expect(await screen.findByText("No changes match the selected filters in this period")).toBeTruthy();
  expect(screen.queryByText("No domain changes in the selected period")).toBeNull();
  expect(requests.at(-1)?.searchParams.get(filter)).toBe(value);
  if (filter === "changes_view") {
    expect(screen.getByRole("tab", { name: /Audit/, selected: true })).toBeTruthy();
    fireEvent.click(screen.getByRole("tab", { name: /^All/ }));
    await waitFor(() => expect(requests.at(-1)?.searchParams.get("changes_view")).toBe("all"));
    await waitFor(() => expect(screen.queryByText("No changes match the selected filters in this period")).toBeNull());
  }
});

it.each([
  ["en", "empty", "No domain changes in the selected period"],
  ["ru", "ok", "За выбранный период изменений в домене нет"],
  ["ru", "empty", "За выбранный период изменений в домене нет"],
] as const)("shows an unfiltered domain with no history inside the table (%s, %s)", async (locale, state, phrase) => {
  setLocale(locale);
  window.history.replaceState(null, "", "/app/report/security.events.chains?domain=7");
  openReport(false, undefined, () => state);
  expect((await screen.findByText(phrase)).closest("tbody")).toBeTruthy();
  expect(screen.queryByRole("alert")).toBeNull();
  expect(screen.queryByText("No changes match the selected filters in this period")).toBeNull();
});

it.each([
  ["System-only delivery", null],
  ["a Security read error", "2026-11-21T02:30:20Z"],
])("shows the controller and its last Security event after %s", async (_case, last_security_event_utc) => {
  openReport(false, { security_collection: [{ agent_present: true, controllers: [{ hostname: "dc01.example.test", last_security_event_utc }] }] });
  const status = await screen.findByText(/dc01\.example\.test.*Last Security event/);
  expect(status.textContent).toContain(last_security_event_utc ? formatDateTime(last_security_event_utc, "UTC", { seconds: true }) : "—");
  expect(screen.queryByRole("link", { name: /Install the SLI agent/ })).toBeNull();
});

it("shows an empty period when the domain has no history and no row filters", async () => {
  setLocale("ru");
  window.history.replaceState(null, "", "/app/report/security.events.chains?domain=7");
  openReport(false, { history_event_present: false, security_collection: [{ agent_present: true, controllers: [] }] });
  expect((await screen.findByText("За выбранный период изменений в домене нет")).closest("tbody")).toBeTruthy();
  expect(screen.queryByRole("alert")).toBeNull();
});

it("offers to install an agent when the report confirms none is registered", async () => {
  openReport(false, { security_collection: [{ agent_present: false, controllers: [] }] });
  const install = await screen.findByRole("link", { name: /Install the SLI agent/ });
  expect(install.getAttribute("href")).toBe("/app/agents");
});

it("shows the collection state without an install action when agent presence is unknown", async () => {
  openReport(false, {});
  expect(await screen.findByText("Data not collected")).toBeTruthy();
  expect(screen.queryByRole("link", { name: /Install the SLI agent/ })).toBeNull();
});

it("shows the lockout interval, system initiator and an exact problem link", async () => {
  window.history.replaceState({}, "", "/app/report/security.events.chains?period=7d");
  const lockout = {
    event_db_id: 47401, domain_id: 7, event_id: 4740, event_family: "account_lock",
    first_seen_utc: "2026-11-27T01:04:00Z", time_created_utc: "2026-11-27T16:07:00Z",
    repeat_count: 11, change_text: "Account locked out", change: { kind: "locked" },
    affected_account: { name: "Guest" }, actor: { name: "LAB-DC01$", sid: "S-1-0-0" },
    source_host: { hostname: "LAB-DC01" }, caller_computer: { hostname: "client.example.test" }, outcome_code: "unknown",
    change_problem: { id: 1689, severity: "high" },
  };
  const flags = {
    ...lockout, event_db_id: 47381, event_id: 4738, repeat_count: undefined, change_problem: undefined,
    change_text: "Account changed", affected_account: { name: "CN=example.user,OU=Users,DC=example,DC=test" },
    change: { kind: "attributes_changed", attributes: { old_user_account_control: "0x10", new_user_account_control: "0x11" } },
  };
  const passwordFlag = {
    ...flags, event_db_id: 47382,
    change: { kind: "attributes_changed", attributes: { old_user_account_control: "0x10", new_user_account_control: "0x14" } },
  };
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = new URL(String(input), window.location.origin);
    const body = url.pathname.endsWith("/data") ? {
      contract_id: "sli.report-result.v2", report_key: key, state: "ok", items: [lockout, flags, passwordFlag],
      change_counts: { all: 3, accounts: 3, groups: 0, passwords: 0, audit: 0 },
      change_columns: { field: true, value: true, result: true }, filtered_count: 3,
      has_more: false, next_cursor: null, metrics: [], series: {}, coverage: {}, limitations: [], window: windowBounds,
      filter_options: definition.filter_options,
    } : definition;
    return new Response(JSON.stringify(body), { headers: { "Content-Type": "application/json" } });
  }));
  render(<QueryClientProvider client={new QueryClient()}>
    <TimeZoneContext.Provider value={{ timeZone: "Asia/Bangkok", setTimeZone: () => undefined }}>
      <ReportRenderer reportKey={key}/>
    </TimeZoneContext.Provider>
  </QueryClientProvider>);
  const batch = await screen.findByRole("button", { name: /Account locked out.*×11/ });
  const row = within(batch.closest("tr")!);
  expect(row.getByText(/08:04:00–23:07:00/)).toBeTruthy();
  expect(row.getByText("Guest")).toBeTruthy();
  expect(row.getByText("System (LAB-DC01)")).toBeTruthy();
  expect(row.getByText("High")).toBeTruthy();
  expect(row.getByRole("link", { name: "Problem #1689" }).getAttribute("href")).toContain("id=1689");
  expect(screen.getAllByText("example.user")).toHaveLength(2);
  expect(screen.getByText("Disabled")).toBeTruthy();
  expect(screen.getByText("Password not required")).toBeTruthy();
  expect(row.getByText("Locked · client.example.test")).toBeTruthy();
  expect(row.queryByText("Not determined")).toBeNull();
  expect(screen.queryByRole("tab", { name: "Audit 0" })).toBeNull();
});

it("shows server counts and sends the selected tab and operation", async () => {
  const requests = openReport();
  expect(await screen.findByRole("tab", { name: "All changes 4" })).toBeTruthy();
  expect(screen.getByRole("tab", { name: "Groups 1" })).toBeTruthy();
  expect(screen.queryByRole("tab", { name: /Audit/ })).toBeNull();
  const table = within(screen.getByRole("table", { name: "Domain changes" }));
  expect(table.getByRole("columnheader", { name: "Outcome" })).toBeTruthy();
  expect(table.getAllByTitle("Success").length).toBeGreaterThan(0);
  expect(table.getByRole("columnheader", { name: "Change" })).toBeTruthy();
  expect(table.queryByText(/· 4728/)).toBeNull();
  expect(table.queryByRole("columnheader", { name: "DC" })).toBeNull();
  fireEvent.click(screen.getByText("Columns", { selector: "summary" }));
  fireEvent.click(within(screen.getByRole("group", { name: "Columns" })).getByRole("checkbox", { name: "DC" }));
  expect(table.getByRole("columnheader", { name: "DC" })).toBeTruthy();
  expect(table.getAllByText("dc01.example.test").length).toBeGreaterThan(0);
  fireEvent.click(screen.getByRole("tab", { name: "Accounts 2" }));
  const value = await screen.findByText("<example.user@example.test>");
  expect(value.innerHTML).toContain("&lt;");
  expect(value.textContent).toBe("<example.user@example.test>");
  const verified = await screen.findByText("previous@example.test → current@example.test");
  expect(verified.closest("td")).toBeTruthy();
  expect(requests.at(-1)?.searchParams.get("changes_view")).toBe("accounts");
  await chooseOption(screen.getByLabelText("Operation", { selector: "button" }), "4728");
  await waitFor(() => expect(requests.at(-1)?.searchParams.get("event_id")).toBe("4728"));
  expect(screen.getByLabelText("Operation", { selector: "button" }).textContent).toContain("Member added to global group");
});

it("omits field, value and outcome columns when the result has none", async () => {
  openReport(true);
  await screen.findByText(/Group member added/);
  const table = within(screen.getByRole("table", { name: "Domain changes" }));
  for (const name of ["Field / group", "Value / operation", "Outcome"])
    expect(table.queryByRole("columnheader", { name })).toBeNull();
  expect(table.getByRole("columnheader", { name: "Change" })).toBeTruthy();
});

it("requests batch members only after expansion and opens their source event and group history", async () => {
  const requests = openReport();
  const batch = await screen.findByRole("button", { name: /Group member added.*×2/ });
  expect(batch.closest("tr")!.cells[0].textContent).toMatch(/\d{2}:30:20$/);
  expect(batch.closest("tr")!.cells[0].textContent).not.toContain("–");
  expect(requests.some(({ searchParams }) => searchParams.has("batch"))).toBe(false);
  expect((screen.getByRole("checkbox", { name: "Collapse repeats" }) as HTMLInputElement).checked).toBe(true);
  fireEvent.click(batch);
  const child = await screen.findByText("other.user");
  expect(requests.at(-1)?.searchParams.get("batch")).toBe("30");
  expect(child.closest("table")?.querySelector("caption")?.textContent).toBe("Changes in this group");
  fireEvent.click(child.closest("tr")!);
  const details = screen.getByRole("complementary", { name: /other.user added to Administrators · operator/ });
  const link = within(details).getByRole("link", { name: "Open event" });
  const href = new URL(link.getAttribute("href")!, window.location.origin);
  expect(href.pathname).toBe("/app/events/29");
  expect(href.searchParams.get("time_from")).toBe(windowBounds.from_utc);
  expect(within(details).queryByRole("tab", { name: "Source event" })).toBeNull();
  const raw = within(details).getByText("Source data", { selector: "summary" });
  expect(raw.closest("details")?.open).toBe(false);
  fireEvent.click(raw);
  expect(within(details).getByText("Security")).toBeTruthy();
  expect(within(details).getByText("4728")).toBeTruthy();
  fireEvent.click(within(details).getByRole("button", { name: /History for Administrators/ }));
  await waitFor(() => expect(requests.at(-1)?.searchParams.get("group")).toBe("Administrators"));
  expect(requests.at(-1)?.searchParams.get("domain")).toBe("7");
  fireEvent.click(screen.getByRole("checkbox", { name: "Collapse repeats" }));
  await waitFor(() => expect(requests.at(-1)?.searchParams.get("repeat_mode")).toBe("individual"));
  expect(await screen.findByRole("tab", { name: "Groups 2" })).toBeTruthy();
});

it.each([
  ["en", 4729, "Added to group and then removed"],
  ["en", 4728, "Removed and added back to group"],
  ["ru", 4729, "Добавлен и удалён из группы"],
  ["ru", 4728, "Удалён и снова добавлен"],
] as const)("names both membership operations in %s ending with %i", async (locale, event, title) => {
  setLocale(locale);
  const change = { ...groupChange, event_id: event, change: { kind: event === 4728 ? "member_added" : "member_removed" },
    side_events: [{ event_db_id: 28, event_record_id: 87, event_id: event === 4728 ? 4729 : 4728,
      time_created_utc: "2026-11-21T02:30:20.100Z" }], time_created_utc: "2026-11-21T02:30:20.800Z" };
  const response = { contract_id: "sli.report-result.v2", report_key: key, state: "ok", items: [change],
    change_counts: { all: 1, accounts: 0, groups: 1, passwords: 0, audit: 0 }, filtered_count: 1,
    has_more: false, metrics: [], series: {}, coverage: {}, limitations: [], window: windowBounds, filter_options: definition.filter_options };
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => new Response(
    JSON.stringify(String(input).includes("/data?") ? response : definition), { headers: { "Content-Type": "application/json" } },
  )));
  render(<QueryClientProvider client={new QueryClient()}><ReportRenderer reportKey={key}/></QueryClientProvider>);
  fireEvent.click((await screen.findByText(title)).closest("tr")!);
  const details = within(screen.getByRole("complementary", { name: new RegExp(title) }));
  expect(details.getByRole("link", { name: /:30:20.*87$/ }).getAttribute("href")).toContain("/app/events/28");
  expect(details.getByRole("link", { name: /:30:20.*112$/ }).getAttribute("href")).toContain("/app/events/30");
});

it("keeps source, participants and related records distinct in the event card", async () => {
  const change = { ...groupChange, actor: { ...groupChange.actor, entity_id: 24 },
    member: { ...groupChange.member, entity_id: 25 }, caller_computer: { hostname: "client.example.test" }, source_ip: "192.0.2.24",
    side_events: [{ event_db_id: 28, event_record_id: 111, event_id: 4737, time_created_utc: groupChange.time_created_utc }] };
  const response = { contract_id: "sli.report-result.v2", report_key: key, state: "ok", items: [change],
    change_counts: { all: 1, accounts: 0, groups: 1, passwords: 0, audit: 0 }, filtered_count: 1,
    has_more: false, metrics: [], series: {}, coverage: {}, limitations: [], window: windowBounds, filter_options: definition.filter_options };
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => new Response(
    JSON.stringify(String(input).includes("/data?") ? response : definition), { headers: { "Content-Type": "application/json" } },
  )));
  render(<QueryClientProvider client={new QueryClient()}><ReportRenderer reportKey={key}/></QueryClientProvider>);
  const row = (await screen.findByText("example.user")).closest("tr")!;
  expect(row.textContent).not.toContain("OU=Users");
  expect(screen.queryByText(/Who changed the domain|Change activity|Change categories/)).toBeNull();
  expect(window.location.search).not.toMatch(/min_repeats|failure_window|revocation_window|identity_scope/);
  fireEvent.click(row);
  const details = within(screen.getByRole("complementary", { name: /example.user added to Administrators · operator/ }));
  const side = details.getByRole("link", { name: /Group changed, \d{2}:30:20/ });
  expect(new URL(side.getAttribute("href")!, window.location.origin).pathname).toBe("/app/events/28");
  fireEvent.click(details.getByRole("tab", { name: "Participants" }));
  expect(details.getByRole("link", { name: "operator" }).getAttribute("href")).toBe("/app/entities/24");
  expect(details.getByRole("link", { name: "example.user" }).getAttribute("href")).toBe("/app/entities/25");
  expect(details.getByText("Administrators", { selector: "dd" })).toBeTruthy();
  expect(details.getByText(groupChange.member.name).closest("details")?.open).toBe(false);
  expect(details.getByText(groupChange.actor.sid).closest("details")?.open).toBe(false);
  expect(details.getByText("112").closest("details")?.open).toBe(false);
  expect(details.queryByText("111")).toBeNull();
  fireEvent.click(details.getByRole("tab", { name: "Change" }));
  expect(details.getByText("dc01.example.test")).toBeTruthy();
  expect(details.getByText("client.example.test")).toBeTruthy();
  expect(details.getByText("192.0.2.24")).toBeTruthy();
});

it("shows an undetermined password-reset outcome and the CSV limit before download", async () => {
  openReport();
  fireEvent.click(await screen.findByRole("tab", { name: "Passwords 1" }));
  const row = (await screen.findByText(/Password reset attempt/)).closest("tr")!;
  expect(within(row).getByText("Not determined")).toBeTruthy();
  expect(within(row).getByText("Password is not recorded")).toBeTruthy();
  expect(within(row).queryByTitle("Success")).toBeNull();
  expect(within(row).queryByRole("link")).toBeNull();
  fireEvent.click(row);
  const details = within(screen.getByRole("complementary", { name: "Password reset attempt" }));
  expect(details.getByText("Not determined")).toBeTruthy();
  const csv = screen.getByRole("link", { name: /500 changes/ });
  expect(csv.getAttribute("href")).toContain("changes_view=passwords");
});

it("keeps template evidence separate from values and marks unpaired operations", async () => {
  setLocale("ru");
  const items = ["pair", "removed", "added", "untrusted-value"].map((operation, index) => ({
    ...attributeChange, event_db_id: 51 + index, event_id: 5136, change_text: "Изменение шаблона сертификата",
    change: { kind: "certificate_template", operation, template_attribute: index ? "untrusted-value" : "usage",
      attribute_key: "display_name", observed_before: "untrusted-before", observed_value: "untrusted-after" },
  }));
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => new Response(
    JSON.stringify(String(input).includes("/data?") ? {
      contract_id: "sli.report-result.v2", report_key: key, state: "ok", items, has_more: false, window: windowBounds,
    } : definition), { headers: { "Content-Type": "application/json" } },
  )));
  render(<QueryClientProvider client={new QueryClient()}><ReportRenderer reportKey={key}/></QueryClientProvider>);
  const table = within(await screen.findByRole("table", { name: "Изменения в домене" }));
  expect(table.getByText("Расширенное использование ключа")).toBeTruthy();
  expect(table.getByText("Подтверждены удаление и добавление значений")).toBeTruthy();
  expect(table.getByText("Удалено значение · пара не подтверждена")).toBeTruthy();
  expect(table.getByText("Добавлено значение · пара не подтверждена")).toBeTruthy();
  expect(table.getByText("Фрагмент изменения · операция не установлена")).toBeTruthy();
  expect(table.queryByText(/untrusted-/)).toBeNull();
});

it("shows the resolved directory change and keeps the DN in details and SDDL out of the table", async () => {
  setLocale("ru");
  const dn = "CN=AdminSDHolder,CN=System,DC=example,DC=test";
  const directory = {
    ...attributeChange, event_db_id: 86, event_id: 5136, change_text: "Изменение атрибута каталога",
    actor: { domain: "EXAMPLE", name: "Administrator" },
    affected_account: { name: dn, display_name: "AdminSDHolder", distinguished_name: dn },
  };
  const items = [
    { ...directory, change: { kind: "directory_attribute", attribute: "nTSecurityDescriptor", attribute_key: "permissions",
      operation: "pair", observed_value: "D:(A;;GA;;;SY)", permissions: [{ account: "Test group", added: true, right: "GA" }] } },
    { ...directory, event_db_id: 87, change: { kind: "directory_attribute", attribute: "customAttribute", operation: "removed" } },
    { ...directory, event_db_id: 88, affected_account: { name: "CN=Test,DC=example,DC=test" },
      change: { kind: "directory_attribute", attribute: "servicePrincipalName", attribute_key: "service_principal_names", operation: "added" } },
  ];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => new Response(
    JSON.stringify(String(input).includes("/data?") ? {
      contract_id: "sli.report-result.v2", report_key: key, state: "ok", items, has_more: false, window: windowBounds,
    } : definition), { headers: { "Content-Type": "application/json" } },
  )));
  render(<QueryClientProvider client={new QueryClient()}><ReportRenderer reportKey={key}/></QueryClientProvider>);
  const table = within(await screen.findByRole("table", { name: "Изменения в домене" }));
  expect(table.getByText("Test group получил право «Полный доступ»")).toBeTruthy();
  expect(table.getByText("Имена служб (SPN)")).toBeTruthy();
  expect(table.getByText("Добавлено")).toBeTruthy();
  expect(table.getByText("customAttribute")).toBeTruthy();
  expect(table.getByText("Удалено")).toBeTruthy();
  expect(table.queryByText(/CN=|D:\(/)).toBeNull();
  fireEvent.click(table.getByText("Права доступа").closest("tr")!);
  expect(screen.getByText(dn)).toBeTruthy();
});

it("localizes audit deltas and directory attributes and opens the lockout's account events", async () => {
  setLocale("ru");
  const directory = {
    ...attributeChange, event_db_id: 41, event_id: 5136, change_text: "Изменение атрибута каталога",
    affected_account: {
      name: "CN={55555555-1111-4222-9000-555555555555},CN=Policies,DC=example,DC=test",
      display_name: "Password policy",
    },
    change: { kind: "directory_attribute", attribute: "versionNumber", attribute_key: "version_number", observed_before: "2", observed_value: "3" },
  };
  const hiddenDescription = {
    ...directory, event_db_id: 49,
    affected_account: { display_name: "Example object" },
    change: { kind: "directory_attribute", attribute_key: "description", observed_before: "Прежнее описание",
      observed_value: "58915618-ba2b-4984-b2cb-2f1bfceca52e" },
  };
  const audit = (id: number, value: string) => ({
    ...attributeChange, event_db_id: id, event_id: 4719, change_text: "Изменение политики аудита",
    change: { kind: "audit_policy_changed", observed_value: value },
  });
  const auditBatch = {
    ...audit(48, "%%8449"), audit_problem_batch: true,
    change: { kind: "audit_policy_changed", observed_values: ["%%8449", "%%8450"] },
  };
  const lockout = {
    ...attributeChange, event_db_id: 46, event_id: 4740, change_text: "Блокировка учётной записи",
    change: { kind: "locked" }, outcome_code: "unknown", caller_computer: { hostname: "client.example.test" },
    change_problem: { id: 1689, severity: "high" },
  };
  const enabled = {
    ...attributeChange, event_db_id: 47, event_id: 4722, change_text: "Включение учётной записи", change: { kind: "enabled" },
  };
  const items = [directory, hiddenDescription, audit(42, "%%8449"), audit(43, "%%8451"), audit(44, "%%8451, %%8449"),
    audit(45, "%%8448 %%8450"), auditBatch, lockout, enabled];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => new Response(
    JSON.stringify(String(input).includes("/data?") ? {
      contract_id: "sli.report-result.v2", report_key: key, state: "ok", items, has_more: false, window: windowBounds,
    } : definition), { headers: { "Content-Type": "application/json" } },
  )));
  render(<QueryClientProvider client={new QueryClient()}><ReportRenderer reportKey={key}/></QueryClientProvider>);
  const table = within(await screen.findByRole("table", { name: "Изменения в домене" }));
  expect(table.getByText("Password policy")).toBeTruthy();
  expect(table.getByText("Номер версии")).toBeTruthy();
  expect(table.getByText("2 → 3")).toBeTruthy();
  expect(table.getByText("Прежнее описание → —")).toBeTruthy();
  expect(table.queryByText(hiddenDescription.change.observed_value)).toBeNull();
  expect(table.getByText("Успех · Аудит отказа отключён")).toBeTruthy();
  expect(table.getByText("Успех и отказ")).toBeTruthy();
  expect(table.getByText("Нет аудита")).toBeTruthy();
  expect(table.queryByText(/%%|versionNumber|CN=/)).toBeNull();
  fireEvent.click(table.getByText("Заблокирована · client.example.test").closest("tr")!);
  const details = within(screen.getByRole("complementary", { name: "Блокировка учётной записи" }));
  expect(details.getByText("Заблокирована")).toBeTruthy();
  expect(details.getByText("client.example.test")).toBeTruthy();
  expect(details.getByRole("link", { name: /Проблема.*1689/ }).getAttribute("href")).toContain("id=1689");
  const timeline = new URL(details.getByRole("link", { name: "Открыть события учётной записи" }).getAttribute("href")!, window.location.origin);
  expect(timeline.pathname).toBe("/app/report/events.journal");
  expect(timeline.searchParams.get("q")).toBe("example.user");
  expect(timeline.searchParams.get("domain_id")).toBe("7");
  fireEvent.click(details.getByRole("button", { name: "Развернуть детали" }));
  const dialog = within(screen.getByRole("dialog", { name: "Блокировка учётной записи" }));
  fireEvent.click(dialog.getByRole("button", { name: "Закрыть" }));
  const currentTable = within(screen.getByRole("table", { name: "Изменения в домене" }));
  fireEvent.click(currentTable.getByText(/Включение учётной записи/).closest("tr")!);
  expect(within(await screen.findByRole("complementary", { name: "Включение учётной записи" }))
    .getByText("Проверьте, что включение учётной записи example.user было согласовано.")).toBeTruthy();
});

it("omits stray timezone badge, applies period presets immediately, and keeps Details unpressed without selection", async () => {
  const requests = openReport();
  await screen.findByRole("table", { name: "Domain changes" });
  expect(screen.queryByText(/^UTC[+-]\d/)).toBeNull();

  const detailsButton = screen.getByRole("button", { name: "Details" });
  expect(detailsButton.getAttribute("aria-pressed")).toBe("false");
  expect((detailsButton as HTMLButtonElement).disabled).toBe(true);

  const countBeforePreset = requests.length;
  fireEvent.click(screen.getByLabelText(/^Period ·/));
  fireEvent.click(screen.getByRole("radio", { name: "24 hours" }));
  await waitFor(() => expect(requests.length).toBeGreaterThan(countBeforePreset));

  const row = (await screen.findByText(/Password reset attempt/)).closest("tr")!;
  fireEvent.click(row);
  const activeDetailsButton = screen.getByRole("button", { name: "Details" });
  expect(activeDetailsButton.getAttribute("aria-pressed")).toBe("true");
  expect((activeDetailsButton as HTMLButtonElement).disabled).toBe(false);
  fireEvent.click(activeDetailsButton);
  const closedDetailsButton = screen.getByRole("button", { name: "Details" });
  expect(closedDetailsButton.getAttribute("aria-pressed")).toBe("false");
  expect(screen.queryByRole("complementary", { name: "Password reset attempt" })).toBeNull();
});

it("formats decimal userAccountControl transitions in words, hides no-op 512→512, and shows readable 5136 member names", async () => {
  setLocale("ru");
  const uacDisabled = {
    ...groupChange, event_db_id: 90, event_id: 5136, member: null, group: null,
    affected_account: { name: "example.user" }, change_text: "Изменение объекта каталога",
    change: {
      kind: "directory_attribute", attribute: "userAccountControl", attribute_key: "user_account_control",
      operation: "pair", observed_before: "512", observed_value: "514",
    },
  };
  const uacNoOp = {
    ...uacDisabled, event_db_id: 91,
    change: { ...uacDisabled.change, observed_before: "512", observed_value: "512" },
  };
  const member5136 = {
    ...groupChange, event_db_id: 92, event_id: 5136, member: null, group: { name: "Admins" },
    affected_account: { name: "Admins" }, change_text: "Изменение объекта каталога",
    change: {
      kind: "directory_attribute", attribute: "member", attribute_key: "members",
      operation: "added", observed_value: "CN=example.member,OU=Users,DC=example,DC=test",
    },
  };
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = new URL(String(input), window.location.origin);
    const body = url.pathname.endsWith("/data") ? {
      contract_id: "sli.report-result.v2", report_key: key, state: "ok",
      items: [uacDisabled, uacNoOp, member5136],
      change_counts: { all: 3, accounts: 2, groups: 1, passwords: 0, audit: 0 },
      has_more: false, next_cursor: null, filtered_count: 3, metrics: [], series: {},
      filter_options: definition.filter_options, coverage: {}, limitations: [], window: windowBounds,
    } : definition;
    return new Response(JSON.stringify(body), { headers: { "Content-Type": "application/json" } });
  }));
  render(<QueryClientProvider client={new QueryClient()}>
    <TimeZoneContext.Provider value={{ timeZone: "UTC", setTimeZone: () => undefined }}>
      <ReportRenderer reportKey={key}/>
    </TimeZoneContext.Provider>
  </QueryClientProvider>);
  const table = within(await screen.findByRole("table", { name: "Изменения в домене" }));
  expect(table.getByText("Отключена")).toBeTruthy();
  expect(table.queryByText(/512\s*→\s*514/)).toBeNull();
  expect(table.queryByText(/512\s*→\s*512/)).toBeNull();
  // Defect 5: no-op 512->512 row must not render at all (only uacDisabled + member5136).
  expect(table.getAllByRole("row")).toHaveLength(3); // 1 header + 2 data rows
  expect(table.getByText(/example\.member/)).toBeTruthy();
});

it("does not report a removed lone 5136 userAccountControl value as disabled and decodes password_never_expires", async () => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale("ru");
  const loneRemoved = {
    event_db_id: 9010, domain_id: 7, event_id: 5136, event_record_id: 9010,
    time_created_utc: "2026-11-21T02:00:00Z", event_family: "directory_change",
    change_text: "Изменение атрибута", outcome_code: "success",
    actor: { name: "adm.test" }, affected_account: { name: "svc.demo" },
    change: {
      kind: "directory_attribute", attribute: "userAccountControl", attribute_key: "user_account_control",
      operation: "removed", observed_value: "514",
    },
  };
  const neverExpires = {
    event_db_id: 9011, domain_id: 7, event_id: 5136, event_record_id: 9011,
    time_created_utc: "2026-11-21T02:01:00Z", event_family: "directory_change",
    change_text: "Изменение атрибута", outcome_code: "success",
    actor: { name: "adm.test" }, affected_account: { name: "svc.demo2" },
    change: {
      kind: "directory_attribute", attribute: "userAccountControl", attribute_key: "user_account_control",
      operation: "pair", observed_before: "514", observed_value: "66050",
    },
  };
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = new URL(String(input), window.location.origin);
    const body = url.pathname.endsWith("/data") ? {
      contract_id: "sli.report-result.v2", report_key: key, state: "ok",
      items: [loneRemoved, neverExpires],
      change_counts: { all: 2, accounts: 2, groups: 0, passwords: 0, audit: 0 },
      has_more: false, next_cursor: null, filtered_count: 2, metrics: [], series: {},
      filter_options: definition.filter_options, coverage: {}, limitations: [], window: windowBounds,
    } : definition;
    return new Response(JSON.stringify(body), { headers: { "Content-Type": "application/json" } });
  }));
  render(<QueryClientProvider client={new QueryClient()}>
    <TimeZoneContext.Provider value={{ timeZone: "UTC", setTimeZone: () => undefined }}>
      <ReportRenderer reportKey={key}/>
    </TimeZoneContext.Provider>
  </QueryClientProvider>);
  const table = within(await screen.findByRole("table", { name: "Изменения в домене" }));
  expect(table.queryByText("Отключена")).toBeNull();
  expect(table.getByText(/Пароль бессрочный/i)).toBeTruthy();
});
