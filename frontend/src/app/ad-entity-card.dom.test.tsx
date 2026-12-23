// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { afterEach, expect, it, vi } from "vitest";
import { api, type V4ObjectDetail, type EntityWorkspaceDetail } from "../api/client";
import type { ReportResultDto } from "../api/report-v2-types";
import { buildChartOption } from "../design-system/Chart";
import { localeRuntime, setLocale, t } from "../i18n";
import { TimeZoneContext } from "../shared/time-zone";
import { AdEntityCard } from "./ad-entity-card";
import * as reports from "../plugins/ad/EntityCardReports";

const from = "2026-11-20T00:00:00Z";
const to = "2026-11-28T00:00:00Z";
const zone = "Asia/Bangkok";
const eventTime = "2026-11-27T20:26:00Z";
const report = (items: Record<string, unknown>[], patch: Partial<ReportResultDto> = {}) => ({
  items, state: "ok", coverage: {}, ...patch,
} as ReportResultDto);
const workspace = (type: string) => ({
  entity: { id: 7, type, domain_id: 1, natural_key: "", display_name: "Example object" },
  context: { time_from_utc: from, time_to_utc_exclusive: to, timezone: zone },
} as EntityWorkspaceDetail);

afterEach(() => { cleanup(); vi.restoreAllMocks(); });

function mount(type: string, tab = "", flags: Partial<EntityWorkspaceDetail["entity"]> = {}, object?: V4ObjectDetail) {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  const selectTab = vi.fn();
  const data = workspace(type);
  Object.assign(data.entity, flags);
  const renderCard = (requestedTab: string) => <QueryClientProvider client={client}>
    <TimeZoneContext.Provider value={{ timeZone: zone, setTimeZone: () => undefined }}>
      <AdEntityCard data={data} object={object} fields={new Map()} requestedTab={requestedTab} selectTab={selectTab}
        location="/app/entities/7" returnTo="/app/objects" timeZone={zone}/>
    </TimeZoneContext.Provider>
  </QueryClientProvider>;
  const view = render(renderCard(tab));
  return { selectTab, open: (value: string) => view.rerender(renderCard(value)) };
}

const groupObject = (tab: string, items: Record<string, unknown>[] = []): V4ObjectDetail => ({
  api_version: "v4", state: "available", object: { object_type: "ad_group", object_id: "7" },
  tabs: [{ id: tab, label: tab, available: true }], directory_context: { items },
  identity_links: [], identity_contract: "", current_states: [], findings: [], events: [],
  events_state: "available", has_more_events: false, actions: [], provenance: [], limitations: [],
});

it("opens a group on Important with its open problem and keeps Members available", async () => {
  vi.spyOn(api, "reportV2Data").mockResolvedValue(report([
    { id: 12, title_text: "Open group problem", severity: "medium", last_seen_utc: eventTime },
  ]));
  const view = mount("ad_group", "", {}, groupObject("groups"));
  await screen.findByRole("link", { name: "Open group problem" });
  const important = screen.getByRole("tab", { name: t("entities.card.important") });
  expect(screen.getAllByRole("tab")[0]).toBe(important);
  expect(important.getAttribute("aria-selected")).toBe("true");
  expect(screen.getByRole("tab", { name: t("entities.card.members") })).toBeTruthy();
  for (const tab of ["important", "findings"]) {
    view.open("properties");
    view.open(tab);
    expect(screen.getByRole("tab", { name: t("entities.card.important") }).getAttribute("aria-selected")).toBe("true");
  }
});

it("opens a group without problems on Properties", async () => {
  vi.spyOn(api, "reportV2Data").mockResolvedValue(report([]));
  mount("ad_group", "", {}, groupObject("groups"));
  await waitFor(() => expect(screen.queryByRole("tab", { name: t("entities.card.important") })).toBeNull());
  expect(screen.getByRole("tab", { name: t("entities.card.properties") }).getAttribute("aria-selected")).toBe("true");
});

it("offers retry on Important when group problems fail to load", async () => {
  const data = vi.spyOn(api, "reportV2Data").mockImplementation(async (key) => {
    if (key === "security.problems") throw new Error("unavailable");
    return report([]);
  });
  mount("ad_group", "", {}, groupObject("groups"));
  await screen.findByText(t("entities.card.problemsError"));
  expect(screen.getByRole("tab", { name: t("entities.card.important") }).getAttribute("aria-selected")).toBe("true");
  data.mockResolvedValue(report([]));
  fireEvent.click(screen.getByRole("button", { name: "Повторить" }));
  await waitFor(() => expect(screen.queryByRole("tab", { name: t("entities.card.important") })).toBeNull());
});

it("loads members on demand, retries failures and appends the next page", async () => {
  const member = { entity_type: "ad_user", membership_type: "direct", last_observed_at_utc: eventTime };
  const members = vi.spyOn(api, "groupMembers").mockRejectedValueOnce(new Error("unavailable"))
    .mockResolvedValueOnce({ total: 2, items: [{ ...member, entity_id: 9, display_name: "Child" }], next_cursor: "12" })
    .mockResolvedValueOnce({ total: 2, items: [{ ...member, membership_type: undefined, display_name: "Second" }], next_cursor: null });
  const object = groupObject("privileges", [
    { context_kind: "relation", related_display_name: "Parent", relation_direction: "member_of" },
  ]);
  const view = mount("ad_group", "properties", {}, object);
  expect(members).not.toHaveBeenCalled();
  view.open("members");
  await screen.findByText("Не удалось загрузить участников группы.");
  fireEvent.click(screen.getByRole("button", { name: "Повторить" }));
  expect((await screen.findByRole("link", { name: "Child" })).getAttribute("href")).toContain("/app/entities/9?");
  expect(screen.queryByText("Parent")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Показать ещё" }));
  // A reader without the privilege field gets no membership type: a dash, not a guess.
  expect((await screen.findByText("Second")).closest("tr")?.textContent).toContain("—");
  expect(screen.queryByRole("link", { name: "Second" })).toBeNull();
  expect(screen.getByText("Child")).toBeTruthy();
  expect(members.mock.calls.at(-1)?.[1]).toBe("12");
});

it("shows the empty group only after a successful read", async () => {
  vi.spyOn(api, "groupMembers").mockResolvedValue({ total: 0, items: [], next_cursor: null });
  mount("group", "members", {}, groupObject("groups"));
  await screen.findByText("В группе нет участников.");
});

it("scopes the counts by object and opens the failed checks that were counted", async () => {
  const data = vi.spyOn(api, "reportV2Data").mockImplementation(async (key, params) => {
    if (key === "security.problems") return report(
      [{ id: 12, title_text: "Example open problem", severity: "medium", last_seen_utc: eventTime }],
      { coverage: { open_by_severity: { medium: 1 } } },
    );
    if (key === "security.events.chains") return report([], { filtered_count: 3 });
    if (params.get("tab") === "checks") return report([
      { key: "delegation", title: "Example failed check", severity: "high", last_seen_utc: eventTime },
    ]);
    return report([{ entity_id: 7, computer_type: "workstation" }]);
  });
  const view = mount("ad_computer");
  expect(screen.getByRole("tab", { name: t("entities.card.important") }).getAttribute("aria-selected")).toBe("true");
  const rows = within(await screen.findByRole("table", { name: t("entities.card.important") })).getAllByRole("row");
  expect(rows[1].textContent).toContain("Example failed check");
  expect(rows[2].textContent).toContain("Example open problem");
  const problemsLink = await screen.findByRole("link", { name: /1 →/ });
  const problemsParams = new URL(problemsLink.getAttribute("href")!, "http://localhost").searchParams;
  expect(problemsParams.get("entity_id")).toBe("7");
  expect(problemsParams.get("population")).toBe("open");
  const changesLink = await screen.findByRole("link", { name: /3 →/ });
  const changesParams = new URL(changesLink.getAttribute("href")!, "http://localhost").searchParams;
  for (const key of ["domain", "entity_id", "from", "to", "repeat_mode"])
    expect(changesParams.get(key)).toBe(data.mock.calls.find(([key]) => key === "security.events.chains")?.[1].get(key));
  const count = screen.getByRole("button", { name: t("entities.card.failedChecksCount", { count: "1" }) });
  fireEvent.click(count);
  expect(view.selectTab).toHaveBeenCalledWith("checks");
  view.open("checks");
  expect(screen.queryByText("Example open problem")).toBeNull();
  expect(screen.getByText("Example failed check")).toBeTruthy();
  expect(data.mock.calls.find(([, params]) => params.get("tab") === "checks")?.[1].get("entity_id")).toBe("7");
});

it.each([
  ["en", "from a logon event"],
  ["ru", "по событию входа"],
] as const)("labels the latest activity from a logon event in %s", async (locale, label) => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale(locale);
  vi.spyOn(api, "reportV2Data").mockResolvedValue(report([]));
  vi.spyOn(api, "reportV2Detail").mockResolvedValue(report([{
    activity_at: eventTime, activity_source: "windows_logon_event",
  }]));
  try {
    mount("ad_user", "properties");
    const activity = await screen.findByText(new RegExp(label));
    expect(activity.textContent).toContain(locale === "en" ? "3:26:00 AM" : "03:26:00");
  } finally {
    setLocale("ru");
  }
});

it("shows one latest activity with its source and formats repetitions in the app time zone", async () => {
  vi.spyOn(api, "reportV2Data").mockResolvedValue(report([]));
  const detail = vi.spyOn(api, "reportV2Detail").mockResolvedValue(report([{
    activity_at: eventTime, activity_source: "windows_event",
    timeline: [{ id: 12, event_id: 4624, at_utc: eventTime, first_seen_utc: "2026-11-27T18:00:00Z", event_count: 2 }],
  }]));
  const view = mount("ad_user", "properties");
  const activity = await screen.findByText(new RegExp(t("reports.ad.users.card.source_event")));
  expect(activity.textContent).toContain("03:26:00");
  expect(detail.mock.calls[0][2].get("tz")).toBe(zone);
  view.open("activity");
  const collapse = await screen.findByRole("checkbox", { name: t("reports.ad.users.card.collapse") });
  expect(detail.mock.calls.map(([, , params]) => params.get("include_activity"))).toEqual(["profile", "recent"]);
  expect(collapse.closest(".sli-ds-check")).toBeTruthy();
  expect(screen.getByRole("link", { name: /03:26/ })).toBeTruthy();
  expect(screen.queryByText(/обычно в день|typical per day/i)).toBeNull();
});

it.each(["rejected", "error"] as const)("retries %s Activity with the same account and time window", async (failure) => {
  vi.spyOn(api, "reportV2Data").mockResolvedValue(report([]));
  const detail = vi.spyOn(api, "reportV2Detail");
  if (failure === "rejected") detail.mockRejectedValueOnce(new Error("unavailable"));
  else detail.mockResolvedValueOnce(report([], { state: "error" }));
  detail.mockResolvedValueOnce(report([{ timeline: [{ id: 12, event_id: 4624, at_utc: eventTime, event_count: 1 }] }]));
  mount("ad_user", "activity");
  expect(screen.getByRole("status", { busy: true })).toBeTruthy();
  await screen.findByText(t("entities.card.activityError"));
  fireEvent.click(screen.getByRole("button", { name: "Повторить" }));
  await screen.findByRole("link", { name: /03:26/ });
  expect(screen.queryByText(t("entities.card.activityError"))).toBeNull();
  expect(detail).toHaveBeenCalledTimes(2);
  for (const [key, id, params] of detail.mock.calls) {
    expect([key, id]).toEqual(["ad.users.v2", "7"]);
    expect(Object.fromEntries(params)).toMatchObject({ domain: "1", period: "custom", from, to, tz: zone, include_activity: "recent" });
  }
});

it.each([
  [{ timeline: null }, "entities.card.periodEmpty"],
  [{}, "reports.ad.users.card.logons_not_collected"],
] as const)("distinguishes an empty Activity period from missing observations (%s)", async (row, message) => {
  vi.spyOn(api, "reportV2Data").mockResolvedValue(report([]));
  vi.spyOn(api, "reportV2Detail").mockResolvedValue(report([row]));
  mount("ad_user", "activity");
  await screen.findByText(t(message));
});

it("shows uncollected Activity when the account disappears before Retry", async () => {
  vi.spyOn(api, "reportV2Data").mockResolvedValue(report([]));
  vi.spyOn(api, "reportV2Detail").mockRejectedValueOnce(new Error("unavailable"))
    .mockResolvedValueOnce(report([], { state: "not_collected" }));
  mount("ad_user", "activity");
  fireEvent.click(await screen.findByRole("button", { name: "Повторить" }));
  await screen.findByText(t("reports.ad.users.card.logons_not_collected"));
  expect(screen.queryByText(t("entities.card.periodEmpty"))).toBeNull();
});

it("hides Activity and skips the detail request without Users access", () => {
  vi.spyOn(reports, "useEntityReportAccess").mockImplementation(key => key !== "ad.users.v2");
  vi.spyOn(api, "reportV2Data").mockResolvedValue(report([]));
  const detail = vi.spyOn(api, "reportV2Detail");
  mount("ad_user", "activity");
  expect(screen.queryByRole("tab", { name: t("reports.ad.users.card.activity") })).toBeNull();
  expect(detail).not.toHaveBeenCalled();
});

it("shows an integer per-day axis and a line legend for successful logons", () => {
  const unit = t("reports.ad.users.card.logons_per_day");
  const chart = buildChartOption({ kind: "timeseries", unit, series: [
    { style: "bar", name: "Failures", points: [{ x: "2026-11-28", y: 1 }] },
    { style: "line", name: "Successes", points: [{ x: "2026-11-28", y: 2 }] },
  ] }, { text: "#000", muted: "#555", grid: "#ccc", palette: [], accent: "#00f", surface: "#fff" });
  expect(chart.yAxis).toMatchObject({ name: unit, minInterval: 1 });
  expect(chart.legend).toMatchObject({ data: [
    { name: "Failures", icon: "roundRect" },
    { name: "Successes", icon: expect.stringMatching(/^path:\/\//) },
  ] });
});

it("loads user-specific unmet checks on Important and keeps privilege paths available on Groups", async () => {
  const data = vi.spyOn(api, "reportV2Data").mockImplementation(async (key, params) => {
    if (key === "ad.users.v2" && params.get("entity_id") === "7" && params.get("domain") === "1"
      && params.get("tab") === "checks" && params.get("account_rows") === "yes") {
      return report([{ entity_id: 7, review_reasons: [{ key: "locked_out", label: "Observed lockout", severity: "high" }] }]);
    }
    return report([]);
  });
  vi.spyOn(api, "reportV2Detail").mockResolvedValue(report([{
    sam: "synthetic-account",
    privilege_paths: [{ relation: "nested", groupId: "group:42", nodes: [
      { id: "user:7" }, { id: "group:33", name: "Tier1-Admins" }, { id: "group:42", name: "Server Operators" },
    ] }],
  }]));
  const view = mount("ad_user");
  expect(await screen.findByText(t("reports.ad.users.deviation.locked_out"))).toBeTruthy();
  expect(screen.queryByRole("alert")).toBeNull();
  expect(data.mock.calls.some(([key, params]) => key === "ad.users.v2" && params.get("entity_id") === "7")).toBe(true);
  view.open("groups");
  const privilege = screen.getByRole("link", { name: "Server Operators" });
  expect(privilege.getAttribute("href")).toContain("/app/entities/42");
});

it("keeps a host-local account separate from AD inventory and watch controls", async () => {
  const data = vi.spyOn(api, "reportV2Data").mockResolvedValue(report([]));
  const detail = vi.spyOn(api, "reportV2Detail");
  const watch = vi.spyOn(api, "watchEntries");
  mount("ad_user", "properties", { local_account: true, directory_account: false, display_name: "HOST\\Operator" });
  expect(await screen.findByText(t("entities.card.localAccount"))).toBeTruthy();
  expect(data.mock.calls.some(([key]) => key === "ad.users.v2" || key === "ad.computers.v6")).toBe(false);
  expect(detail).not.toHaveBeenCalled();
  expect(watch).not.toHaveBeenCalled();
});

it("gives an explicit empty result for a checked account with no open problems", async () => {
  vi.spyOn(api, "reportV2Data").mockResolvedValue(report([], { state: "empty", filtered_count: 0 }));
  vi.spyOn(api, "reportV2Detail").mockResolvedValue(report([{ entity_id: 7 }]));
  mount("ad_user");
  expect(await screen.findByText(t("entities.card.noAttention"))).toBeTruthy();
});

it("loads the user event page independently of the account detail and keeps the selected window", async () => {
  vi.spyOn(api, "reportV2Data").mockResolvedValue(report([]));
  vi.spyOn(api, "reportV2Detail").mockImplementation(() => new Promise(() => {}));
  const events = vi.spyOn(api, "entityWorkspace").mockResolvedValue({
    ...workspace("ad_user"), events_state: "available", events: [{ event_db_id: 12, event_id: 4624, time_utc: eventTime }],
  });
  const view = mount("ad_user");
  expect(events).not.toHaveBeenCalled();
  view.open("events");
  expect(await screen.findByRole("link", { name: t("reports.ad.users.event.success") })).toBeTruthy();
  await waitFor(() => expect(Object.fromEntries(events.mock.calls[0][1]!)).toMatchObject({
    view: "events", time_from: from, time_to: to, timezone: zone, limit: "50",
  }));
});

it("opens computer event history with a 50-row request and hides empty attention links", async () => {
  vi.spyOn(api, "reportV2Data").mockResolvedValue(report([], { state: "empty", filtered_count: 0 }));
  const events = vi.spyOn(api, "entityWorkspace").mockResolvedValue({
    ...workspace("ad_computer"), events_state: "available", events: [{ event_db_id: 12, event_id: 4624, time_utc: eventTime }],
  });
  const view = mount("ad_computer");
  await waitFor(() => expect(screen.queryByRole("tab", { name: t("entities.card.important") })).toBeNull());
  expect(screen.queryByText(t("entities.card.failedChecksCount", { count: "0" }))).toBeNull();
  expect(screen.queryByRole("link", { name: /0 →/ })).toBeNull();
  view.open("events");
  expect(await screen.findByRole("link", { name: t("reports.ad.users.event.success") })).toBeTruthy();
  expect(Object.fromEntries(events.mock.calls[0][1]!)).toMatchObject({ view: "events", limit: "50" });
});

it("keeps the DC heartbeat separate from the latest successful logon and shows open problems", async () => {
  const data = vi.spyOn(api, "reportV2Data").mockImplementation(async (key, params) => {
    if (key === "events.journal" && params.get("event_code") === "4624" && params.get("limit") === "1")
      return report([{ event_id: 4624, time_created_utc: eventTime }]);
    if (key === "security.problems" && !params.has("fold") && params.get("entity_id") === "7")
      return report([{ id: 15, title_text: "Open DC problem", severity: "high", last_seen_utc: eventTime }]);
    if (params.get("tab") !== "computers") return report([]);
    return report([{ entity_id: 7, domain_id: 1, computer_type: "domain_controller", dns_host_name: "dc.example.test",
      last_logon_source: "agent_heartbeat", last_logon_utc: to, sli_agent: { state: "installed", last_seen_utc: to } }]);
  });
  const view = mount("ad_computer");
  expect(await screen.findByRole("link", { name: "Open DC problem" })).toBeTruthy();
  view.open("properties");
  expect(await screen.findByText(t("reports.computers.agentOnline"))).toBeTruthy();
  const source = t("reports.computers.last_logon_source.windows_event");
  const logon = await screen.findByText((value) => value.includes(source));
  expect(logon.textContent).toContain("03:26");
  expect(logon.textContent).not.toContain("07:00");
  expect(data.mock.calls.filter(([key]) => key === "security.problems").every(([, params]) => !params.has("fold"))).toBe(true);
});

it("counts folded problem lines on the computer card and opens a folded line as its group", async () => {
  const data = vi.spyOn(api, "reportV2Data").mockImplementation(async (key, params) => {
    if (key === "security.problems") return report([
      { id: 31, title_text: "Folded problem", severity: "high", last_seen_utc: eventTime, occurrence_count: 4,
        problem_cohort: ["rule-object", "synthetic-rule", "object"] },
      { id: 32, title_text: "Single problem", severity: "medium", last_seen_utc: eventTime, occurrence_count: 1,
        problem_cohort: ["finding", 32] },
    ], { coverage: { open_by_severity: { high: 1, medium: 1 } } });
    return params.get("tab") === "computers" ? report([{ entity_id: 7, computer_type: "domain_controller" }]) : report([]);
  });
  mount("ad_computer");
  const folded = await screen.findByRole("link", { name: "Folded problem" });
  expect(folded.closest("td")?.textContent).toBe("Folded problem ×4");
  expect(screen.getByRole("link", { name: "Single problem" }).closest("td")?.textContent).toBe("Single problem");
  const list = new URL((await screen.findByRole("link", { name: /2 →/ })).getAttribute("href")!, "http://localhost").searchParams;
  const request = data.mock.calls.find(([key]) => key === "security.problems")![1];
  expect(request.has("fold")).toBe(false);
  for (const key of ["domain", "entity_id", "population", "queue_view"]) expect(list.get(key)).toBe(request.get(key));
  expect(list.has("fold")).toBe(false);
  const opened = new URL(folded.getAttribute("href")!, "http://localhost").searchParams;
  expect(opened.get("id")).toBe("31");
  expect(opened.get("group")).toBe("1");
});

it("shows observed computer DNS and LAPS expiry metadata in the full properties view", async () => {
  const data = vi.spyOn(api, "reportV2Data").mockImplementation(async (_key, params) => params.get("tab") === "computers"
    ? report([{ entity_id: 7, enabled: true, computer_type: "workstation", operating_system: "Windows 11 Pro",
      ou_path: "Workstations", distinguished_name: "CN=LAB-WS01,OU=Workstations,DC=example,DC=test",
      dns_ip: { state: "observed", addresses: ["192.0.2.20"], observed_at_utc: "2026-11-26T20:26:00Z" },
      laps: { state: "expired", expiration_utc: "2026-11-25T20:26:00Z", source_attribute: "msLAPS-PasswordExpirationTime",
        unused_fixture_field: "fixture-secret-value" },
    }]) : report([]));
  mount("ad_computer", "properties");
  expect(await screen.findByText("192.0.2.20")).toBeTruthy();
  expect(screen.getByText("CN=LAB-WS01,OU=Workstations,DC=example,DC=test")).toBeTruthy();
  expect(screen.getByText("msLAPS-PasswordExpirationTime")).toBeTruthy();
  expect(screen.getByText(new RegExp(t("reports.v2.ad.computers.v6.columns.laps_state.labels.expired")))).toBeTruthy();
  expect(screen.queryByText("fixture-secret-value")).toBeNull();
  expect(data.mock.calls.find(([, params]) => params.get("tab") === "computers")?.[1].get("entity_id")).toBe("7");
});
