/** @vitest-environment jsdom */
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import type { HomePeriod, HomeWeeklyReview, ProblemsTrendData } from "../api/home-period";
import { api } from "../api/client";
import type { ReportDefinitionDto, ReportResultDto } from "../api/report-v2-types";
import { OverlayProvider } from "../design-system";
import { buildChartOption, type ChartSpec } from "../design-system/Chart";
import { localeRuntime, setLocale, t } from "../i18n";
import { ProblemsQueue } from "./report-v2/ProblemsQueue";
import { ReportRenderer } from "./report-v2/ReportRenderer";
import { parseShellSearch, stringifyShellSearch } from "./navigation";
import reports from "../../../server-dotnet/src/Sli.Server/Reporting/V2/report-definitions.json";
import { SidebarCountsContext, type SidebarCounts } from "./sidebar-counts";
import { HomeWeeklyReview as WeeklyReview } from "./report-v2/HomeWeeklyReview";
import * as shell from "./App";
import { AccessRequestContext } from "./access-request-state";

vi.mock("../design-system/Chart", async (importOriginal) => ({
  ...await importOriginal<typeof import("../design-system/Chart")>(),
  Chart: ({ spec, onBucketClick }: { spec: ChartSpec; onBucketClick: (index: number) => void }) => {
    const option = buildChartOption(spec,
      { text: "#000", muted: "#555", grid: "#ccc", palette: ["#c01650"], accent: "#00f", surface: "#fff", bucketDimOpacity: 0.32 });
    const [series] = option.series as { data: ({ itemStyle?: { opacity?: number } } | null)[] }[];
    const bars = series.data;
    return bars.map((bar, index) => <button key={index} style={{ opacity: bar?.itemStyle?.opacity }}
      onClick={() => onBucketClick(index)}>{index === 0 ? "Chart bar" : "Second chart bar"}</button>);
  },
}));
const example = {
  domains: [{ id: 7, name: "example.test" }, { id: 8, name: "second.example.test" }],
  domain_id: 7, from: "2026-11-21T02:00:00Z", to: "2026-11-22T02:00:00Z", updated_at: "2026-11-22T02:00:05Z",
  active_operator_count: 2,
  since_previous_login: { from: "2026-11-19T02:00:00Z", to: "2026-11-22T02:00:05Z",
    new_count: 3, closed_count: 2, new_href: "/app/report/security.problems?domain=7&created_from=2026-11-19T02:00:00Z&created_to=2026-11-22T02:00:05Z",
    closed_href: "/app/report/security.problems?domain=7&queue_view=resolved&closed_from=2026-11-19T02:00:00Z&closed_to=2026-11-22T02:00:05Z" },
  problems: null,
  weak_spots: {
    failed: [],
    items: [
      { id: "ad:dns:1", name: "DC01.example.test", label: "DNS", expected: "Passed", actual: "Failed", at: "2026-11-22T02:00:00Z",
        report: "ad.infrastructure", href: "/app/report/ad.infrastructure?domain=7&qualification=failed&row_id=1%3Adns" },
      { id: "ad:dns:2", name: "DC02.example.test", label: "DNS", expected: "Passed", actual: "Failed", at: "2026-11-22T02:00:00Z",
        report: "ad.infrastructure", href: "/app/report/ad.infrastructure?domain=7&qualification=failed&row_id=2%3Adns" },
    ],
  },
  changes: {
    href: "/app/report/security.events.chains?domain=7",
    items: [{ at: "2026-11-22T01:25:00Z", name: "service-example", event_id: 4720, initiator: "admin-example", value: null, href: "/app/events/38" },
      { at: "2026-11-22T08:45:00Z", before_at: "2026-11-22T08:00:00Z", kind: "password", field: "password_min_length", name: "Password Policy", before: "14", after: "16" }],
  },
} satisfies HomePeriod;


it("shows the 5136 name supplied by the reader and keeps an unnamed change visible", async () => {
  vi.mocked(api.homePeriod).mockResolvedValue({ ...example, changes: { ...example.changes, items: [
    { at: "2026-11-22T01:25:00Z", initiator: null, value: null, event_id: 5136, name: "AdminSDHolder",
      attribute: "nTSecurityDescriptor", attribute_key: "permissions", operation: "pair",
      permissions: [{ account: "Test group", right: "GA", added: true }] },
    { at: "2026-11-22T01:25:00Z", initiator: null, value: null, event_id: 5136, name: null, href: "/app/events/39" },
  ] } });
  show();
  const table = (await screen.findByText("AdminSDHolder")).closest("table")!;
  expect(table.querySelectorAll("tbody tr")).toHaveLength(2);
  expect(table.textContent).toContain("Test group");
  expect(table.textContent).not.toContain("nTSecurityDescriptor");
  expect(table.textContent).not.toContain("null");
  expect(screen.queryByText(/^Examples from available/)).toBeNull();
});

const period = "?domain=7&period=custom&from=2026-11-21T02:00:00Z&to=2026-11-22T02:00:00Z";
const trend = {
  bucket: "hour", from: example.from, to: example.to,
  items: [{ at: example.from, critical: 1, high: 0, medium: 0, low: 0, kinds: { kind1: 1 },
    new_by_severity: { critical: 1, high: 0, medium: 0, low: 0 }, new_by_kind: { kind1: 1 } },
    { at: "2026-11-21T03:00:00Z", critical: 2, high: 0, medium: 0, low: 0, kinds: { kind1: 2 },
      new_by_severity: { critical: 1, high: 0, medium: 0, low: 0 }, new_by_kind: { kind1: 1 } }],
  kinds: [{ key: "kind1", label: "Security log cleared" }],
  open_by_severity: { critical: 1, high: 0, medium: 0, low: 0 },
} satisfies ProblemsTrendData;
const definition = {
  key: "security.problems", title: "Security problems", filter_options: { domain: [{ value: "7", label: "example.test" }] },
  params: ["queue_view", "activity_from", "activity_to", "created_from", "created_to", "closed_from", "closed_to", "page", "q"].map((key) => ({ key })),
} as unknown as ReportDefinitionDto;
const queue = {
  contract_id: "sli.report-result.v2", report_key: "security.problems", state: "ok",
  items: [{ id: 12, title_text: "Security log cleared", severity: "critical", status: "new" }],
  series: { queue_counts: { current: 1, open: 1, all: 1, active: 0, resolved: 0, deferred: 0 } }, filtered_count: 1,
} as unknown as ReportResultDto;

beforeEach(() => {
  localStorage.clear();
  window.history.replaceState(null, "", "/app/");
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale("en");
  vi.spyOn(shell, "useTimeZone").mockReturnValue({ timeZone: "UTC", setTimeZone: vi.fn() });
  vi.spyOn(shell, "useEffectiveAccess").mockReturnValue({
    subject: { type: "user", id: 17 }, capabilities: [], reports: [],
  } as unknown as ReturnType<typeof shell.useEffectiveAccess>);
  vi.spyOn(api, "homePeriod").mockResolvedValue({
    ...example, weak_spots: { ...example.weak_spots, href: "/app/report/ad.infrastructure",
      items: Array.from({ length: 9 }, (_, i) => ({ ...example.weak_spots.items[0], id: String(i), name: `Check ${i + 1}` })) },
    changes: { ...example.changes, items: Array.from({ length: 10 }, (_, i) => ({ ...example.changes.items[0], name: `Change ${i + 1}` })) },
  });
  vi.spyOn(api, "problemsTrend").mockResolvedValue(trend);
  vi.spyOn(api, "homeDomainScore").mockResolvedValue({ state: "denied" });
  vi.spyOn(api, "homeDomainScoreHistory").mockResolvedValue({ state: "denied" });
  vi.spyOn(api, "homeWeeklyReview").mockResolvedValue({ state: "denied" });
  vi.spyOn(api, "reportV2Data").mockResolvedValue(queue);
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

it("requests context once when the queue mounts before shell access resolves", async () => {
  const access = shell.useEffectiveAccess();
  const client = new QueryClient();
  const page = (isFetching: boolean) => <QueryClientProvider client={client}><OverlayProvider>
    <AccessRequestContext.Provider value={{ isFetching, error: null, retry: vi.fn() }}>
      <ProblemsQueue definition={definition} initialSearch={period} startScreen/>
    </AccessRequestContext.Provider>
  </OverlayProvider></QueryClientProvider>;
  vi.mocked(shell.useEffectiveAccess).mockReturnValue(undefined);
  const view = render(page(true));
  await waitFor(() => expect(api.reportV2Data).toHaveBeenCalled());
  vi.mocked(shell.useEffectiveAccess).mockReturnValue(access);
  view.rerender(page(false));
  await screen.findByText("Change 1");
  expect(api.homePeriod).toHaveBeenCalledTimes(1);
  expect(vi.mocked(api.homePeriod).mock.calls[0][0].get("section")).toBe("context");
});

function show(search = period, onCounts: (value: SidebarCounts) => void = () => {}, report = definition) {
  window.history.replaceState(null, "", "/app/" + search);
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  return render(<QueryClientProvider client={client}><OverlayProvider>
    <SidebarCountsContext.Provider value={onCounts}>
      <ProblemsQueue definition={report} initialSearch={search} startScreen/>
    </SidebarCountsContext.Provider>
  </OverlayProvider></QueryClientProvider>);
}

it("opens all service events from the home preview in the finding's own journal window", async () => {
  const problem = { ...queue.items[0], rule_code: "semantic.qw.agent-tamper", title_text: "Agent stopped" };
  const events = Array.from({ length: 5 }, (_, i) => ({
    id: 100 + i, event_db_id: 100 + i, event_id: 7036, channel: "System", title_text: "Service stopped",
    time_created_utc: `2026-11-19T02:00:0${i}Z`,
  }));
  vi.mocked(api.reportV2Data).mockResolvedValue({ ...queue, items: [problem] });
  vi.spyOn(api, "reportV2Detail").mockResolvedValue({ ...queue, items: events, filtered_count: events.length });
  const home = show(period, undefined, { ...definition,
    detail: { title: "Evidence", kind: "sub", key: "id", columns: [], row_links: [] } });
  fireEvent.click(await screen.findByRole("link", { name: problem.title_text }));
  const drawer = within(await screen.findByRole("dialog"));
  const link = await drawer.findByRole<HTMLAnchorElement>("link", { name: t("problems.drawer.journal") });
  const url = new URL(link.href);
  expect(url.pathname).toBe("/app/report/events.journal");
  home.unmount();

  window.history.replaceState(null, "", url);
  const reportKey = "events.journal";
  vi.spyOn(api, "reportV2Definition").mockResolvedValue({
    ...reports.find((item) => item.key === reportKey), filter_options: {},
  } as ReportDefinitionDto);
  vi.spyOn(api, "tableView").mockResolvedValue({ item: {} });
  const reads = vi.mocked(api.reportV2Data).mockClear().mockImplementation(async (_, params) => {
    const items = params.get("view") === "all" ? events : [];
    return { ...queue, report_key: reportKey, items, filtered_count: items.length, window: {},
      journal_counts: { all: events.length, failures: 0 } };
  });
  render(<QueryClientProvider client={new QueryClient()}>
    <ReportRenderer reportKey={reportKey} initialSearch={stringifyShellSearch(parseShellSearch(url.search))}/>
  </QueryClientProvider>);
  await waitFor(() => expect(reads).toHaveBeenCalled());
  expect(Object.fromEntries(reads.mock.calls[0][1])).toMatchObject({
    finding: "12", domain: "7", view: "all", hide_open_problem_evidence: "off", journal_part: "rows",
  });
  expect((await screen.findByRole("tab", { name: "All 5" })).getAttribute("aria-selected")).toBe("true");
  expect(screen.getAllByRole("link", { name: "7036" })).toHaveLength(5);
  expect(new URLSearchParams(window.location.search).has("period")).toBe(false);
});

it("keeps the home journal link hidden when evidence is unavailable", async () => {
  const detail = vi.spyOn(api, "reportV2Detail");
  show();
  fireEvent.click(await screen.findByRole("link", { name: "Security log cleared" }));
  const drawer = within(await screen.findByRole("dialog"));
  expect(drawer.queryByRole("link", { name: t("problems.drawer.journal") })).toBeNull();
  expect(detail).not.toHaveBeenCalled();
});

it("loads the sole domain's score after the queue and history only on disclosure", async () => {
  let finish!: (value: ReportResultDto) => void;
  vi.mocked(api.reportV2Data).mockImplementation(() => new Promise(resolve => { finish = resolve; }));
  vi.mocked(api.homeDomainScore).mockResolvedValue({ state: "available", domain_id: 7, domain_name: "example.test",
    score: 88, checked_count: 8, expected_count: 8, observed_at: example.to, controller_count: 1,
    ldap_controller: "dc.example.test", sources: [], checks: [{ key: "domain.ldap_channel_binding", state: "failed" }] });
  vi.mocked(api.homeDomainScoreHistory).mockResolvedValue({ state: "available", domain_id: 7, points: [] });
  show("?scope=all");
  await waitFor(() => expect(api.reportV2Data).toHaveBeenCalled());
  expect(api.homeDomainScore).not.toHaveBeenCalled();
  finish(queue);
  expect(await screen.findByText("88 / 100")).toBeTruthy();
  expect(api.homeDomainScore).toHaveBeenCalledWith("", expect.any(AbortSignal));
  expect(api.homeDomainScoreHistory).not.toHaveBeenCalled();
  expect(api.homeWeeklyReview).not.toHaveBeenCalled();
  const disclosure = screen.getByText(t("home.score.title")).closest("details")!;
  disclosure.open = true;
  fireEvent(disclosure, new Event("toggle"));
  expect(await screen.findByText(t("home.score.noHistory"))).toBeTruthy();
  expect(api.homeDomainScoreHistory).toHaveBeenCalledWith(7, expect.any(AbortSignal));
  expect(screen.getByText(t("home.score.ldap", { controller: "dc.example.test" }))).toBeTruthy();
});

it.each([
  ["ldap_channel_binding_absent", "absent"],
  ["ldap_channel_binding_unreadable", "unreadable"],
  ["ldap_channel_binding_invalid_type", "invalidType"],
  ["ldap_channel_binding_out_of_range", "outOfRange"],
  ["not_received", "notReceived"],
] as const)("explains %s only in the unknown channel binding check", async (reason, phrase) => {
  const binding = { key: "domain.ldap_channel_binding", state: "unknown", reason } as const;
  vi.mocked(api.homeDomainScore).mockResolvedValue({ state: "incomplete", domain_id: 7, domain_name: "example.test",
    score: null, checked_count: 7, expected_count: 8, observed_at: example.to, controller_count: 1,
    ldap_controller: "dc.example.test", sources: [{ section: "domain_posture", state: "incomplete" }],
    checks: [{ key: "domain.ldap_signing", state: "failed" }, binding] });
  vi.mocked(api.homeDomainScoreHistory).mockResolvedValue({ state: "available", domain_id: 7, points: [] });
  show("?scope=all");
  const disclosure = (await screen.findByText(t("home.score.coverage", { checked: 7, total: 8 }))).closest("details")!;
  const message = t(`home.score.binding.${phrase}`);
  expect(within(disclosure).queryByText(message)).toBeNull();
  disclosure.open = true;
  fireEvent(disclosure, new Event("toggle"));
  const result = await within(disclosure).findByText(message);
  expect(result.closest("li")?.textContent).toContain(t("reports.v2.ad.infrastructure.controls.domain.ldap_channel_binding.label"));
  expect(within(disclosure).getByText(t("home.score.check.failed"))).toBeTruthy();
});

const weekly = {
  state: "available", domain_id: 7, domain_name: "example.test", time_zone: "UTC",
  period: { from_utc: "2026-11-14T00:00:00Z", to_utc: "2026-11-21T00:00:00Z" }, generated_at: example.updated_at, can_print: true,
  score: { state: "partial", expected_count: 8, first: { at: "2026-11-14T01:00:00Z", score: 88 },
    last: { at: "2026-11-20T01:00:00Z", score: 100 }, delta: null, changes: [], issues: ["observation_gap"] },
  decisions: { state: "available", marked_fixed: 3, expected: 1, false_positive: 2 },
  risks: { state: "partial", observed_at: example.updated_at, items: [] },
} satisfies HomeWeeklyReview;

it("loads the weekly review on request and prints only the independently authorized payload", async () => {
  vi.mocked(api.homeWeeklyReview).mockImplementation(async (_domain, _zone, _signal, print) => print
    ? { ...weekly, decisions: { state: "denied" }, risks: { state: "denied" } } : weekly);
  let printed = "";
  const print = vi.spyOn(window, "print").mockImplementation(() => {
    printed = document.querySelector("body > .sli-weekly-review__print")?.textContent ?? "";
  });
  show();
  const button = await screen.findByRole("button", { name: t("home.weekly.title") });
  expect(api.homeWeeklyReview).not.toHaveBeenCalled();
  fireEvent.click(button);
  const dialog = await screen.findByRole("dialog", { name: t("home.weekly.title") });
  expect(await within(dialog).findByText("3 marked as fixed")).toBeTruthy();
  expect(within(dialog).getByText(t("home.weekly.score.partial"))).toBeTruthy();
  expect(within(dialog).getByText(t("home.weekly.riskPartial"))).toBeTruthy();
  expect(within(dialog).queryByText(t("home.weekly.noRisks"))).toBeNull();
  expect(document.querySelector(".sli-weekly-review__print")).toBeNull();
  fireEvent.click(within(dialog).getByRole("button", { name: t("home.weekly.print") }));
  await waitFor(() => expect(print).toHaveBeenCalledOnce());
  expect(printed).toContain("First observation 88 / 100");
  expect(printed).not.toContain("3 marked as fixed");
  expect(api.homeWeeklyReview).toHaveBeenNthCalledWith(2, "7", "UTC", expect.any(AbortSignal), true);
  await waitFor(() => expect(document.querySelector(".sli-weekly-review__print")).toBeNull());
});

it("clears the weekly report on access or domain change and honors a newly denied print", async () => {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const page = (domain: string) => <QueryClientProvider client={client}><WeeklyReview domain={domain} zone="UTC"/></QueryClientProvider>;
  vi.mocked(api.homeWeeklyReview).mockResolvedValueOnce(weekly).mockResolvedValue({ state: "denied" });
  const print = vi.spyOn(window, "print").mockImplementation(() => undefined);
  const view = render(page("7"));
  fireEvent.click(screen.getByRole("button", { name: t("home.weekly.title") }));
  expect(await screen.findByText("3 marked as fixed")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: t("home.weekly.print") }));
  expect(await screen.findByText(t("home.weekly.printUnavailable"))).toBeTruthy();
  expect(print).not.toHaveBeenCalled();

  vi.mocked(shell.useEffectiveAccess).mockReturnValue({ reports: [], subject: { id: 18 } } as unknown as ReturnType<typeof shell.useEffectiveAccess>);
  view.rerender(page("7"));
  await waitFor(() => expect(screen.queryByText("3 marked as fixed")).toBeNull());
  expect(screen.queryByRole("button", { name: t("home.weekly.print") })).toBeNull();
  view.rerender(page("8"));
  await waitFor(() => expect(api.homeWeeklyReview).toHaveBeenLastCalledWith("8", "UTC", expect.any(AbortSignal)));
  expect(screen.queryByText("example.test")).toBeNull();
});

it("filters the queue from the bar and removes the filter with the chip", async () => {
  show(period + "&rule_code=semantic.qw.file-ransom&file_check=write", undefined, {
    ...definition, params: [...definition.params, { key: "rule_code", kind: "text", label: "Rule" }, { key: "file_check", kind: "text", label: "File check" }],
  });
  const bar = await screen.findByRole("button", { name: "Chart bar" });
  const other = screen.getByRole("button", { name: "Second chart bar" });
  const fullOpacity = other.style.opacity;
  fireEvent.click(bar);
  const chip = await screen.findByRole("button", { name: /×/ });
  expect(other.style.opacity).not.toBe(fullOpacity);
  expect(Number(other.style.opacity)).toBeLessThan(1);
  expect(bar.style.opacity).toBe(fullOpacity);
  const search = new URLSearchParams(window.location.search);
  expect(search.has("rule_code")).toBe(false);
  expect(search.has("file_check")).toBe(false);
  expect(search.get("activity_from")).toBe(trend.from);
  expect(search.get("activity_to")).toBe(trend.items[1].at);
  await waitFor(() => expect(vi.mocked(api.reportV2Data).mock.calls.at(-1)?.[1].get("activity_from")).toBe(trend.from));
  fireEvent.click(chip);
  expect(new URLSearchParams(window.location.search).has("activity_from")).toBe(false);
  expect(other.style.opacity).toBe(fullOpacity);
  fireEvent.click(bar);
  expect(other.style.opacity).not.toBe(fullOpacity);
  fireEvent.click(bar);
  expect(other.style.opacity).toBe(fullOpacity);
});

it("keeps both context links free of adjacent dash text", async () => {
  show();
  for (const [linkLabel, title] of [[t("home.adState"), t("home.weakSpots")], [t("home.domainChanges"), t("home.changes")]]) {
    const link = await screen.findByRole("link", { name: linkLabel });
    const heading = link.closest(".sli-ds-panel__head")!;
    expect(within(heading as HTMLElement).getByRole("heading", { name: title })).toBeTruthy();
    expect(heading.textContent).not.toContain("—");
  }
});

it("localizes known diagnostic results and preserves other observations", async () => {
  setLocale("ru");
  vi.mocked(api.homePeriod).mockResolvedValue({
    ...example,
    weak_spots: { failed: [], items: ["failed", "passed", "1722"].map((actual, i) => ({
      ...example.weak_spots.items[0], id: String(i), name: `Check ${i + 1}`, actual,
    })) },
  });
  show();
  const table = within(await screen.findByRole("table", { name: t("home.weakSpots") }));
  for (const [name, observation] of [["Check 1", /Сбой/], ["Check 2", /Пройдено/], ["Check 3", /1722/]] as const) {
    const row = within(table.getByRole("row", { name: new RegExp(name) }));
    expect(row.getByRole("cell", { name: observation })).toBeTruthy();
  }
});

it("filters the open queue from a severity counter", async () => {
  show();
  fireEvent.click(await screen.findByRole("button", { name: "Chart bar" }));
  fireEvent.click(await screen.findByRole("button", { name: /Critical 1/ }));
  await waitFor(() => expect(vi.mocked(api.reportV2Data).mock.calls.at(-1)?.[1].get("severity")).toBe("critical"));
  expect(new URLSearchParams(window.location.search).get("queue_view")).toBe("open");
  expect(new URLSearchParams(window.location.search).has("activity_from")).toBe(false);
});

it("adapts Home to its report width and keeps explicit analytics and column choices", async () => {
  let resize: (width: number) => void;
  vi.stubGlobal("ResizeObserver", class {
    constructor(private notify: ResizeObserverCallback) {}
    observe(target: Element) {
      if (target.matches(".sli-ds-report")) resize = width => act(() => {
        this.notify([{ target, contentRect: { width } } as ResizeObserverEntry], this);
      });
    }
    disconnect() {}
    unobserve() {}
  });
  vi.mocked(api.reportV2Data).mockResolvedValue({ ...queue, items: [{
    ...queue.items[0], queue_attack: { addresses: ["192.0.2.1", "192.0.2.2"] },
  }] });
  show();
  await screen.findByRole("button", { name: "Chart bar" });
  const table = document.querySelector<HTMLTableElement>("[data-home-list] table")!;
  const headers = ["category", "accounts", "status"] as const;
  const word = t("problems.queue.critical");
  resize!(959);
  for (const key of headers) expect(within(table).queryByText(t(`problems.queue.${key}`))).toBeNull();
  expect(screen.queryByRole("button", { name: "Chart bar" })).toBeNull();
  expect(within(table).getByText("192.0.2.1").closest("td")?.textContent).toBe("192.0.2.1+1");
  expect(table.querySelector("td [title] .sli-ds-sr-only")?.parentElement?.title).toBe(word);
  expect(table.querySelector("td .sli-ds-sr-only")?.textContent).toBe(word);
  expect(table.querySelector("th .sli-ds-sr-only")?.textContent).toBe(t("problems.queue.severity"));
  resize!(960);
  for (const key of headers) expect(within(table).getByText(t(`problems.queue.${key}`))).toBeTruthy();
  expect(table.querySelector("[data-queue-problem]")?.textContent).not.toContain("192.0.2.1");
  expect(within(table).getByText(word).classList.contains("sli-ds-sr-only")).toBe(false);
  expect(screen.getByRole("button", { name: "Chart bar" })).toBeTruthy();
  resize!(745);
  fireEvent.click(screen.getByRole("button", { name: t("problems.queue.columns") }));
  fireEvent.click(screen.getByRole("checkbox", { name: t("problems.queue.optional.actor") }));
  fireEvent.click(screen.getByRole("button", { name: t("problems.trend.show") }));
  resize!(1000);
  resize!(745);
  expect(screen.getByRole("button", { name: "Chart bar" })).toBeTruthy();
  expect(within(table).getByText(t("problems.queue.accounts"))).toBeTruthy();
  expect(table.querySelector("[data-queue-problem]")?.textContent).not.toContain("192.0.2.1");
});

it("remembers hidden charts across visits for the signed-in user", async () => {
  const first = show();
  fireEvent.click(await screen.findByRole("button", { name: t("problems.trend.hide") }));
  expect(await screen.findByRole("button", { name: /Critical 1/ })).toBeTruthy();
  first.unmount();
  show();
  expect(await screen.findByRole("button", { name: t("problems.trend.show") })).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Chart bar" })).toBeNull();
  fireEvent.click(await screen.findByRole("button", { name: /Critical 1/ }));
  await waitFor(() => expect(vi.mocked(api.reportV2Data).mock.calls.at(-1)?.[1].get("severity")).toBe("critical"));
});

it("shows historical problems and context tables when the open tab is empty", async () => {
  vi.mocked(api.reportV2Data).mockResolvedValue({ ...queue, state: "empty", items: [], series: { queue_counts: { current: 0, open: 0 } }, filtered_count: 0 });
  vi.mocked(api.problemsTrend).mockResolvedValue({ ...trend, open_by_severity: { ...trend.open_by_severity, critical: 0 } });
  show();
  expect(await screen.findByText("No open problems")).toBeTruthy();
  expect(await screen.findByRole("button", { name: "Chart bar" })).toBeTruthy();
  expect(screen.queryByRole("table", { name: "Problems" })).toBeNull();
  for (const [label, firstRow] of [[t("home.weakSpots"), "Check 1"], [t("home.changes"), "Change 1"]]) {
    const table = await screen.findByRole("table", { name: label });
    expect(within(table).queryByText(label === t("home.weakSpots") ? /Check 6/ : /Change 7/)).toBeNull();
    expect(within(table).getByText(firstRow, { exact: false })).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: t("home.collapsePanel", { title: label }) }));
    expect(screen.queryByRole("table", { name: label })).toBeNull();
  }
  expect(screen.getByText("6 of 10 in this selection")).toBeTruthy();
  expect(screen.queryByRole("link", { name: /more (changes|deviations)/ })).toBeNull();
});

it("publishes the target report totals and explains the independent 5 of 17 preview", async () => {
  vi.mocked(api.reportV2Data).mockResolvedValue({ ...queue, series: { queue_counts: { current: 55, open: 50, active: 5 } } });
  vi.mocked(api.homePeriod).mockResolvedValue({
    ...example, sidebar_counts: { ad_failures: 4, domain_changes: 1 },
    weak_spots: { ...example.weak_spots, total: 17, items: Array.from({ length: 5 }, (_, i) => ({
      ...example.weak_spots.items[0], id: String(i), name: `Check ${i + 1}`,
      ...(i === 1 ? { report: "ad.users.v2" as const, href: "/app/report/ad.users.v2?domain=7&row_id=12" } : {}),
    })) },
    changes: { ...example.changes, total: 0 },
  });
  const published = vi.fn<(value: SidebarCounts) => void>();
  show(period + "&collapse=off", published);
  await waitFor(() => expect(published.mock.lastCall?.[0]).toMatchObject({
    counts: { problems: 55, "security-events": 1, "ad-report": 4 },
    problemSearch: { domain: 7, queue_view: "current", collapse: "off" },
    reportDomain: 7,
  }));
  expect(await screen.findByText("5 of 17 in this selection")).toBeTruthy();
  expect(screen.queryByText(/^Examples from available/)).toBeNull();
  expect(screen.getByRole("link", { name: "Users" }).getAttribute("href")).toBe("/app/report/ad.users.v2?domain=7");
  expect(screen.queryByRole("link", { name: "Computers" })).toBeNull();
  fireEvent.click(await screen.findByRole("button", { name: t("problems.trend.hide") }));
  expect(screen.queryByRole("button", { name: "Chart bar" })).toBeNull();
  expect(published.mock.lastCall?.[0].counts?.problems).toBe(55);
});

it.each([
  [period, undefined, 1, undefined, undefined],
  [period, { ad_failures: 0, domain_changes: null }, 1, undefined, 0],
  [period.replace("domain=7", "scope=all"), { ad_failures: 4, domain_changes: 1 }, 1, undefined, undefined],
  [period + "&q=synthetic", { ad_failures: 4, domain_changes: 1 }, undefined, 1, 4],
] as const)("suppresses unconfirmed or differently scoped counts for %s", async (search, sidebar_counts, problems, changes, ad) => {
  vi.mocked(api.homePeriod).mockResolvedValue({
    ...example, sidebar_counts, weak_spots: { ...example.weak_spots, total: 17 }, changes: { ...example.changes, total: 25 },
  });
  const published = vi.fn<(value: SidebarCounts) => void>();
  show(search, published);
  await waitFor(() => expect(published.mock.lastCall?.[0].counts).toEqual({
    problems, "security-events": changes, "ad-report": ad,
  }));
});

it.each([
  ["partial", 4, 4], ["stale", 4, 4], ["partial", 0, undefined], ["stale", null, undefined],
] as const)("publishes a %s AD count only for observed deviations (%s)", async (state, supplied, expected) => {
  vi.mocked(api.homePeriod).mockResolvedValue({ ...example,
    sidebar_counts: { ad_failures: supplied, ad_failures_state: state, domain_changes: 1 },
  });
  const published = vi.fn<(value: SidebarCounts) => void>();
  show(period, published);
  await waitFor(() => expect(published.mock.lastCall?.[0]).toMatchObject({
    adFailuresState: state, counts: { "ad-report": expected, "security-events": 1 },
  }));
});

it("keeps uncollected problems distinct from a known empty open queue", async () => {
  vi.mocked(api.reportV2Data).mockResolvedValue({ ...queue, state: "not_collected", items: [], filtered_count: null });
  show();
  expect(await screen.findByText(t("reports.states.not_collected.title"))).toBeTruthy();
  expect(screen.queryByText(t("problems.queue.noOpen"))).toBeNull();
  expect(screen.queryByRole("table", { name: "Problems" })).toBeNull();
});

it.each([
  ["available", "home.changes.empty", "0"],
  ["not_collected", "home.state.not_collected", "—"],
  ["unavailable", "home.changes.unavailable", "—"],
] as const)("keeps the changes table and explains an empty %s response", async (state, message, count) => {
  vi.mocked(api.homePeriod).mockResolvedValue({ ...example, changes: {
    items: [], state, total: state === "available" ? 0 : null, href: example.changes.href,
  } });
  show();
  const table = within(await screen.findByRole("table", { name: t("home.changes") }));
  expect(table.getAllByRole("columnheader")).toHaveLength(3);
  expect(await table.findByText(t(message))).toBeTruthy();
  expect(document.querySelector("[data-home-block=changes] [data-context-count]")?.textContent).toBe(count);
});

it("keeps the changes table visible while loading and offers a retry on failure", async () => {
  let finish!: (value: HomePeriod) => void;
  vi.mocked(api.homePeriod).mockReturnValueOnce(new Promise((resolve) => { finish = resolve; }));
  vi.mocked(api.homePeriod).mockResolvedValueOnce({ ...example, changes: { items: [], total: 0, href: example.changes.href } });
  show();
  const table = within(await screen.findByRole("table", { name: t("home.changes") }));
  expect(table.getByText(t("state.loading"))).toBeTruthy();
  finish({ ...example, changes: null });
  expect(await table.findByText(t("home.loadFailed.changes"))).toBeTruthy();
  fireEvent.click(table.getByRole("button", { name: t("state.retry") }));
  expect(await table.findByText(t("home.changes.empty"))).toBeTruthy();
});

it("counts since-login links within the same queue window and updates the previous period", async () => {
  vi.mocked(api.reportV2Data).mockImplementation(async (_, params) => ({
    ...queue, filtered_count: params.has("closed_from") ? 0 : 1,
  }));
  show();
  const link = await screen.findByRole("link", { name: /\+1 new/ });
  expect(new URL(link.getAttribute("href")!, "http://localhost").searchParams.get("created_from")).toBe(example.since_previous_login.from);
  expect(await screen.findByRole("link", { name: /0 closed/ })).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Previous period" }));
  await waitFor(() => expect(vi.mocked(api.problemsTrend).mock.calls.at(-1)?.[0].get("to")).toBe("2026-11-21T02:00:00.000Z"));
  await waitFor(() => expect(vi.mocked(api.reportV2Data).mock.calls.some(([, params]) =>
    params.get("queue_view") === "current" && params.get("time_to") === "2026-11-21T02:00:00.000Z")).toBe(true));
});

it("formats TimeSpan durations, zero policy thresholds, and numeric policy counts in home context tables", async () => {
  setLocale("ru");
  vi.mocked(api.homePeriod).mockResolvedValue({
    ...example,
    weak_spots: {
      failed: [],
      items: [
        { ...example.weak_spots.items[0], id: "ad.infrastructure:1:password.lockout_threshold", name: "example.test", label: "Порог блокировки", expected: "От 1 до 5 попыток", actual: "0" },
        { ...example.weak_spots.items[0], id: "ad.infrastructure:1:password.minimum_length", name: "example.test", label: "Минимальная длина пароля", expected: "≥ 14 символов", actual: "7" },
        { ...example.weak_spots.items[0], id: "ad.infrastructure:1:password.maximum_age", name: "example.test", label: "Максимальный возраст пароля", expected: "1–90 дней", actual: "42.00:00:00" },
      ],
    },
    changes: {
      href: "/app/report/security.events.chains?domain=7",
      items: [
        { at: "2026-11-22T08:45:00Z", kind: "password", field: "password_max_age", name: "Default Domain Policy", before: "42.00:00:00", after: "00:00:00" },
        { at: "2026-11-22T08:40:00Z", kind: "password", field: "lockout_threshold", name: "Default Domain Policy", before: "0", after: "5" },
      ],
    },
  });
  show();
  const weakSpots = within(await screen.findByRole("table", { name: t("home.weakSpots") }));
  expect(weakSpots.getByText(/Отключено/)).toBeTruthy();
  expect(weakSpots.getByText(/7 символов/)).toBeTruthy();
  expect(weakSpots.getByText(/42 дня/)).toBeTruthy();

  const changes = within(screen.getByRole("table", { name: t("home.changes") }));
  expect(changes.getByRole("cell", { name: /42 дня → Не истекает/ })).toBeTruthy();
  expect(changes.getByRole("cell", { name: /Отключено → 5 попыток/ })).toBeTruthy();
});

it("uses the same attack interval and sample in the row and preview", async () => {
  vi.mocked(api.reportV2Data).mockResolvedValue({ ...queue, items: [{
    ...queue.items[0], rule_code: "semantic.qw.password-spray", first_seen_utc: "2026-11-21T23:32:00Z",
    last_seen_utc: "2026-11-22T00:19:00Z", queue_attack: {
      first: "2026-11-20T18:00:00Z", last: "2026-11-22T00:19:00Z", accounts: ["operator.one"],
      account_count: 300, addresses: ["192.0.2.83"], event_count: 1200,
    }, queue_links: [{ label: "192.0.2.83", entity_type: "ip_address", entity_id: 503 }],
  }] });
  show();
  const title = await screen.findByRole("link", { name: "Password spray" });
  expect(title.closest("tr")?.textContent).toContain("lasting 30 h 19 min");
  fireEvent.click(title);
  const card = within(await screen.findByRole("dialog"));
  expect(card.getByText(/lasting 30 h 19 min/)).toBeTruthy();
  expect(card.getByText(/and 299 more/)).toBeTruthy();
  expect(card.getByRole("link", { name: "192.0.2.83" }).getAttribute("href")).toBe("/app/entities/503");
});

it("offers only the server-backed repeat switch on the start queue", async () => {
  show();
  const fold = await screen.findByRole("checkbox", { name: t("problems.queue.fold") });
  expect(screen.queryByRole("button", { name: t("problems.queue.groupUnit") })).toBeNull();
  fireEvent.click(fold);
  await waitFor(() => expect(vi.mocked(api.reportV2Data).mock.calls.at(-1)?.[1].get("fold")).toBe("false"));
  fireEvent.click(fold);
  await waitFor(() => expect(vi.mocked(api.reportV2Data).mock.calls.at(-1)?.[1].has("fold")).toBe(false));
});

it("clears Home selections on tab changes and starts work on the visible selection only", async () => {
  vi.mocked(shell.useEffectiveAccess).mockReturnValue({
    subject: { type: "user", id: 17 }, capabilities: ["investigations.manage"], reports: [],
  } as unknown as ReturnType<typeof shell.useEffectiveAccess>);
  const decide = vi.spyOn(api, "decideProblems").mockResolvedValue({ status: "ok", changed: 1 });
  const working = { id: 13, status: "active", title_text: "Changed permissions" };
  vi.mocked(api.reportV2Data).mockImplementation(async (_, params) => ({
    ...queue, items: params.get("queue_view") === "current" ? [...queue.items, working] : queue.items,
    series: { queue_counts: { current: 2, open: 1, active: 1 } },
  }));
  show();
  fireEvent.click(await screen.findByRole("checkbox", { name: "Select all on page" }));
  expect(screen.getByText("Selected:").textContent).toContain("2");
  fireEvent.click(screen.getByRole("button", { name: "Awaiting review 1" }));
  await waitFor(() => expect(vi.mocked(api.reportV2Data).mock.calls.filter(([, p]) => !p.has("created_from") && !p.has("closed_from")).at(-1)?.[1].get("queue_view")).toBe("open"));
  expect(screen.queryByText("Start work")).toBeNull();
  fireEvent.click(await screen.findByRole("checkbox", { name: "Select problem #12" }));
  fireEvent.click(screen.getByText("Start work"));
  fireEvent.click(await screen.findByRole("button", { name: "Save decision" }));
  await waitFor(() => expect(decide).toHaveBeenCalledWith({ ids: [12], state: "active" }));
});

it.each(["en", "ru"] as const)("localizes GPO changes on Home in %s", async locale => {
  setLocale(locale);
  vi.mocked(api.homePeriod).mockResolvedValue({ ...example, changes: { ...example.changes, items: [
    { at: "2026-11-22T01:25:00Z", name: "Example desktop", kind: "gpo", label: "Example option",
      operation: "attribute_changed", before: "Enabled", after: "Disabled" },
  ] } });
  show();
  const table = (await screen.findByText("Example desktop")).closest("table")!;
  expect(table.textContent).toContain(locale === "ru" ? "Включено → Отключено" : "Enabled → Disabled");
});

it.each(["en", "ru"] as const)("shows failed replication facts in the report zone on Home in %s", async locale => {
  setLocale(locale);
  vi.mocked(shell.useTimeZone).mockReturnValue({ timeZone: "Asia/Bangkok", setTimeZone: vi.fn() });
  const facts = locale === "ru"
    ? ["Нет с 21.12, 16:05", "Не выполнялась", "Контроллер не отвечает", "Нет партнёров"]
    : ["None since 21.12, 16:05", "Never succeeded", "Controller not responding", "No partners"];
  vi.mocked(api.homePeriod).mockResolvedValue({
    ...example,
    weak_spots: { failed: [], items: ["2026-12-21T09:05:00Z", "never", "offline", "empty"].map((actual, i) => ({
      ...example.weak_spots.items[0], id: `ad.infrastructure:${i}:replication.pair`, label: "Replication", actual,
    })) },
  });
  show();
  const table = await screen.findByRole("table", { name: t("home.weakSpots") });
  for (const fact of facts) expect(table.textContent).toContain(fact);
  expect(table.textContent).not.toMatch(/2026-12-21T|replication\.pair|\b(offline|empty|never)\b/);
});
