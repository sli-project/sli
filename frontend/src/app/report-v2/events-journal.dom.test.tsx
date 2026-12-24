// @vitest-environment jsdom
import { chooseOption } from "../../../tests/select-option";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import type { ReportDefinitionDto, ReportResultDto } from "../../api/report-v2-types";
import definitions from "../../../../server-dotnet/src/Sli.Server/Reporting/V2/report-definitions.json";
import { localeRuntime, setLocale, t } from "../../i18n";
import { ReportRenderer } from "./ReportRenderer";

vi.mock("../../design-system/Chart", async (importOriginal) => ({
  ...await importOriginal<typeof import("../../design-system/Chart")>(),
  Chart: ({ title }: { title: string }) => <div role="img" aria-label={title}/>,
}));

const definition = { ...definitions.find((item) => item.key === "events.journal"), filter_options: {} } as unknown as ReportDefinitionDto;
const windowBounds = { from_utc: "2026-11-22T00:00:00Z", to_utc_exclusive: "2026-11-22T02:00:00Z" };
const event = (id: number, title: string, fields = {}) => ({
  id, title_text: title, event_id: 4624, time_created_utc: "2026-11-22T01:30:05Z",
  target: "dc01.example.test", journal_account: "EXAMPLE\\synthetic.user", journal_computer: "dc01.example.test",
  journal_address: "192.0.2.10", journal_initiator: "EXAMPLE\\operator", logon_type: "3", journal_result: "success", ...fields,
});
const group = event(3, "Logon failed", {
  event_id: 4625, event_count: 18, journal_expandable: true, journal_result: "failure",
  first_seen_utc: "2026-11-22T01:15:00Z", last_seen_utc: "2026-11-22T01:20:00Z",
});
const exact = event(4, "Logon succeeded", { journal_finding_id: 42 });
const preceding = event(2, "Previous logon failure", { event_id: 4625, journal_result: "failure" });

beforeEach(() => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale("en");
  window.history.replaceState(null, "", "/app/report/events.journal?domain=7");
});
afterEach(() => { cleanup(); setLocale("ru"); vi.restoreAllMocks(); vi.unstubAllGlobals(); });

function journal({
  payloadFor, state = "ok", items = [exact, group], failure, pages = false, overview = false, serviceRows = false, recorders = 1, facetSummary,
}: { payloadFor?: (params: URLSearchParams, data: ReportResultDto) => Response | Promise<Response>; state?: ReportResultDto["state"]; items?: Record<string, unknown>[]; failure?: "definition" | "data"; pages?: boolean; overview?: boolean; serviceRows?: boolean; recorders?: number; facetSummary?: Promise<Response> } = {}) {
  const requests: URL[] = [];
  const data: ReportResultDto = {
    contract_id: "sli.report-result.v2", report_key: "events.journal", state, items,
    has_more: pages, next_cursor: pages ? "next" : null, filtered_count: pages ? 51 : items.length,
    journal_event_count: items.length ? 19 : 0,
    journal_counts: items.length ? { all: 19, authentication: 19, failures: 18, service: 0 }
      : { all: 0, authentication: 0, failures: 0, service: 0 },
    metrics: [], series: {}, filter_options: {}, coverage: { completeness: "not_proven" },
    state_details: { reason: "freshness_exceeded" }, limitations: [{ code: "synthetic", text: "Synthetic methodology" }],
    window: windowBounds,
  };
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = new URL(String(input), window.location.origin);
    if (url.pathname === "/api/v1/table-views/events.journal") return Response.json({ item: {} });
    requests.push(url);
    if (url.pathname.endsWith("/22/entities")) return Response.json({ items: [
      { id: 71, link_role: "target", natural_key: "sam:example:synthetic.user" },
      { id: 72, link_role: "source", natural_key: "workstation:ws01" },
      { id: 73, link_role: "source", natural_key: "ip:192.0.2.10" },
    ] });
    if (url.pathname.endsWith("/validation-evidence")) return Response.json({ state: "available",
      from_utc: windowBounds.from_utc, to_utc: windowBounds.to_utc_exclusive, as_of_utc: windowBounds.to_utc_exclusive,
      readable_recorders: recorders, counted_state: "restricted", buckets: [
        { at: windowBounds.from_utc, wrong_password: "9007199254740993", exact_unknown: "1", counted_unknown: null },
      ] });
    const params = url.searchParams;
    const isData = url.pathname.endsWith("/data");
    if (isData && payloadFor) return payloadFor(params, data);
    if (facetSummary && isData) {
      switch (params.get("journal_part")) {
        case "rows": return Response.json({ ...data, journal_summary_pending: true });
        case "summary": return facetSummary;
        case "overview": return Response.json({ ...data, ...await (await facetSummary).json(), items });
      }
    }
    const failed = failure === (isData ? "data" : "definition");
    if (url.pathname.endsWith("/export.csv")) return new Response("Event ID\r\n4625\r\n", {
      headers: { "Content-Type": "text/csv", "X-Sli-Export-Truncated": "true" },
    });
    const payload = url.pathname === "/api/v1/events/4" ? { item: { event_db_id: 4, event_record_id: 30, event_data: { AuthenticationPackageName: "Kerberos" } } }
      : !isData ? definition
      : params.has("before") ? { ...data, items: params.get("before") === "4" ? [preceding] : [] }
      : params.has("expand") ? { ...data, items: [
        event(6, "First source failure", { event_id: 4625, journal_result: "failure", journal_reported_account: "REPORTED\\synthetic.user" }),
        event(5, "Second source failure", { event_id: 4625, journal_result: "failure", journal_reported_account: "synthetic.user" }),
      ], next_cursor: null }
      : params.has("cursor") ? { ...data, items: [event(1, "Next page event")], has_more: false, next_cursor: null }
      : params.get("view") === "service" && !serviceRows ? { ...data, items: [], state: "empty" }
      : overview ? { ...data, journal_change_count: 2,
        histogram: { interval: "hour", buckets: [{ at: windowBounds.from_utc, success: 1, failure: 5000 }] },
        items: [...items, { ...group, id: null, summary_key: "problem-42", event_count: 5000,
          journal_problem: { id: 42, title: "Password spray", severity: "high", address_count: 40,
            attempts: params.get("show_problem_attempts") === "on" ? [preceding, exact] : undefined } }],
      }
        : data;
    return new Response(JSON.stringify(failed ? { error: "synthetic_failure" } : payload), {
      status: failed ? 500 : 200, headers: { "Content-Type": "application/json" },
    });
  }));
  render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
    <ReportRenderer reportKey="events.journal"/>
  </QueryClientProvider>);
  return requests;
}

const validationRows = [1, 2].map((id) => event(id, "Credential validation", { event_id: 4776, event_count: 7200 }));
const validationSummary = {
  contract_id: "sli.report-result.v2", report_key: "events.journal", state: "ok", items: [],
  metrics: [], series: {}, filter_options: {}, coverage: {}, limitations: [], has_more: false,
  journal_facets: { event_codes: { "4776": 167930 }, computers: { "dc01.example.test": 167930 } },
};

it("places the journal table before analytics without page-only facets", async () => {
  journal({ overview: true, items: validationRows, facetSummary: Promise.resolve(Response.json(validationSummary)) });
  const table = await screen.findByRole("table");
  expect(screen.queryByRole("region", { name: "Journal facets" })).toBeNull();
  const diagnostics = await screen.findByText(t("journal.validation.title"));
  expect(table.compareDocumentPosition(diagnostics) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  expect(table.textContent).toMatch(/22\.11 \d{2}:30:05/);
});

it("filters the full journal by failure reason", async () => {
  window.history.replaceState(null, "", "/app/report/events.journal?domain=7&failure_reason=wrong_password");
  const requests = journal({ items: [event(22, "Failure example", {
    event_id: 4625, journal_workstation: "ws01", journal_result: "failure", journal_status: "0xc000006d", journal_substatus: "0xC000006A",
  })] });
  expect(within(await screen.findByRole("table")).getByText("Wrong password")).toBeTruthy();
  expect(requests.some((url) => url.searchParams.get("failure_reason") === "wrong_password")).toBe(true);
  fireEvent.click(screen.getByText("Failure example"));
  const drawer = within(await screen.findByRole("dialog"));
  expect((await drawer.findByRole("link", { name: "ws01" })).getAttribute("href")).toBe("/app/entities/72");
  expect(drawer.getByRole("link", { name: "EXAMPLE\\synthetic.user" }).getAttribute("href")).toBe("/app/entities/71");
});

it("loads 4776 diagnostics only when requested and withholds restricted counts", async () => {
  const requests = journal();
  const title = await screen.findByText(t("journal.validation.title"));
  expect(requests.some(url => url.pathname.endsWith("/validation-evidence"))).toBe(false);
  const disclosure = title.closest("details")!;
  disclosure.open = true;
  fireEvent(disclosure, new Event("toggle"));
  expect(await screen.findByText(t("journal.validation.counted.restricted"))).toBeTruthy();
  expect(title.closest("details")?.textContent).not.toMatch(/4776 has no client IP|В 4776 нет IP клиента/i);
  const request = requests.find(url => url.pathname.endsWith("/validation-evidence"))!;
  expect([...request.searchParams.keys()]).toEqual(["domain", "period", "from", "to"]);
  expect(request.searchParams.get("domain")).toBe("7");
  expect(request.searchParams.get("from")).toBe(windowBounds.from_utc);
  const row = screen.getByRole("cell", { name: "9,007,199,254,740,993" }).closest("tr")!;
  expect(row.firstElementChild?.textContent).toBe("Nov 22, 2026, 12:00 AM");
  expect(row.lastElementChild?.textContent).toBe("—");
});

it.each([
  ["ru", 0, "В SLI вам недоступны события Security ни с одного зарегистрированного контроллера домена."],
  ["ru", 1, "1 зарегистрированного контроллера домена"],
  ["ru", 2, "2 зарегистрированных контроллеров домена"],
  ["ru", 5, "5 зарегистрированных контроллеров домена"],
  ["ru", 11, "11 зарегистрированных контроллеров домена"],
  ["ru", 21, "21 зарегистрированного контроллера домена"],
  ["ru", 111, "111 зарегистрированных контроллеров домена"],
  ["en", 0, "In SLI, you do not have access to Security events from any registered domain controller."],
  ["en", 1, "1 registered domain controller"],
  ["en", 21, "21 registered domain controllers"],
] as const)("describes Security access in %s for %i recorders", async (locale, recorders, phrase) => {
  setLocale(locale);
  journal({ recorders });
  const details = (await screen.findByText(t("journal.validation.title"))).closest("details")!;
  details.open = true;
  fireEvent(details, new Event("toggle"));
  const access = locale === "ru" ? "В SLI вам доступны события Security с" : "In SLI, you can view Security events from";
  expect(await screen.findByText(recorders === 0 ? phrase : `${access} ${phrase}. ${t("journal.validation.coverage")}`)).toBeTruthy();
});

it("links a collapsed problem and domain changes, and expands only the attempts preview", async () => {
  const requests = journal({ overview: true, items: [] });
  const problem = await screen.findByRole("link", { name: "Problem #42 →" });
  expect(requests.find((request) => request.pathname.endsWith("/data"))?.searchParams.get("journal_part")).toBe("overview");
  expect(problem.getAttribute("href")).toBe("/app/report/security.problems?id=42");
  expect(screen.getByText(/Password spray.*5,000 attempts, 40 addresses/)).toBeTruthy();
  expect(screen.getByText("Source events for domain changes in this period · 2").closest("a")).toBeNull();
  const changes = new URL(screen.getByRole<HTMLAnchorElement>("link", { name: "Open the domain changes report →" }).href);
  expect(changes.pathname).toBe("/app/report/security.events.chains");
  expect(Object.fromEntries(changes.searchParams)).toEqual({
    domain: "7", period: "custom", from: windowBounds.from_utc, to: windowBounds.to_utc_exclusive,
  });
  expect(screen.getByRole("img", { name: /Events by hour/ })).toBeTruthy();
  expect(screen.queryByText("Previous logon failure")).toBeNull();
  fireEvent.click(screen.getByRole("checkbox", { name: "Show problem attempts" }));
  await screen.findByText("Previous logon failure");
  expect(screen.getByRole("link", { name: "and 4,998 more →" }).getAttribute("href")).toContain("finding=42");
  fireEvent.click(screen.getByRole("tab", { name: "Service events 0" }));
  await screen.findByText("No events in this period");
  expect(screen.queryByRole("img", { name: /Events by hour/ })).toBeNull();
});

it("shows the overview page before its chart and requests totals for the same window", async () => {
  const requests: URLSearchParams[] = [];
  let resolveSummary!: (response: Response) => void;
  const summary = new Promise<Response>((resolve) => { resolveSummary = resolve; });
  const bounds = { ...windowBounds, from_utc: "2026-10-23T02:00:00Z" };
  const response = { contract_id: "sli.report-result.v2", report_key: "events.journal", window: bounds,
    next_cursor: null, has_more: false, metrics: [], series: {}, filter_options: {}, coverage: {}, limitations: [] };
  window.history.replaceState(null, "", "/app/report/events.journal?period=30d&domain=7");
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = new URL(String(input), window.location.origin);
    if (!url.pathname.endsWith("/data")) return Response.json(definition);
    requests.push(url.searchParams);
    return url.searchParams.get("journal_part") === "overview"
      ? Response.json({ ...response, state: "ok", items: [exact], journal_summary_pending: true })
      : summary;
  }));
  render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
    <ReportRenderer reportKey="events.journal"/>
  </QueryClientProvider>);
  await screen.findByText(exact.title_text);
  await waitFor(() => expect(requests[1]?.get("journal_part")).toBe("overview_summary"));
  expect(Object.fromEntries(requests[1])).toMatchObject({
    domain: "7", period: "custom", from: bounds.from_utc, to: bounds.to_utc_exclusive,
  });
  expect(screen.queryByRole("img", { name: /Events by day/ })).toBeNull();
  resolveSummary(Response.json({ ...response, state: "empty", items: [], journal_change_count: 2,
    histogram: { interval: "day", buckets: [{ at: bounds.from_utc, success: 1, failure: 2 }] } }));
  await screen.findByRole("img", { name: /Events by day/ });
  expect(screen.getByText(exact.title_text)).toBeTruthy();
  expect(screen.getByText("Source events for domain changes in this period · 2")).toBeTruthy();
});

it("keeps the tabs and omits the histogram for an empty journal", async () => {
  journal({ state: "empty", items: [] });
  await screen.findByText("No events in this period");
  expect(screen.getByRole("tab", { name: "All 0" })).toBeTruthy();
  expect(screen.queryByRole("img", { name: /Events by hour/ })).toBeNull();
});

it("shows counted sign-ins without repeating the source and opens escaped details", async () => {
  setLocale("ru");
  const name = "<b>fixture-missing</b>";
  const requests = journal({ items: [{
    ...group, id: null, day: "2026-11-22", summary_key: "4".repeat(64), journal_account: null,
    journal_failed_logon_count: true, journal_expandable: false, journal_finding_id: 42,
    journal_failed_logon_samples: [{ name, count: 7 }],
  }] });

  const event = await screen.findByText("18 попыток под несуществующими именами");
  const eventCell = event.closest("td")!;
  expect(eventCell.textContent).not.toContain("192.0.2.10");
  expect(within(eventCell).getByText("4625")).toBeTruthy();
  expect(within(eventCell.closest("tr")!).getByText("192.0.2.10").closest("td")).not.toBe(eventCell);
  fireEvent.click(event);
  const detail = within(await screen.findByRole("dialog"));
  expect(detail.getByText(name).querySelector("b")).toBeNull();
  expect(detail.getByText("Примеры имён · 7 из 18")).toBeTruthy();
  expect(detail.getByRole("cell", { name: "7" })).toBeTruthy();
  expect(detail.getByRole("link", { name: t("reports.v2.events.journal.open_problem") }).getAttribute("href")).toContain("id=42");
  expect(requests.some((url) => url.pathname.startsWith("/api/v1/events/"))).toBe(false);
});

it("omits the sample table and its coverage when the profile has no sample names", async () => {
  journal({ items: [{
    ...group, id: null, day: "2026-11-22", summary_key: "4".repeat(64), journal_account: null,
    journal_failed_logon_count: true, journal_expandable: false,
  }] });
  fireEvent.click(await screen.findByText(/18 attempts/i));
  const detail = within(await screen.findByRole("dialog"));
  expect(detail.queryByText(/sample names/i)).toBeNull();
});

it("keeps the event context in the URL during normal filter changes", async () => {
  window.history.replaceState(null, "", "/app/report/events.journal?domain=7&event_context=1&period=custom&from=2026-11-22T01%3A10%3A00Z&to=2026-11-22T01%3A30%3A00Z");
  const requests = journal();
  await screen.findByRole("tab", { name: "All 19" });
  expect(new URLSearchParams(window.location.search).get("event_context")).toBe("1");
  const account = screen.getAllByRole<HTMLAnchorElement>("link", { name: "EXAMPLE\\synthetic.user" })[0];
  expect(new URL(account.href).searchParams.get("event_context")).toBe("1");
  fireEvent.click(screen.getByRole("tab", { name: "Logon failures 18" }));
  await waitFor(() => expect(new URLSearchParams(window.location.search).get("view")).toBe("failures"));
  expect(new URLSearchParams(window.location.search).get("event_context")).toBe("1");
  expect(Object.fromEntries(requests.find((url) => url.searchParams.get("view") === "failures")!.searchParams)).toMatchObject({
    from: "2026-11-22T01:10:00.000Z", to: "2026-11-22T01:30:00.000Z",
  });
});

it("opens problem evidence with the same fact columns and exact source count", async () => {
  window.history.replaceState(null, "", "/app/report/events.journal?finding=1689&domain=7");
  const requests = journal({ items: [event(8, "Logon failed", {
    event_id: 4625, journal_result: "failure", event_count: 106, journal_source_count: 107,
    journal_finding_id: 1689, journal_expandable: true, journal_workstation: "n7e0278", event_link_available: false,
  })] });
  expect((await screen.findAllByRole("link", { name: "Problem #1689" }))[0]?.getAttribute("href"))
    .toContain("id=1689");
  expect((await screen.findByRole("tab", { name: /Logon failures/ })).getAttribute("aria-selected")).toBe("true");
  expect(await screen.findByText("×107")).toBeTruthy();
  expect(screen.getByRole("columnheader", { name: "Account" })).toBeTruthy();
  expect(screen.getByRole("columnheader", { name: "Computer" })).toBeTruthy();
  fireEvent.click(screen.getByText("Logon failed"));
  const detail = within(await screen.findByRole("dialog"));
  expect(detail.getByText("n7e0278")).toBeTruthy();
  expect(detail.queryByRole("link", { name: t("reports.v2.events.journal.original") })).toBeNull();
  const request = requests.find((url) => url.pathname.endsWith("/events.journal/data"))!;
  expect(Object.fromEntries(request.searchParams)).toMatchObject({
    finding: "1689", domain: "7", view: "failures", collapse: "on",
  });
});

it("starts Service with the rows-only request and labels Windows principals", async () => {
  window.history.replaceState(null, "", "/app/report/events.journal?domain=7&view=service&period=7d");
  const requests = journal({ items: [
    event(17, "Process created", { event_id: 4688, event_count: 6, journal_account: "S-1-0-0", journal_initiator: null }),
    event(18, "Logon succeeded", { event_count: 39, journal_account: "NT AUTHORITY\\СИСТЕМА", journal_initiator: null }),
    event(19, "Logon succeeded", { journal_account: "NT VIRTUAL MACHINE\\D7EBF889-1E24-533D-8B80-F121059EA691" }),
  ], serviceRows: true });
  await screen.findByText("×6");
  expect(screen.getAllByText("System", { exact: true })).toHaveLength(1);
  expect(screen.getByText("Service", { exact: true })).toBeTruthy();
  expect(screen.queryByText("S-1-0-0")).toBeNull();
  expect(screen.getAllByRole("columnheader")).toHaveLength(7);
  expect(requests.find((url) => url.searchParams.get("view") === "service")?.searchParams.get("journal_part")).toBe("rows");
});

it.each([
  [4886, { template: "User" }, "Certificate requested · template User", "Запрошен сертификат · шаблон User"],
  [4887, { template: "User" }, "Certificate issued · template User", "Выдан сертификат · шаблон User"],
  [4887, { template: "User", serial: "00AB12" }, "Certificate issued · template User · 00AB12", "Выдан сертификат · шаблон User · 00AB12"],
  [4870, { serial: "00AB12", reason: "0" }, "Certificate revoked · reason: unspecified · 00AB12", "Отозван сертификат · причина: не указана · 00AB12"],
  [4887, { template: "User", serial: "22000012345678901234567890123456780009" }, "Certificate issued · template User · 220000…0009", "Выдан сертификат · шаблон User · 220000…0009"],
  [4870, { serial: "22000012345678901234567890123456780009", reason: "0" }, "Certificate revoked · reason: unspecified · 220000…0009", "Отозван сертификат · причина: не указана · 220000…0009"],
  [4898, { template: "User" }, "Certificate template loaded · User", "Загружен шаблон сертификата · User"],
] as const)("shows certificate %i details in the row and panel in both languages", async (code, certificate, en, ru) => {
  for (const locale of ["en", "ru"] as const) {
    setLocale(locale);
    const expected = locale === "en" ? en : ru;
    const requester = code === 4886 || code === 4887 ? "alice" : null;
    journal({ items: [event(4, expected.split(" · ")[0], {
      event_id: code, channel: "Security", journal_certificate: certificate, journal_account: requester,
    })] });
    const title = await screen.findByText(expected);
    const full = "serial" in certificate ? expected.replace("220000…0009", certificate.serial) : expected;
    expect(title.title).toBe(full);
    const row = within(title.closest("tr")!);
    expect(row.getByText(requester ?? "—")).toBeTruthy();
    fireEvent.click(title);
    await waitFor(() => expect(screen.getAllByText(full)).toHaveLength(full === expected ? 2 : 1));
    expect(screen.queryByRole("link", { name: /^(User|00AB12)$/ })).toBeNull();
    cleanup();
  }
});

it("opens a detail panel on a wide screen only after selecting an event", async () => {
  vi.stubGlobal("matchMedia", (query: string) => ({
    matches: query === "(min-width: 1376px)" || query === "(min-width: 2200px)",
    addEventListener: vi.fn(), removeEventListener: vi.fn(),
  }));
  journal();
  const eventTitle = await screen.findByText("Logon succeeded");
  const close = { name: t("drawer.close") };
  expect(screen.queryByRole("button", close)).toBeNull();

  fireEvent.click(eventTitle);
  fireEvent.click(await screen.findByRole("button", close));
  expect(screen.queryByRole("button", close)).toBeNull();
});

it("hides empty fact columns when a search returns only service events", async () => {
  window.history.replaceState(null, "", "/app/report/events.journal?domain=7&q=fixture");
  journal({ items: [event(27, "Service stopped", {
    event_id: 7036, channel: "System", journal_service_name: "Fixture Worker",
    journal_account: null, journal_initiator: null, journal_address: null, journal_result: null,
  })] });

  await screen.findByText("Service stopped · Fixture Worker");
  for (const name of ["Account", "Initiator / on behalf of", "Source", "Result"]) {
    expect(screen.queryByRole("columnheader", { name })).toBeNull();
  }
  expect(screen.getByRole("columnheader", { name: "Computer" })).toBeTruthy();
});

it.each(["Logon succeeded 4624", "Logon succeeded (4624)", "Logon succeeded · 4624"])(
  "shows one event code when the title is %s", async (title) => {
    journal({ items: [event(27, title, { event_count: 4 })] });
    const row = (await screen.findByText("×4")).closest("tr")!;
    const eventCell = within(row).getByText("Logon succeeded").closest("td")!;
    expect(eventCell.textContent?.match(/4624/g)).toHaveLength(1);
  },
);

it.each([
  ["7d", "all", "All", exact],
  ["7d", "authentication", "Logons", exact],
  ["7d", "failures", "Logon failures", group],
] as const)("opens %s %s rows while the exact period counts are pending", async (period, category, tab, row) => {
  const requests: URLSearchParams[] = [];
  let resolveSummary: (response: Response) => void = () => {};
  const pendingSummary = new Promise<Response>((resolve) => { resolveSummary = resolve; });
  const response = {
    contract_id: "sli.report-result.v2", report_key: "events.journal", state: "ok",
    window: windowBounds, items: [row], next_cursor: null, has_more: false,
    metrics: [], series: {}, filter_options: {}, coverage: {}, limitations: [],
  };
  const result = category === "failures" ? "failure" : "success";
  const filters: Record<string, string> = period === "7d" ? { q: "synthetic", result } : {};
  const params = new URLSearchParams({ period, domain: "7", ...filters });
  if (category !== "all") params.set("view", category);
  window.history.replaceState(null, "", `/app/report/events.journal?${params}`);
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = new URL(String(input), window.location.origin);
    if (!url.pathname.endsWith("/data")) return Response.json(definition);
    requests.push(url.searchParams);
    if (url.searchParams.get("journal_part") === "rows")
      return Response.json({ ...response, journal_summary_pending: true });
    return pendingSummary;
  }));
  render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
    <ReportRenderer reportKey="events.journal"/>
  </QueryClientProvider>);

  await waitFor(() => expect(requests[0]?.get("journal_part")).toBe("rows"));
  await screen.findByText(row.title_text);
  expect(screen.getByRole("tab", { name: tab }).getAttribute("aria-selected")).toBe("true");
  await waitFor(() => expect(requests).toHaveLength(2));
  expect(Object.fromEntries(requests[1])).toMatchObject({
    journal_part: "summary", view: category, domain: "7", period: "custom",
    from: windowBounds.from_utc, to: windowBounds.to_utc_exclusive,
    ...filters, collapse: "on",
  });
  resolveSummary(Response.json({
    ...response, state: "empty", items: [], filtered_count: 3, journal_event_count: 17, journal_counts: { [category]: 17 },
  }));
  expect(await screen.findByRole("tab", { name: `${tab} 17` })).toBeTruthy();
  expect(screen.getByText(row.title_text)).toBeTruthy();
});

it("keeps the workstation source and return context when changing journal filters", async () => {
  const source = "41800000-0000-4000-8000-000000000001";
  const returnTo = `/app/report/workstations.overview?station=41700000-0000-4000-8000-000000000001&source_instance_id=${source}&limit=200&period=30d`;
  const query = new URLSearchParams({ domain: "7", source_instance_id: source, source_plugin: "sli.workstations", return_to: returnTo });
  window.history.replaceState(null, "", `/app/report/events.journal?${query}`);
  const requests = journal();
  await screen.findByText("Logon succeeded");
  expect(screen.getByRole("link", { name: t("investigations.case.return_to_source_report") }).getAttribute("href")).toBe(returnTo);
  fireEvent.click(screen.getByRole("tab", { name: /Service events/ }));
  await screen.findByText(t("reports.v2.events.journal.empty"));
  const dataRequests = requests.filter((url) => url.pathname.endsWith("/data"));
  expect(dataRequests.length).toBeGreaterThanOrEqual(2);
  for (const request of dataRequests) {
    expect(request.searchParams.get("source_instance_id")).toBe(source);
    expect(request.searchParams.get("source_plugin")).toBe("sli.workstations");
    expect(request.searchParams.has("return_to")).toBe(false);
  }
  const normalized = new URLSearchParams(window.location.search);
  expect(normalized.get("return_to")).toBe(returnTo);
  expect(normalized.get("source_instance_id")).toBe(source);
});

it("aborts the pending journal request when the report unmounts", async () => {
  let dataSignal: AbortSignal | undefined;
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    if (!new URL(String(input), window.location.origin).pathname.endsWith("/data")) return Response.json(definition);
    dataSignal = init?.signal ?? undefined;
    return new Promise<Response>((_resolve, reject) => {
      dataSignal?.addEventListener("abort", () => reject(new DOMException("Aborted", "AbortError")), { once: true });
    });
  }));
  const view = render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
    <ReportRenderer reportKey="events.journal"/>
  </QueryClientProvider>);
  await waitFor(() => expect(dataSignal?.aborted).toBe(false));
  view.unmount();
  expect(dataSignal?.aborted).toBe(true);
});

it("loads the new route period within the same journal domain and search text", async () => {
  const dataRequests: URLSearchParams[] = [];
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = new URL(String(input), window.location.origin);
    if (!url.pathname.endsWith("/data")) return Response.json(definition);
    const params = url.searchParams;
    const main = !params.has("before");
    if (main) dataRequests.push(params);
    const otherPeriod = params.get("period") === "24h";
    return Response.json({
      contract_id: "sli.report-result.v2", report_key: "events.journal", state: "ok",
      items: main ? [event(otherPeriod ? 8 : 7, otherPeriod ? "Second period result" : "First period result")] : [],
      next_cursor: null, has_more: false, filtered_count: 1, metrics: [], series: {}, filter_options: {},
      coverage: { completeness: "not_proven" }, limitations: [], window: windowBounds,
    });
  }));
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const route = (search: string) => <QueryClientProvider client={client}>
    <ReportRenderer reportKey="events.journal" initialSearch={search}/>
  </QueryClientProvider>;
  const first = "?domain=7&period=2h&q=synthetic";
  const second = "?domain=7&period=24h&q=synthetic";
  const view = render(route(first));
  fireEvent.click(await screen.findByText("First period result"));
  const detail = await screen.findByRole("dialog", { name: "First period result" });

  const equivalent = "?q=synthetic&period=2h&domain=7";
  window.history.replaceState(null, "", "/app/report/events.journal" + equivalent);
  view.rerender(route(equivalent));
  expect(screen.getByRole("dialog", { name: "First period result" })).toBe(detail);
  expect(dataRequests).toHaveLength(1);

  window.history.pushState(null, "", "/app/report/events.journal" + second);
  view.rerender(route(second));
  expect(screen.queryByText("First period result")).toBeNull();
  expect(screen.queryByRole("dialog")).toBeNull();
  await screen.findByText("Second period result");
  expect(dataRequests.map((params) => [params.get("domain"), params.get("period"), params.get("q")]))
    .toEqual([["7", "2h", "synthetic"], ["7", "24h", "synthetic"]]);
  expect(new URLSearchParams(window.location.search).get("period")).toBe("24h");
});

it.each(["ok", "partial", "stale", "processing"] as const)("shows journal facts and server counts without explanatory blocks (%s)", async (state) => {
  const requests = journal({ state });
  await screen.findByText("Logon succeeded");
  expect(screen.queryByRole("columnheader", { name: "Severity" })).toBeNull();
  expect(screen.getAllByRole("columnheader")).toHaveLength(7);
  expect(screen.getByRole("tab", { name: /^All/ }).getAttribute("aria-selected")).toBe("true");
  expect(screen.getByRole("tab", { name: /Logon failures/ })).toBeTruthy();
  expect(screen.queryByRole("tab", { name: /Accounts|Groups and rights|Audit/ })).toBeNull();
  expect(screen.queryByText("Synthetic methodology")).toBeNull();
  expect(document.querySelector(".sli-ds-state--banner")).toBeNull();
  const request = requests.find((url) => url.pathname.endsWith("/data"))!;
  expect(request.searchParams.get("domain")).toBe("7");
  expect(request.searchParams.get("period")).toBe("2h");
  expect(request.searchParams.get("collapse")).toBe("on");
  expect(screen.getByRole("button", { name: t("reports.v2.events.journal.export_csv") })).toBeTruthy();

  fireEvent.click(screen.getByRole("tab", { name: /Service events/ }));
  await screen.findByText(t("reports.v2.events.journal.empty"));
  expect(requests.some((url) => url.searchParams.get("view") === "service")).toBe(true);
});

it("shows service names and hides inapplicable account and result columns", async () => {
  window.history.replaceState(null, "", "/app/report/events.journal?domain=7&view=service");
  journal({ serviceRows: true, items: [event(18, "Service state changed", {
    event_id: 7036, journal_service_name: "Example Service", journal_account: null, journal_initiator: null,
    journal_result: null, journal_address: null, logon_type: null,
  })] });
  const service = await screen.findByText("Service state changed · Example Service");
  expect(screen.queryByRole("columnheader", { name: "Account" })).toBeNull();
  expect(screen.queryByRole("columnheader", { name: "Result" })).toBeNull();
  fireEvent.click(service);
  expect(await screen.findByText("Example Service")).toBeTruthy();
});

it("shows distinct subjects and links findings and changes by exact ID", async () => {
  const changed = event(7, "Group membership changed", { event_id: 4728, journal_change_domain: 7,
    journal_account: "<test-group>", journal_address: null, logon_type: null,
    journal_computer: "dc02.example.test", journal_initiator: "EXAMPLE\\other.operator" });
  journal({ items: [exact, group, changed] });
  const row = within((await screen.findByText("×18")).closest("tr")!);
  expect(row.getByText(/22\.11 (\d{2}):15:00 – 22\.11 \1:20:00/)).toBeTruthy();
  expect(row.getByRole("link", { name: "EXAMPLE\\synthetic.user" })).toBeTruthy();
  expect(row.getByRole("link", { name: "EXAMPLE\\operator" })).toBeTruthy();
  expect(row.getByRole("link", { name: "192.0.2.10" })).toBeTruthy();
  expect(row.getByRole("link", { name: "dc01.example.test" })).toBeTruthy();
  expect(row.queryByRole("link", { name: /#\d/ })).toBeNull();
  const finding = screen.getByRole("link", { name: /#42/ });
  expect(finding.getAttribute("href")).toBe("/app/report/security.problems?id=42");
  expect(screen.getByRole("link", { name: "<test-group>" })).toBeTruthy();
  const query = new URL(screen.getByRole("link", { name: t("reports.v2.events.journal.open_change") }).getAttribute("href")!, window.location.href);
  expect(query.pathname).toBe("/app/report/security.events.chains");
  expect(Object.fromEntries(query.searchParams)).toMatchObject({ event_db_id: "7", domain: "7", repeat_mode: "individual",
    from: windowBounds.from_utc, to: windowBounds.to_utc_exclusive });
});

it("renders paired actions and keeps values in their own columns", async () => {
  journal({ items: [
    event(8, "Credential validation", { event_id: 4625, journal_action: "failed_logon", journal_expandable: true,
      event_count: 1, journal_source_count: 2, journal_finding_id: 43 }),
    event(9, "Credential validation", { event_id: 4776, journal_address: null, journal_workstation: "<reported workstation>" }),
    event(10, "Kerberos service ticket", { event_id: 4769, journal_address: null, logon_type: null }),
    event(11, "Logon succeeded", { journal_action: "privileged_logon", logon_type: "10" }),
  ] });
  const failed = within((await screen.findByText(t("reports.v2.events.journal.action.failed_logon"))).closest("tr")!);
  expect(failed.getByRole("button", { name: "Expand repeats" })).toBeTruthy();
  expect(failed.queryByText("×2")).toBeNull();
  expect(failed.getByRole("link", { name: "Problem #43" }).getAttribute("href")).toBe("/app/report/security.problems?id=43");
  expect(screen.getByText(t("reports.v2.events.journal.action.privileged_logon"))).toBeTruthy();
  expect(screen.getByText(t("reports.v2.events.journal.event.4769"))).toBeTruthy();
  fireEvent.click(screen.getByText(t("reports.v2.events.journal.event.4769")).closest("tr")!);
  expect(await screen.findByRole("dialog")).toBeTruthy();
  for (const name of ["Computer", "Initiator / on behalf of", "Account", "Time", "Result"])
    expect(screen.getByRole("columnheader", { name })).toBeTruthy();
});

it("only loads source rows on expansion and keeps the original query window", async () => {
  const requests = journal();
  await screen.findByText("×18");
  expect(screen.queryByRole("link", { name: "4625" })).toBeNull();
  expect(requests.some((url) => url.searchParams.has("expand"))).toBe(false);
  fireEvent.click(screen.getByRole("button", { name: "Expand repeats" }));
  const nested = await screen.findByRole("table", { name: "Expand repeats" });
  const request = requests.find((url) => url.searchParams.has("expand"))!;
  expect(request.searchParams.get("expand")).toBe("3");
  expect(request.searchParams.get("from")).toBe(windowBounds.from_utc);
  expect(request.searchParams.get("to")).toBe(windowBounds.to_utc_exclusive);
  expect(request.searchParams.get("limit")).toBe("25");
  expect(within(nested).getByText("First source failure")).toBeTruthy();
  expect(within(nested).getByText("Second source failure")).toBeTruthy();
  const sourceLinks = within(nested).getAllByRole<HTMLAnchorElement>("link", { name: "4625" });
  expect(sourceLinks.map((link) => new URL(link.href).pathname)).toEqual(["/app/events/6", "/app/events/5"]);
  expect(within(nested).getAllByRole("link", { name: "EXAMPLE\\synthetic.user" })).toHaveLength(2);
  expect(within(nested).queryByRole("link", { name: "REPORTED\\synthetic.user" })).toBeNull();
  expect(within(nested).queryByRole("button", { name: "Expand repeats" })).toBeNull();
  fireEvent.click(screen.getAllByRole("button", { name: "Hide repeats" })[0]);
  expect(screen.queryByText("First source failure")).toBeNull();
  fireEvent.click(screen.getByRole("checkbox", { name: "Collapse repeats" }));
  await waitFor(() => expect(requests.some((url) => url.searchParams.get("collapse") === "off")).toBe(true));
});

it("opens authorized pivots, earlier events and the exact event from the same pane", async () => {
  const requests = journal();
  fireEvent.click(await screen.findByText("Logon succeeded"));
  const detail = await screen.findByRole("dialog");
  const context = within(detail);
  expect(new URL(context.getByRole("link", { name: "Open problem" }).getAttribute("href")!, window.location.href).searchParams.get("id")).toBe("42");
  const sourceLink = await context.findByRole<HTMLAnchorElement>("link", { name: "Source event" });
  const sourceUrl = new URL(sourceLink.href);
  expect(sourceUrl.pathname).toBe("/app/events/4");
  expect(sourceUrl.searchParams.get("event_db_id")).toBe("4");
  expect(context.queryByRole("tab", { name: "Source event" })).toBeNull();
  expect(context.getByRole("heading", { name: "Before this event" })).toBeTruthy();
  expect(context.getAllByText("Before this event")).toHaveLength(1);
  const earlier = within(context.getByRole("table", { name: "Before this event" }));
  expect(earlier.getByRole("columnheader", { name: "Account" })).toBeTruthy();
  expect(earlier.getByRole("cell", { name: "EXAMPLE\\synthetic.user" })).toBeTruthy();
  expect(earlier.getByRole("columnheader", { name: "Source" })).toBeTruthy();
  expect(earlier.getByRole("cell", { name: "192.0.2.10" })).toBeTruthy();
  fireEvent.click(context.getByRole("button", { name: "Previous logon failure" }));
  expect(await context.findByRole("heading", { name: "Previous logon failure" })).toBeTruthy();
  fireEvent.click(context.getByRole("link", { name: "By address" }));
  await waitFor(() => expect(requests.some((url) => url.searchParams.get("pivot") === "address" && url.searchParams.get("q") === "192.0.2.10")).toBe(true));
  expect(screen.queryByRole("dialog")).toBeNull();
});

it("applies search and result filters in the current domain", async () => {
  const requests = journal();
  await screen.findByText("Logon succeeded");
  fireEvent.change(screen.getByPlaceholderText("Account, computer, address, event"), { target: { value: "synthetic.user" } });
  await waitFor(() => expect(requests.some((url) => url.searchParams.get("q") === "synthetic.user")).toBe(true));
  await chooseOption(screen.getByLabelText("Result", { selector: "button" }), "failure");
  await waitFor(() => expect(requests.some((url) => url.searchParams.get("q") === "synthetic.user" &&
    url.searchParams.get("result") === "failure" && url.searchParams.get("domain") === "7")).toBe(true));
});

it("pages with the server cursor and offers the approved row sizes", async () => {
  const requests = journal({ pages: true });
  await screen.findByText("Page 1");
  expect(screen.queryByText("Page 1 of 2")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: t("table.loadMore") }));
  await screen.findByText("Next page event");
  expect(screen.queryByRole("button", { name: t("table.loadMore") })).toBeNull();
  expect(requests.find((url) => url.searchParams.has("cursor"))?.searchParams.get("cursor")).toBe("next");
  fireEvent.click(screen.getByRole("button", { name: t("table.previous") }));
  await screen.findByText("Logon succeeded");
  fireEvent.click(screen.getByRole("button", { name: "100" }));
  await waitFor(() => expect(requests.some((url) => url.searchParams.get("limit") === "100")).toBe(true));
});

it("restores the selected row and page in the original bounded slice after returning", async () => {
  window.history.replaceState(null, "", "/app/report/events.journal?domain=7&source_ip=192.0.2.10");
  journal({ pages: true });
  await screen.findByText("Page 1");
  fireEvent.click(screen.getByRole("button", { name: t("table.next") }));
  const row = (await screen.findByText("Next page event")).closest("tr")!;
  const details = new URL(within(row).getByRole<HTMLAnchorElement>("link", { name: "4624" }).href);
  const back = details.searchParams.get("return_to")!;
  expect(back).toContain("source_ip=192.0.2.10");
  cleanup();
  window.history.replaceState(null, "", back);
  const requests = journal({ pages: true });
  await waitFor(() => expect(screen.getByText("Next page event").closest("tr")?.getAttribute("data-selected")).toBe("true"));
  expect(screen.getByText("Page 2")).toBeTruthy();
  const first = requests.find((request) => request.pathname.endsWith("/data"))!;
  expect(Object.fromEntries(first.searchParams)).toMatchObject({ domain: "7", source_ip: "192.0.2.10",
    from: windowBounds.from_utc, to: windowBounds.to_utc_exclusive });
});

it("submits the three labelled additional filters with the journal domain", async () => {
  const requests = journal();
  fireEvent.click(await screen.findByText("More filters"));
  const filters = { source_ip: "192.0.2.10", computer: "dc01.example.test", event_code: "4625" };
  for (const key of ["source_ip", "computer", "event_code"] as const) {
    const name = t(`reports.v2.events.journal.${key}`);
    const input = screen.getByRole<HTMLInputElement>("searchbox", { name });
    expect(screen.getByText(name, { selector: "label" }).getAttribute("for")).toBe(input.id);
    expect(input.placeholder).toBe("");
    fireEvent.change(input, { target: { value: filters[key] } });
  }
  fireEvent.click(screen.getByRole("button", { name: "Apply" }));
  await waitFor(() => {
    const data = requests.filter(url => url.pathname.endsWith("/data")).at(-1)!;
    expect(Object.fromEntries(data.searchParams)).toMatchObject({ domain: "7", ...filters });
  });
});

it("exports the fixed filtered slice and reports the server's truncation", async () => {
  const RealURL = URL;
  vi.stubGlobal("URL", class extends RealURL {
    static createObjectURL = () => "blob:journal-fixture";
    static revokeObjectURL = () => undefined;
  });
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => undefined);
  window.history.replaceState(null, "", "/app/report/events.journal?domain=7&source_ip=192.0.2.10&computer=dc01.example.test&event_code=4625");
  const requests = journal();
  fireEvent.click(await screen.findByRole("button", { name: t("reports.v2.events.journal.export_csv") }));
  await screen.findByText(t("reports.v2.events.journal.export_truncated"));
  const csv = requests.find((request) => request.pathname.endsWith("/export.csv"))!;
  expect(Object.fromEntries(csv.searchParams)).toMatchObject({ domain: "7", source_ip: "192.0.2.10", computer: "dc01.example.test",
    event_code: "4625", from: windowBounds.from_utc, to: windowBounds.to_utc_exclusive });
  expect(csv.searchParams.has("cursor")).toBe(false);
});

it("labels a retained summary without linking to an invented exact event", async () => {
  const { id: _id, ...record } = event(1, "Logon succeeded", { day: "2026-11-22", summary_key: "a".repeat(64), event_count: 33 });
  journal({ items: [record] });
  const summary = await screen.findByText("Summary · Logon succeeded");
  expect(within(summary.closest("tr")!).queryByRole("link", { name: "4624" })).toBeNull();
});

it.each([["empty", "No events in this period"], ["not_collected", "Journal not loaded"]] as const)("keeps an explicit period and represents %s as one line", async (state, message) => {
  window.history.replaceState(null, "", "/app/report/events.journal?domain=7&period=24h");
  const requests = journal({ state, items: [] });
  await screen.findByText(message);
  expect(document.querySelector(".sli-ds-state")).toBeNull();
  expect(requests.find((url) => url.pathname.endsWith("/data"))!.searchParams.get("period")).toBe("24h");
});

it.each(["definition", "data"] as const)("names and retries the failed %s request", async (failure) => {
  const requests = journal({ failure });
  const alert = await screen.findByRole("alert");
  expect(alert.textContent).toContain("Could not load the event journal");
  fireEvent.click(within(alert).getByRole("button", { name: t("state.retry") }));
  await waitFor(() => expect(requests.filter((url) => url.pathname.endsWith("/data") === (failure === "data"))).toHaveLength(2));
});

it("opens service matches from an empty computer page with the original UTC range and no extra summary", async () => {
  window.history.replaceState(null, "", "/app/report/events.journal?domain=7&period=24h&computer=USER");
  const requests = journal({ payloadFor: (params, data) => Response.json(params.get("view") === "service"
    ? data : { ...data, items: [], state: "empty", journal_counts: { all: 0, service: 17 } }) });
  const tab = await screen.findByRole("tab", { name: "Service events 17" });
  expect(screen.queryByText("No events in this period")).toBeNull();
  vi.useFakeTimers({ toFake: ["Date"] });
  try {
    vi.setSystemTime(Date.now() + 3600000);
    fireEvent.click(tab);
    await screen.findByText("Logon succeeded");
    const pages = requests.filter(url => url.pathname.endsWith("/data"));
    expect(pages).toHaveLength(2);
    expect(Object.fromEntries(pages[1].searchParams)).toMatchObject({ view: "service", computer: "USER",
      period: "custom", from: windowBounds.from_utc, to: windowBounds.to_utc_exclusive });
  } finally { vi.useRealTimers(); }
});

it.each(["abort", "network", "503", "error"])("retries a %s response without showing an empty journal", async failure => {
  window.history.replaceState(null, "", "/app/report/events.journal?domain=7&period=24h&source_ip=192.0.2.10");
  let retried = false;
  journal({ payloadFor: (_, data) => {
    if (retried) return Response.json(data);
    retried = true;
    if (failure === "abort") throw new DOMException("Aborted", "AbortError");
    if (failure === "network") throw new TypeError("Network error");
    if (failure === "503") return new Response(null, { status: 503 });
    return Response.json({ ...data, items: [], state: "error" });
  } });
  const alert = await screen.findByRole("alert");
  expect(screen.queryByText("No events in this period")).toBeNull();
  fireEvent.click(within(alert).getByRole("button", { name: t("state.retry") }));
  await screen.findByText("Logon succeeded");
});

it.each([true, false])("waits for totals and retries a failed summary with rows present = %s", async present => {
  window.history.replaceState(null, "", "/app/report/events.journal?domain=7&period=24h&computer=USER");
  let finish!: (response: Response) => void;
  const pending = new Promise<Response>(resolve => { finish = resolve; });
  let attempts = 0;
  journal({ payloadFor: (params, data) => {
    if (params.get("journal_part") === "rows")
      return Response.json({ ...data, items: present ? [exact] : [], journal_counts: null, journal_summary_pending: true });
    return ++attempts === 1 ? pending : Response.json({ ...data, items: [], journal_counts: { all: present ? 1 : 0, service: 0 } });
  } });
  await waitFor(() => expect(attempts).toBe(1));
  expect(screen.queryByText("No events in this period")).toBeNull();
  finish(new Response(null, { status: 503 }));
  const retry = await screen.findByRole("button", { name: t("state.retry") });
  expect(screen.queryByText("No events in this period")).toBeNull();
  if (present) expect(screen.getByText("Logon succeeded")).toBeTruthy();
  fireEvent.click(retry);
  await screen.findByRole("tab", { name: "Service events 0" });
  if (!present) await screen.findByText("No events in this period");
});

it("ignores a stale computer summary after switching to a completed response without counts", async () => {
  const calls: URLSearchParams[] = [];
  let finish!: (value: Response) => void;
  const pending = new Promise<Response>(resolve => { finish = resolve; });
  const empty = { contract_id: "sli.report-result.v2", report_key: "events.journal", state: "empty", items: [],
    window: windowBounds, has_more: false, metrics: [], series: {}, filter_options: {}, coverage: {}, limitations: [] };
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = new URL(String(input), window.location.origin);
    if (!url.pathname.endsWith("/data")) return Response.json(definition);
    const params = url.searchParams;
    calls.push(params);
    if (params.get("journal_part") === "summary") return pending;
    return Response.json({ ...empty, journal_summary_pending: params.get("computer") === "old" });
  }));
  const client = new QueryClient({ defaultOptions: { queries: { retry: false } } });
  const route = (computer: string) => <QueryClientProvider client={client}>
    <ReportRenderer reportKey="events.journal" initialSearch={`?domain=7&period=24h&computer=${computer}`}/>
  </QueryClientProvider>;
  const view = render(route("old"));
  await waitFor(() => expect(calls.some(params => params.get("journal_part") === "summary")).toBe(true));
  expect(screen.queryByText("No events in this period")).toBeNull();
  view.rerender(route("new"));
  await screen.findByText("No events in this period");
  finish(Response.json({ ...empty, journal_counts: { service: 99 } }));
  await pending;
  await waitFor(() => expect(client.isFetching()).toBe(0));
  expect(screen.getByRole("tab", { name: "Service events" })).toBeTruthy();
  expect(calls.filter(params => params.get("computer") === "new")).toHaveLength(1);
});
