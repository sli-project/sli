// @vitest-environment jsdom
import { chooseOption } from "../../../tests/select-option";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import definitions from "../../../../server-dotnet/src/Sli.Server/Ad/report-definitions.json";
import { api, ApiResponseError } from "../../api/client";
import type { ReportDefinitionDto, ReportResultDto } from "../../api/report-v2-types";
import { localeRuntime, setLocale } from "../../i18n";
import { ReportRenderer } from "./ReportRenderer";

const definition = definitions["ad.infrastructure"].declaration as unknown as ReportDefinitionDto;
const observed = "2026-11-22T01:45:00Z";
const controls = [
  { row_id: "7:password.minimum_length", control_id: "password.minimum_length", label: "Minimum password length", entity_id: 7, entity_type: "password_policy", domain_name: "example.test", actual_value: 16, actual_text: "16", expected_condition: "≥ 12 characters", qualification: "passed", observed_at_utc: observed },
  { row_id: "7:password.lockout_threshold", control_id: "password.lockout_threshold", label: "Lockout threshold", entity_id: 7, entity_type: "password_policy", domain_name: "example.test", actual_value: 0, actual_text: "0", qualification: "failed", observed_at_utc: observed },
  { row_id: "8:dc.dns", label: "DNS", entity_id: 8, entity_type: "domain_controller", entity_name: "dc01.example.test", actual_value: "passed", actual_text: "Passed", qualification: "passed", observed_at_utc: observed },
  { row_id: "8:dc.services", label: "Required services", entity_id: 8, entity_type: "domain_controller", entity_name: "dc01.example.test", actual_value: "not_collected", actual_text: "Not collected", qualification: "not_evaluated" },
];

function result(items: ReportResultDto["items"] = [], collections?: ReportResultDto["collections"]): ReportResultDto {
  return { contract_id: "sli.report-result.v2", report_key: definition.key, state: "ok", items, collections,
    has_more: false, next_cursor: null, filtered_count: items.length, metrics: [], series: {}, coverage: {}, filter_options: {}, limitations: [], window: {} };
}

beforeEach(() => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale("en");
  window.history.replaceState(null, "", "/app/report/ad.infrastructure?domain=2");
  vi.spyOn(api, "reportV2Definition").mockResolvedValue(definition);
  vi.spyOn(api, "reportV2Data").mockImplementation(async (_, params) => {
    if (params.get("tab") === "spn_collisions") return result([], { spn_collisions: [] });
    if (params.get("tab") === "semantic") return result([], { semantic: [{ finding_id: 23, entity_name: "example.test", title: "Lockout threshold disabled", severity: "low", last_seen_utc: observed }] });
    return result(controls);
  });
  vi.spyOn(api, "reportV2Detail").mockResolvedValue(result([
    { observed_at_utc: observed, actual_value: 16, actual_text: "16" },
    { observed_at_utc: "2026-11-09T04:20:00Z", actual_value: 14, actual_text: "14" },
  ]));
});

afterEach(() => { cleanup(); setLocale("ru"); vi.restoreAllMocks(); vi.unstubAllGlobals(); });

function renderReport() {
  return render(<QueryClientProvider client={new QueryClient()}><ReportRenderer reportKey={definition.key}/></QueryClientProvider>);
}

it("translates LDAP and replication facts and omits checks without a fact or requirement", async () => {
  vi.mocked(api.reportV2Data).mockResolvedValue(result([
    { row_id: "7:ldap", control_id: "domain.ldap_signing", label: "LDAP signing", actual_value: "not_required", actual_text: "not_required", qualification: "failed" },
    { row_id: "8:replication", control_id: "dc.replication", label: "Replication", actual_value: "single_controller", actual_text: "single_controller", qualification: "passed" },
    { row_id: "7:binding", control_id: "domain.ldap_channel_binding", label: "LDAP channel binding", actual_value: null, qualification: "not_evaluated" },
    { row_id: "7:quota", control_id: "domain.machine_account_quota", label: "Computer account quota", actual_value: 10, qualification: "policy_not_defined" },
  ]));
  renderReport();
  expect(await screen.findByText("Not required", {}, { timeout: 8000 })).toBeTruthy();
  expect(screen.getByText("One domain controller")).toBeTruthy();
  expect(screen.queryByText("LDAP channel binding")).toBeNull();
  expect(screen.queryByText("Computer account quota")).toBeNull();
});

it("opens with deviations first, hides snapshot period controls and retains the OS version observation", async () => {
  vi.mocked(api.reportV2Data).mockResolvedValue({ ...result([...controls,
    { row_id: "8:dc.operating_system_version", entity_type: "domain_controller", control_id: "dc.operating_system_version", label: "OS version", actual_value: "10.0", actual_text: "10.0" },
  ]), coverage: { observed_at_utc: observed } });
  renderReport();
  await screen.findByRole("button", { name: "Lockout threshold" });
  const table = screen.getByRole("table", { name: "Parameters" });
  expect(within(table).getByRole("button", { name: "Lockout threshold" })).toBeTruthy();
  expect(within(table).getByRole("button", { name: "Minimum password length" })).toBeTruthy();
  expect(screen.getByRole("tab", { name: /AD changes/ })).toBeTruthy();
  expect(screen.getByText(/^Data as of /).closest("header")).toBeTruthy();
  expect(screen.getByText("OS version")).toBeTruthy();
});

async function openableMatch() {
  return screen.findByRole("button", { name: "Minimum password length" });
}

it("hides linked findings when the result is empty", async () => {
  vi.mocked(api.reportV2Data).mockImplementation(async (_, params) => params.get("tab") === "semantic"
    ? { ...result([], { semantic: [] }), state: "partial" }
    : result(controls));
  renderReport();
  await screen.findByRole("button", { name: "Lockout threshold" });
  expect(screen.queryByRole("tab", { name: /Linked findings/ })).toBeNull();
  expect(screen.queryByRole("table", { name: "Linked findings" })).toBeNull();
});

it("accepts the legacy all view on a domain-scoped AD URL", async () => {
  const rowId = controls[1].row_id;
  const previous = "/app/report/events.journal?domain=2&view=all&sort=observed_at_utc&cursor=previous";
  window.history.replaceState(null, "", previous);
  const entry = { index: 1 };
  window.history.pushState(entry, "", `/app/report/ad.infrastructure?domain=2&period=24h&view=all&row_id=${encodeURIComponent(rowId)}&return_to=%2Fapp%2Freport%2Fevents.journal&sort=observed_at_utc&cursor=foreign#check`);
  const historyLength = window.history.length;
  vi.mocked(api.reportV2Data).mockRestore();
  const allowedViews = definition.params.find(({ key }) => key === "view")!.options!.map(({ value }) => value);
  const fetchData = vi.fn<typeof fetch>(async (input) => {
    const params = new URL(String(input), window.location.origin).searchParams;
    if (params.has("view") && !allowedViews.includes(params.get("view")!)) {
      return Response.json({ detail: "invalid report view" }, { status: 400 });
    }
    return Response.json(params.get("tab") === "controls" ? result(controls) : result());
  });
  vi.stubGlobal("fetch", fetchData);

  const { unmount } = renderReport();
  const requests = () => fetchData.mock.calls.map(([url]) => new URL(String(url), window.location.origin).searchParams);
  await waitFor(() => expect(requests().some((params) => params.get("tab") === "controls")).toBe(true));
  const controlsRequest = requests().find((params) => params.get("tab") === "controls")!;
  expect(controlsRequest.get("view")).toBe("overview");
  expect(controlsRequest.get("domain")).toBe("2");
  expect(controlsRequest.has("period")).toBe(false);
  expect(controlsRequest.has("return_to")).toBe(false);
  expect(requests().filter((params) => params.get("tab") !== "controls").every((params) => !params.has("view"))).toBe(true);
  expect(await screen.findByRole("table", { name: /Value history · Lockout threshold/ })).toBeTruthy();
  expect(vi.mocked(api.reportV2Detail).mock.calls[0][1]).toBe(rowId);
  const current = new URL(window.location.href);
  expect(current.searchParams.get("view")).toBe("overview");
  expect(current.searchParams.get("return_to")).toBe("/app/report/events.journal");
  expect(current.searchParams.has("sort")).toBe(false);
  expect(current.searchParams.has("cursor")).toBe(false);
  expect(current.hash).toBe("#check");
  expect(window.history.length).toBe(historyLength);
  expect(window.history.state).toEqual(entry);
  unmount();
  window.history.back();
  await waitFor(() => expect(window.location.pathname + window.location.search).toBe(previous));
  window.history.forward();
  await waitFor(() => expect(window.location.href).toBe(current.href));
});

it("classifies every parameter and combines object and result filters", async () => {
  renderReport();
  await screen.findByRole("button", { name: "All 4" });
  expect(screen.getByText("Required services")).toBeTruthy();
  expect(screen.getByText("Lockout threshold").compareDocumentPosition(screen.getByText("Minimum password length")) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Deviations 1" }));
  expect(screen.queryByText("Minimum password length")).toBeNull();
  expect(screen.getByText("Lockout threshold")).toBeTruthy();
  expect(new URL(screen.getByRole("link", { name: "Export CSV" }).getAttribute("href")!, window.location.origin).searchParams.get("qualification")).toBe("failed");
  fireEvent.click(screen.getByRole("button", { name: "Passed 2" }));
  await chooseOption(screen.getByLabelText("Object type", { selector: "button" }), "password_policy");
  expect(screen.queryByText("DNS")).toBeNull();
  fireEvent.change(screen.getByRole("searchbox", { name: "Parameter or object" }), { target: { value: "no match" } });
  expect(screen.queryByText("Minimum password length")).toBeNull();
});

it("shows the reported source for an observed check", async () => {
  vi.mocked(api.reportV2Data).mockResolvedValue(result(controls.map((row) => row.row_id === "8:dc.dns"
    ? { ...row, fact_source: "DNS (SRV records)" }
    : row)));
  renderReport();
  expect(await screen.findByText("DNS (SRV records)")).toBeTruthy();
});

it("opens only the parameter named by a domain-scoped deep link", async () => {
  window.history.replaceState(null, "", "/app/report/ad.infrastructure?domain=2&row_id=7%3Apassword.minimum_length");
  renderReport();
  await screen.findByRole("table", { name: /Value history · Minimum password length/ });
  expect(screen.getAllByRole("table", { name: /Value history/ })).toHaveLength(1);
  expect(vi.mocked(api.reportV2Detail).mock.calls[0][1]).toBe("7:password.minimum_length");
});

it("expands and collapses a parameter with history from the same domain", async () => {
  renderReport();
  const toggle = await openableMatch();
  expect(api.reportV2Detail).not.toHaveBeenCalled();
  fireEvent.click(toggle);
  const history = await screen.findByRole("table", { name: "Value history · Minimum password length · example.test" });
  expect(await within(history).findByText(/14 characters/)).toBeTruthy();
  expect(vi.mocked(api.reportV2Detail).mock.calls[0][2].get("domain")).toBe("2");
  expect(toggle.getAttribute("aria-expanded")).toBe("true");
  fireEvent.click(toggle);
  expect(screen.queryByRole("table", { name: /Value history/ })).toBeNull();
});

it.each([
  { entry: "selection", locale: "en", label: "Lockout threshold", title: "Value history", loading: "Loading data…", value: "20 attempts" },
  { entry: "deep link", locale: "ru", label: "Порог блокировки", title: "История значения", loading: "Загружаем данные…", value: "20 попыток" },
] as const)("loads one lockout threshold observation from a cold $entry", async ({ entry, locale, label, title, loading, value }) => {
  const parameter = { ...controls[1], label, actual_value: 20, actual_text: "20", expected_condition: "5–10" };
  const address = "/app/report/ad.infrastructure?domain=2&period=24h";
  window.history.replaceState(null, "", entry === "deep link" ? `${address}&row_id=${encodeURIComponent(parameter.row_id)}` : address);
  setLocale(locale);
  vi.mocked(api.reportV2Data).mockImplementation(async (_, params) => result(params.get("tab") === "controls" ? [parameter] : []));
  vi.mocked(api.reportV2Detail).mockRestore();
  let sendResponse!: (response: Response) => void;
  const response = new Promise<Response>((resolve) => { sendResponse = resolve; });
  const fetchDetail = vi.fn<typeof fetch>(() => response);
  vi.stubGlobal("fetch", fetchDetail);

  renderReport();
  const toggle = await screen.findByRole("button", { name: label });
  if (entry === "selection") fireEvent.click(toggle);
  const heading = await screen.findByRole("heading", { name: `${title} · ${label} · example.test` });
  const history = within(heading.closest("section")!);
  const loadingState = { hasTable: Boolean(history.queryByRole("table")), announcement: history.queryByRole("status")?.textContent };
  expect(toggle.getAttribute("aria-expanded")).toBe("true");
  await waitFor(() => expect(fetchDetail).toHaveBeenCalledTimes(1));
  const request = new URL(String(fetchDetail.mock.calls[0][0]), window.location.origin);
  expect(request.pathname).toBe("/api/v2/reports/ad.infrastructure/rows/7%3Apassword.lockout_threshold/detail");
  expect(request.searchParams.get("domain")).toBe("2");
  expect(request.searchParams.has("row_id")).toBe(false);

  sendResponse(Response.json(result([{ row_id: 1, observed_at_utc: observed, actual_value: 20, actual_text: "20" }])));
  const table = await history.findByRole("table");
  expect(await within(table).findByRole("cell", { name: value })).toBeTruthy();
  expect(within(table).getAllByRole("row")).toHaveLength(2);
  expect(history.queryByRole("status")).toBeNull();
  expect(loadingState).toEqual({ hasTable: false, announcement: loading });
});

it("keeps a failed history distinct from a settled empty result after retry", async () => {
  vi.mocked(api.reportV2Detail).mockRejectedValueOnce(new Error("History request failed"))
    .mockResolvedValueOnce({ ...result(), state: "empty" });
  renderReport();
  fireEvent.click(await openableMatch());
  const error = await screen.findByRole("alert");
  expect(screen.queryByRole("table", { name: /Value history/ })).toBeNull();
  fireEvent.click(within(error).getByRole("button", { name: "Retry" }));
  await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
  expect(screen.queryByRole("table", { name: /Value history/ })).toBeNull();
});

it("keeps linked findings and the snapshot history reachable", async () => {
  renderReport();
  fireEvent.click(await screen.findByRole("tab", { name: "Linked findings 1" }));
  expect(await screen.findByText("Lockout threshold disabled")).toBeTruthy();
  expect(screen.getByRole("link", { name: "Open problem" }).getAttribute("href")).toContain("id=23");
  expect(screen.getByRole("tab", { name: /AD changes/ })).toBeTruthy();
  expect(vi.mocked(api.reportV2Data).mock.calls.some(([, query]) => query.get("tab") === "parameter_changes")).toBe(false);
});

it("opens check details by keyboard without moving history out of its row", async () => {
  const row = { ...controls[1], actual_value: 20, expected_condition: "5–10", authority_text: "Report rule", domain_entity_id: 42 };
  vi.mocked(api.reportV2Data).mockImplementation(async (_, params) => result(params.get("tab") === "controls" ? [row] : []));
  renderReport();
  const toggle = await screen.findByRole("button", { name: "Lockout threshold" });
  toggle.focus();
  await userEvent.keyboard("{Enter}");
  const history = await screen.findByRole("table", { name: /Value history · Lockout threshold/ });
  const details = within(history.closest("tr[data-detail]")!);
  expect(details.queryByText("5–10")).toBeNull();
  expect(screen.getByText("5–10")).toBeTruthy();
  expect(screen.getByRole("link", { name: "example.test" }).getAttribute("href")).toContain("/app/entities/42");
  expect(screen.queryByRole("complementary")).toBeNull();
  expect(details.queryByText("Report rule")).toBeNull();
  expect(details.queryByText("password.lockout_threshold")).toBeNull();
  expect(document.activeElement).toBe(toggle);
});

it("links a failed controller check to the controller that was actually checked", async () => {
  const row = { ...controls[2], actual_value: "failed", qualification: "failed", domain_id: 2,
    object_context: { dns_host_name: "dc01.example.test" }, authority: "collector_diagnostic" };
  vi.mocked(api.reportV2Data).mockImplementation(async (_, params) => result(params.get("tab") === "controls" ? [row] : []));
  renderReport();
  fireEvent.click(await screen.findByRole("button", { name: "DNS" }));
  const events = await screen.findByRole("link", { name: "Controller events" });
  const details = within(events.closest("tr[data-detail]")!);
  const controller = details.getByRole("link", { name: "dc01.example.test" });
  const target = new URL(controller.getAttribute("href")!, window.location.origin);
  expect(target.pathname).toBe("/app/entities/8");
  expect(target.searchParams.get("return_to")).toContain("domain=2");
  expect(events.getAttribute("href")).toContain("domain=2");
});

it("lists distinct confirmed SPN owners in their own domain and snapshot", async () => {
  const owner = { domain_id: 2, run_id: "run-a", spn: "HTTP/svc.example.test", normalized_spn: "http/svc.example.test", owner_count: 2, observed_at_utc: observed };
  vi.mocked(api.reportV2Data).mockImplementation(async (_, params) => params.get("tab") === "spn_collisions"
    ? { ...result([], { spn_collisions: [
      { ...owner, entity_id: 42, entity_name: "account-a" },
      { ...owner, entity_id: 42, entity_name: "account-a" },
      { ...owner, entity_id: 43, entity_name: "account-b" },
      { ...owner, entity_id: 52, entity_name: "other-domain", domain_id: 5 },
      { ...owner, entity_id: 62, entity_name: "other-run", run_id: "run-b" },
    ] }), state: "partial" }
    : result(params.get("tab") === "controls" ? controls : []));
  renderReport();
  fireEvent.click(await screen.findByRole("tab", { name: "SPN collisions 4" }));
  const table = await screen.findByRole("table", { name: "SPN collisions" });
  const rows = within(table).getAllByRole("row").slice(1);
  expect(rows).toHaveLength(4);
  const links = rows.map((row) => within(row).getByRole("link"));
  expect(links.map((link) => link.getAttribute("href")?.split("?")[0])).toEqual(
    ["/app/entities/42", "/app/entities/43", "/app/entities/52", "/app/entities/62"]);
});

it("keeps existing history after a final empty page and drops the stale continuation", async () => {
  vi.mocked(api.reportV2Detail)
    .mockResolvedValueOnce({ ...result([{ row_id: 1, actual_value: 16, observed_at_utc: observed }]), has_more: true, next_cursor: "1" })
    .mockResolvedValueOnce({ ...result(), state: "empty", has_more: true, next_cursor: "1" });
  renderReport();
  fireEvent.click(await openableMatch());
  const historyHeading = await screen.findByRole("heading", { name: /Value history · Minimum password length/ });
  const history = within(historyHeading.closest("section")!);
  const more = await history.findByRole("button", { name: "Show more" });
  fireEvent.click(more);
  await waitFor(() => expect(history.queryByRole("button", { name: "Show more" })).toBeNull());
  expect(history.getByRole("cell", { name: "16 characters" })).toBeTruthy();
  expect(vi.mocked(api.reportV2Detail).mock.calls[1][2].get("cursor")).toBe("1");
});

it("shows an unavailable history as a recoverable failure", async () => {
  vi.mocked(api.reportV2Detail).mockRejectedValueOnce(new ApiResponseError(503, "report_read_timeout"))
    .mockResolvedValueOnce({ ...result(), state: "empty" });
  renderReport();
  fireEvent.click(await openableMatch());
  const unavailable = await screen.findByRole("alert");
  expect(unavailable.textContent).toContain("Could not load value history");
  fireEvent.click(within(unavailable).getByRole("button", { name: "Retry" }));
  await waitFor(() => expect(screen.queryByRole("alert")).toBeNull());
  expect(screen.queryByRole("table", { name: /Value history/ })).toBeNull();
});

it("hides a deep-linked check and its history when the domain is denied", async () => {
  window.history.replaceState(null, "", "/app/report/ad.infrastructure?domain=5&view=all&row_id=7%3Apassword.lockout_threshold");
  vi.mocked(api.reportV2Data).mockImplementation(async (_, params) => params.get("tab") === "controls"
    ? { ...result([controls[1]]), state: "denied" }
    : result());
  renderReport();
  await screen.findByRole("link", { name: "My access" });
  expect(screen.queryByRole("button", { name: "Lockout threshold" })).toBeNull();
  expect(screen.queryByRole("complementary", { name: "Lockout threshold" })).toBeNull();
  expect(api.reportV2Detail).not.toHaveBeenCalled();
});

it("preserves confirmed history while retrying an unavailable continuation", async () => {
  const firstPage = { ...result([{ row_id: 1, actual_value: 16, observed_at_utc: observed }]), state: "partial" as const, has_more: true, next_cursor: "1" };
  vi.mocked(api.reportV2Detail).mockResolvedValueOnce(firstPage)
    .mockRejectedValueOnce(new ApiResponseError(503, "report_read_timeout"))
    .mockResolvedValueOnce(result([{ row_id: 2, actual_value: 14, observed_at_utc: "2026-11-09T04:20:00Z" }]));
  renderReport();
  fireEvent.click(await openableMatch());
  fireEvent.click(await screen.findByRole("button", { name: "Show more" }));
  const failure = await screen.findByRole("alert");
  const history = screen.getByRole("table", { name: /Value history · Minimum password length/ });
  expect(within(history).getByRole("cell", { name: "16 characters" })).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Show more" })).toBeNull();
  fireEvent.click(within(failure).getByRole("button", { name: "Retry" }));
  expect(await within(history).findByRole("cell", { name: "14 characters" })).toBeTruthy();
  expect(vi.mocked(api.reportV2Detail).mock.calls.map(([, , query]) => query.get("cursor"))).toEqual([null, "1", "1"]);
});

it("keeps unassessed observations in the five-column table and filters replication by result", async () => {
  vi.mocked(api.reportV2Data).mockImplementation(async (_, params) => params.get("tab") === "controls" ? result([
    ...controls,
    { row_id: "9:replication.result_code", label: "Replication result", entity_type: "replication_link",
      category: "replication", entity_name: "DC-02 → DC-01", source_section: "domain_health",
      actual_value: 1722, actual_text: "1722", qualification: "failed", observed_at_utc: observed,
      object_context: { last_replication_attempt_utc: "2026-11-22T01:43:00Z" },
      context: [
        { code: "naming_context", label: "Directory partition", value: "DC=example,DC=test" },
        { code: "last_replication_attempt_utc", label: "Last attempt", value: "2026-11-22T01:43:00Z" },
      ] },
    { row_id: "10:replication.result_code", label: "Other replication result", entity_type: "replication_link",
      category: "replication", actual_value: null, qualification: "not_evaluated" },
  ]) : result());
  renderReport();
  const table = await screen.findByRole("table", { name: "Parameters" });
  expect(within(table).getAllByRole("columnheader").map((header) => header.textContent)).toEqual(
    ["Check", "Object", "Actual", "Expected", "Source"]);
  const unassessed = within(table).getByRole("button", { name: "Required services" });
  expect(unassessed.getAttribute("aria-description")).toBe("Not assessed");
  expect(within(unassessed.closest("tr")!).getAllByRole("cell")[2].textContent).toBe("Not collected");
  fireEvent.click(unassessed);
  expect(api.reportV2Detail).not.toHaveBeenCalled();
  fireEvent.click(within(table).getByRole("button", { name: "Replication result" }));
  expect(within(table).getByText(/8:45 AM/, { selector: "dd" })).toBeTruthy();
  expect(within(table).getByText(/8:43 AM/, { selector: "dd" })).toBeTruthy();
  expect(within(table).getByText("DC=example,DC=test", { selector: "dd" }).closest("details")?.open).toBe(false);
  await chooseOption(screen.getByLabelText("Category", { selector: "button" }), "replication");
  expect(within(table).getAllByText("Replication neighbor metadata").length).toBeGreaterThan(0);
  expect(within(table).getByText("Other replication result")).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Passed 0" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Not assessed 1" }));
  expect(within(table).getByText("Other replication result")).toBeTruthy();
  expect(within(table).queryByText("Replication result")).toBeNull();
  expect(new URLSearchParams(window.location.search).get("domain")).toBe("2");
});

it("keeps the Parameters filter when returning from partial privileged membership history", async () => {
  vi.mocked(api.reportV2Data).mockImplementation(async (_, params) => {
    if (params.get("tab") === "privileged_changes") return {
      ...result([], { privileged_changes: [{ row_id: "1:added", entity_id: 42, group_id: 52, kind: "added", observed_at_utc: observed }] }),
      state: "partial",
    };
    return result(params.get("tab") === "controls" ? controls : []);
  });
  renderReport();
  fireEvent.click(await screen.findByRole("button", { name: "Deviations 1" }));
  fireEvent.click(screen.getByRole("tab", { name: "AD changes" }));
  await chooseOption(await screen.findByLabelText("AD changes", { selector: "button" }), "privileged_changes");
  const history = await screen.findByRole("table", { name: "Privileged membership" });
  expect(within(history).getByRole("link", { name: "42" }).getAttribute("href")).toContain("/app/entities/42");
  expect(within(history).getByRole("link", { name: "52" })).toBeTruthy();
  expect(vi.mocked(api.reportV2Data).mock.calls.some(([, params]) => params.get("tab") === "privileged_changes"
    && params.get("period") === "24h" && params.get("domain") === "2")).toBe(true);
  fireEvent.click(screen.getByRole("tab", { name: /Parameters/ }));
  expect(screen.getByRole("button", { name: "Deviations 1", pressed: true })).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Minimum password length" })).toBeNull();
});

it("names the missing portion of an empty privileged membership period", async () => {
  window.history.replaceState(null, "", "/app/report/ad.infrastructure?domain=2&tab=privileged_changes");
  vi.mocked(api.reportV2Data).mockImplementation(async (_, params) => params.get("tab") === "privileged_changes"
    ? { ...result([], { privileged_changes: [] }), state: "partial" }
    : result(params.get("tab") === "controls" ? controls : []));
  renderReport();
  expect(await screen.findByText("No changes observed in the available part of the selected period")).toBeTruthy();
  expect(screen.queryByRole("table", { name: "Privileged membership" })).toBeNull();
});
