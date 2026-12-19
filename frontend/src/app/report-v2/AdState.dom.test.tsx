// @vitest-environment jsdom
import { chooseOption } from "../../../tests/select-option";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import definitions from "../../../../server-dotnet/src/Sli.Server/Ad/report-definitions.json";
import { api } from "../../api/client";
import type { ReportDefinitionDto, ReportResultDto } from "../../api/report-v2-types";
import { localeRuntime, setLocale } from "../../i18n";
import * as appContext from "../App";
import { ReportRenderer } from "./ReportRenderer";

const dnsBasis = {
  source: "microsoft", title: "Microsoft Learn: Verify that SRV DNS records have been created",
  url: "https://learn.microsoft.com/en-us/troubleshoot/windows-server/networking/verify-srv-dns-records-have-been-created",
  excerpt: "Active Directory creates its SRV records in the following folders",
};
const dnsFailure = {
  domain_name: "example.test", actual_value: "failed", qualification: "failed", expected_condition: "Контроллер зарегистрирован в DNS",
  basis: dnsBasis, finding: "DNS не возвращает запись _ldap._tcp.dc._msdcs.example.test для dc01.example.test.",
  threat: "Компьютеры домена не находят контроллер: вход в домен и групповые политики не работают.",
  action: "На dc01 выполните nltest /dsregdns, затем проверьте запись: nslookup -type=SRV _ldap._tcp.dc._msdcs.example.test.",
};

const definition = definitions["ad.infrastructure"].declaration as unknown as ReportDefinitionDto;
const observed = "2026-11-22T01:45:00Z";
const controls = [
  { row_id: "7:password.minimum_length", control_id: "password.minimum_length", label: "Minimum password length", entity_id: 7, entity_type: "password_policy", domain_name: "example.test", actual_value: 16, actual_text: "16", expected_condition: "≥ 14 characters", qualification: "passed", observed_at_utc: observed },
  { row_id: "7:password.lockout_threshold", control_id: "password.lockout_threshold", label: "Lockout threshold", entity_id: 7, entity_type: "password_policy", domain_name: "example.test", actual_value: 0, actual_text: "0", qualification: "failed", observed_at_utc: observed },
  { row_id: "8:dc.dns", control_id: "dc.dns", label: "DNS", entity_id: 8, entity_type: "domain_controller", entity_name: "dc01.example.test", actual_value: "passed", actual_text: "Passed", qualification: "passed", observed_at_utc: observed },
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
  vi.spyOn(api, "reportV2Detail");
});

afterEach(() => { cleanup(); setLocale("ru"); vi.restoreAllMocks(); vi.unstubAllGlobals(); });

function renderReport() {
  return render(<QueryClientProvider client={new QueryClient()}><ReportRenderer reportKey={definition.key}/></QueryClientProvider>);
}

it.each([
  ["en", 1, "1 day"], ["en", "70", "70 days"], ["ru", 21, "21 день"], ["ru", 2, "2 дня"],
  ["ru", 70, "70 дней"], ["en", null, "Not collected"],
] as const)("formats krbtgt password age in %s for %s", async (locale, value, expected) => {
  setLocale(locale);
  vi.mocked(api.reportV2Data).mockResolvedValue(result([{ ...controls[1], control_id: "domain.krbtgt",
    label: "krbtgt", actual_value: value, actual_text: String(value) }]));
  renderReport();
  const row = (await screen.findByRole("button", { name: "krbtgt" })).closest("tr")!;
  expect(row.textContent).toContain(expected);
});

it("opens the full deviations filter from the remaining count", async () => {
  const failures = Array.from({ length: 7 }, (_, i) => ({ ...controls[1], row_id: String(i), label: "Check " + i }));
  vi.mocked(api.reportV2Data).mockResolvedValue(result([...failures, controls[0]]));
  renderReport();
  const more = await screen.findByRole("button", { name: "2 more" });
  expect(within(more.closest("section")!).getByText(/Check 4/)).toBeTruthy();
  expect(screen.queryByText(/Click a controller/)).toBeNull();
  fireEvent.click(more);
  expect(screen.queryByText("Minimum password length")).toBeNull();
  expect(screen.getByRole("button", { name: "Check 6" })).toBeTruthy();
});

it("keeps an unknown DC build neutral and filters patch failures by controller", async () => {
  const kbUrl = "https://support.example.test/en-us/help/0000001";
  const row = { control_id: "dc.security_updates", label: "Domain controller security updates", entity_type: "domain_controller", category: "domain_controllers" };
  vi.mocked(api.reportV2Data).mockResolvedValue(result([
    { ...row, row_id: "1:dc.security_updates", entity_name: "dc01.example.test", qualification: "failed",
      actual_value: "20348.999 · 2026-11-01", actual_text: "20348.999 · 2026-11-01", expected_condition: "≥ 20348.1000 (KB0000001)",
      severity: "high", finding: "Security update KB0000001 is not installed",
      basis: { title: "Microsoft KB0000001", url: kbUrl, excerpt: "OS Build 20348.1000" } },
    { ...row, row_id: "2:dc.security_updates", entity_name: "dc02.example.test", qualification: "not_evaluated",
      actual_value: "—", actual_text: "—", expected_condition: "—" },
  ]));
  renderReport();
  const unknown = (await screen.findByText("dc02.example.test")).closest("tr")!;
  expect(within(unknown).getAllByRole("cell")[2].textContent).toBe("—");
  const failed = screen.getByText("dc01.example.test").closest("tr")!;
  expect(within(failed).getByText("20348.999 · 2026-11-01")).toBeTruthy();
  expect(within(failed).getByText("≥ 20348.1000 (KB0000001)")).toBeTruthy();
  await userEvent.click(screen.getByRole("button", { name: /Deviations|Failed/ }));
  expect(screen.queryByText("dc02.example.test")).toBeNull();
  expect(screen.getByText("dc01.example.test")).toBeTruthy();
  await userEvent.click(within(failed).getByRole("button", { name: row.label }));
  expect(await screen.findByText("Security update KB0000001 is not installed")).toBeTruthy();
  expect(screen.getByText("High")).toBeTruthy();
  expect(screen.getByRole("link", { name: "Microsoft KB0000001" }).getAttribute("href")).toBe(kbUrl);
});

it.each(["partial", "stale"] as const)("shows AD deviations and observation time without a %s snapshot note", async (state) => {
  vi.mocked(api.reportV2Data).mockImplementation(async (_, params) => params.get("tab") === "controls"
    ? { ...result(controls), state, coverage: { observed_at_utc: observed } }
    : result());
  const { container } = renderReport();
  const check = await screen.findByRole("button", { name: "Lockout threshold" });
  expect(check.closest("table")).toBe(screen.getByRole("table", { name: "Parameters" }));
  const header = container.querySelector("header")!;
  const time = within(header).getByText(/^AD data as of /);
  expect(time.getAttribute("datetime")).toBe(new Date(observed).toISOString());
  expect(header.textContent).not.toMatch(/Incomplete data|Data is stale/);
  expect(header.querySelector(".sli-ds-header__snapshot-status")).toBeNull();
});

it("translates LDAP and replication facts and shows observed quota without a requirement", async () => {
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
  const quota = screen.getByRole("button", { name: "Computer account quota" });
  expect(within(quota.closest("tr")!).getAllByRole("cell").at(-1)?.textContent).toBe("—");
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
  expect(screen.getByText(/^AD data as of /).closest("header")).toBeTruthy();
  expect(screen.getByText("OS version")).toBeTruthy();
});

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
  expect(await screen.findByRole("dialog", { name: /Lockout threshold · example.test/ })).toBeTruthy();
  expect(api.reportV2Detail).not.toHaveBeenCalled();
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
  const exportLink = screen.getByRole("link", { name: "Export CSV" });
  expect(exportLink.textContent).toBe("CSV");
  expect(exportLink.getAttribute("title")).toBe("Export CSV");
  expect(new URL(exportLink.getAttribute("href")!, window.location.origin).searchParams.get("qualification")).toBe("failed");
  fireEvent.click(screen.getByRole("button", { name: "Passed 2" }));
  await chooseOption(screen.getByLabelText("Object type", { selector: "button" }), "password_policy");
  expect(screen.queryByText("DNS")).toBeNull();
  fireEvent.change(screen.getByRole("searchbox", { name: "Parameter or object" }), { target: { value: "no match" } });
  expect(screen.queryByText("Minimum password length")).toBeNull();
});

it("opens the DNS panel beside the four-column table and keeps the selected check in the URL", async () => {
  setLocale("ru");
  vi.mocked(api.reportV2Data).mockImplementation(async (_, params) => result(params.get("tab") === "controls" ? [{
    ...controls[2], ...dnsFailure, context: [{ code: "distinguished_name", label: "DN", value: "DC=example,DC=test" }],
  }] : []));
  renderReport();
  const toggle = await screen.findByRole("button", { name: "DNS" });
  const table = screen.getByRole("table", { name: "Параметры" });
  expect(within(table).getAllByRole("columnheader").map((header) => header.textContent)).toEqual(
    ["Проверка", "Объект", "Факт", "Требование"]);
  expect(within(table).getByText("Нет записи в DNS")).toBeTruthy();
  fireEvent.click(within(table).getByRole("cell", { name: "Нет записи в DNS" }));
  const panel = await screen.findByRole("dialog", { name: "DNS · dc01.example.test" });
  expect(panel.getAttribute("aria-modal")).toBe("true");
  expect(table.closest(".sli-ds-report__side")).toBeNull();
  expect(panel.textContent).not.toContain(dnsBasis.excerpt);
  expect(table.contains(panel)).toBe(false);
  expect(toggle.closest("tr")?.hasAttribute("data-selected")).toBe(true);
  expect(within(panel).getAllByRole("heading", { level: 3 }).map((heading) => heading.textContent)).toEqual(
    ["Что найдено", "Чем грозит", "Что сделать", "Требование"]);
  expect(within(panel).getByText(dnsFailure.finding)).toBeTruthy();
  expect(within(panel).getByText(/Active Directory создаёт свои SRV-записи/)).toBeTruthy();
  expect(within(panel).getByRole("link", { name: dnsBasis.title }).getAttribute("href")).toBe(dnsBasis.url);
  expect(within(panel).getByRole("link", { name: dnsBasis.title }).getAttribute("rel")).toBe("noopener noreferrer");
  const card = new URL(within(panel).getByRole("link", { name: "Карточка dc01.example.test" }).getAttribute("href")!, window.location.origin);
  expect(card.pathname).toBe("/app/entities/8");
  expect(card.searchParams.get("return_to")).toContain("row_id=");
  expect(new URLSearchParams(window.location.search).get("row_id")).toBe(controls[2].row_id);
  expect(screen.queryByText("Исходные данные")).toBeNull();
  expect(screen.queryByText("DC=example,DC=test")).toBeNull();

  await userEvent.keyboard("{Escape}");
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(new URLSearchParams(window.location.search).has("row_id")).toBe(false);
});

it("opens the passed check from its URL and only shows its requirement", async () => {
  setLocale("ru");
  window.history.replaceState(null, "", "/app/report/ad.infrastructure?domain=2&row_id=7%3Apassword.minimum_length");
  renderReport();
  const panel = await screen.findByRole("dialog", { name: "Minimum password length · example.test" });
  expect(within(panel).getByRole("heading", { name: "Требование" })).toBeTruthy();
  expect(within(panel).queryByText("Что сделать")).toBeNull();
  expect(within(panel).queryByText("Что найдено")).toBeNull();
  expect(within(panel).queryByRole("link")).toBeNull();
  fireEvent.click(within(panel).getByRole("button"));
  expect(screen.queryByRole("dialog")).toBeNull();
});

it("shows only the fact without a requirement and suppresses an unsafe source URL", async () => {
  const rows = [
    { ...controls[0], qualification: "policy_not_defined", authority: "not_defined" },
    { ...controls[2], basis: { ...dnsBasis, url: "http://learn.microsoft.com/" }, expected_condition: "Controller is registered in DNS" },
  ];
  vi.mocked(api.reportV2Data).mockImplementation(async (_, params) => result(params.get("tab") === "controls" ? rows : []));
  renderReport();
  fireEvent.click(await screen.findByRole("button", { name: "Minimum password length" }));
  let panel = await screen.findByRole("dialog");
  expect(within(panel).getByText("16 characters")).toBeTruthy();
  expect(within(panel).queryByText("Requirement")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "DNS" }));
  panel = await screen.findByRole("dialog", { name: "DNS · dc01.example.test" });
  expect(within(panel).queryByRole("link", { name: dnsBasis.title })).toBeNull();
});

it("keeps linked findings and the snapshot history reachable", async () => {
  renderReport();
  fireEvent.click(await screen.findByRole("tab", { name: "Linked findings 1" }));
  expect(await screen.findByText("Lockout threshold disabled")).toBeTruthy();
  expect(screen.getByRole("link", { name: "Open problem" }).getAttribute("href")).toContain("id=23");
  expect(screen.getByRole("tab", { name: /AD changes/ })).toBeTruthy();
  expect(vi.mocked(api.reportV2Data).mock.calls.some(([, query]) => query.get("tab") === "parameter_changes")).toBe(false);
});

it("opens and closes the check panel by keyboard", async () => {
  renderReport();
  const toggle = await screen.findByRole("button", { name: "Lockout threshold" });
  toggle.focus();
  await userEvent.keyboard("{Enter}");
  expect(await screen.findByRole("dialog", { name: "Lockout threshold · example.test" })).toBeTruthy();
  expect(toggle.getAttribute("aria-expanded")).toBe("true");
  await userEvent.keyboard("{Escape}");
  expect(screen.queryByRole("dialog")).toBeNull();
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

it("hides a deep-linked check and its history when the domain is denied", async () => {
  window.history.replaceState(null, "", "/app/report/ad.infrastructure?domain=5&view=all&row_id=7%3Apassword.lockout_threshold");
  vi.mocked(api.reportV2Data).mockImplementation(async (_, params) => params.get("tab") === "controls"
    ? { ...result([controls[1]]), state: "denied" }
    : result());
  renderReport();
  await screen.findByRole("link", { name: "My access" });
  expect(screen.queryByRole("button", { name: "Lockout threshold" })).toBeNull();
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(api.reportV2Detail).not.toHaveBeenCalled();
});

it("keeps unassessed observations in the table and filters replication by result", async () => {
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
    ["Check", "Object", "Fact", "Requirement"]);
  const unassessed = within(table).getByRole("button", { name: "Required services" });
  expect(unassessed.getAttribute("aria-description")).toBe("Not assessed");
  expect(within(unassessed.closest("tr")!).getAllByRole("cell")[2].textContent).toBe("Not collected");
  fireEvent.click(unassessed);
  expect(api.reportV2Detail).not.toHaveBeenCalled();
  fireEvent.click(within(table).getByRole("button", { name: "Replication result" }));
  expect(screen.queryByText("DC=example,DC=test")).toBeNull();
  await chooseOption(screen.getByLabelText("Category", { selector: "button" }), "replication");
  expect(screen.queryByRole("dialog")).toBeNull();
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

it.each(["replication_events", "ldap_audit", "ntlm_events", "dpapi_activity"])("shows just the empty result when %s has no visible observations", async tab => {
  window.history.replaceState(null, "", `/app/report/ad.infrastructure?domain=2&tab=${tab}`);
  vi.mocked(api.reportV2Data).mockImplementation(async (_, params) => params.get("tab") === tab
    ? { ...result([], { [tab]: [] }), state: "partial", coverage: { scope_limited: true } }
    : result(controls));
  renderReport();
  expect(await screen.findByText(/No (replication events|LDAP observations|NTLM observations|DPAPI records)/)).toBeTruthy();
  expect(screen.queryByText(/The report covers sources/)).toBeNull();
  expect(screen.queryByRole("table")).toBeNull();
});

it("shows replication observations separately from current checks and only loads them on demand", async () => {
  setLocale("ru");
  const observations = [
    { row_id: "1", controller: "dc2.example.test", category: "error", event_id: 2087, observation: "2087", occurrences: 12506, observed_at_utc: observed },
    { row_id: "2", controller: "dc3.example.test", domain_name: "example.test", category: "warning", event_id: 2088, observation: "2088", occurrences: 1, observed_at_utc: observed },
    { row_id: "3", controller: "dc2.example.test", category: "information", event_id: 4930, observation: "source_changed", occurrences: 1, observed_at_utc: observed },
    { row_id: "4", controller: "dc2.example.test", category: "error", event_id: 4012, observation: "sysvol_stale", occurrences: 2, observed_at_utc: observed },
    { row_id: "5", controller: "dc2.example.test", category: "information", event_id: 4602, observation: "4602", occurrences: 2, observed_at_utc: observed },
    { row_id: "6", controller: "dc2.example.test", category: "information", event_id: 4604, observation: "4604", occurrences: 2, observed_at_utc: observed },
  ];
  vi.mocked(api.reportV2Data).mockImplementation(async (_, params) => params.get("tab") === "replication_events"
    ? { ...result([], { replication_events: params.get("period") === "30d" ? [] : observations }),
      state: "partial", coverage: { policy_incomplete: true } } : result(controls));
  renderReport();
  const tab = await screen.findByRole("tab", { name: "Репликация" });
  expect(vi.mocked(api.reportV2Data).mock.calls.some(([, p]) => p.get("tab") === "replication_events")).toBe(false);
  await userEvent.click(tab);
  expect(await screen.findByText("Ошибка DNS помешала репликации")).toBeTruthy();
  for (const event of observations) expect(screen.getByText(String(event.event_id))).toBeTruthy();
  expect(screen.getByText(/^12\s506$/u)).toBeTruthy();
  expect(screen.getByText("Репликация прошла после ошибки DNS")).toBeTruthy();
  expect(screen.getByText("Изменены параметры источника репликации")).toBeTruthy();
  expect(within(screen.getByText("DFSR завершила начальную синхронизацию SYSVOL").closest("tr")!).getByText("Сведения")).toBeTruthy();
  expect(within(screen.getByText("DFSR инициализировала SYSVOL").closest("tr")!).getByText("Сведения")).toBeTruthy();
  expect(screen.getByText(/DFSR остановила репликацию SYSVOL/)).toBeTruthy();
  expect(screen.queryByText(/Сбор событий репликации может быть неполным/)).toBeNull();
  const table = screen.getByRole("table", { name: "Репликация" });
  expect(table.closest("[data-wrap]")?.getAttribute("data-wrap")).toBe("words");
  expect(within(table).getByText("dc3.example.test")).toBeTruthy();
  expect(within(table).getByText("example.test")).toBeTruthy();
  expect(screen.getByRole("link", { name: /CSV/ }).getAttribute("href")).toContain("tab=replication_events");
  expect(window.location.search).toContain("tab=replication_events");
  expect(window.location.search).toContain("domain=2");
  await chooseOption(screen.getByLabelText("Период", { selector: "button" }), "30d");
  expect(await screen.findByText(/нет событий репликации/)).toBeTruthy();
});

it("opens LDAP observations on demand and keeps missing diagnostics separate from historical counts", async () => {
  setLocale("ru");
  const insecure = { row_id: "1", client_ip: "192.0.2.14", event_id: 2889, observation: "unsigned_sasl", occurrences: 2, observed_at_utc: observed };
  const compat = { row_id: "2", event_id: 3075, observation: "cbt_missing_compat", occurrences: 1, observed_at_utc: observed };
  vi.mocked(api.reportV2Data).mockImplementation(async (_, params) => params.get("tab") === "ldap_audit"
    ? { ...result([], { ldap_audit: params.get("period") === "30d" ? [] : [insecure, compat] }),
      state: "partial", coverage: { policy_incomplete: true, ldap_sources: [{ controller: "dc.example.test", state: "logging_low", level: 1 }] } }
    : result(controls));
  renderReport();
  const tab = await screen.findByRole("tab", { name: "Аудит LDAP" });
  expect(within(tab).getByText("LDAP").getAttribute("aria-hidden")).toBe("true");
  expect(vi.mocked(api.reportV2Data).mock.calls.some(([, p]) => p.get("tab") === "ldap_audit")).toBe(false);
  await userEvent.click(tab);
  const table = await screen.findByRole("table", { name: "Аудит LDAP" });
  expect(within(table).getByText("192.0.2.14")).toBeTruthy();
  expect(within(table).getByText("SASL-привязка без подписи")).toBeTruthy();
  expect(within(table).getByText("Совместимость: CBT отсутствует")).toBeTruthy();
  expect(screen.queryByText(/Текущие настройки сбора или диагностики подтверждены не для всех доступных контроллеров/)).toBeNull();
  expect(screen.queryByRole("link", { name: /CSV|Аудит Windows/ })).toBeNull();
  expect(screen.queryByText(/dc.example.test · уровень диагностики ниже 2/)).toBeNull();
  expect(screen.queryByText("Получено записей за период — 3.")).toBeNull();
  expect(screen.queryByText(/16 LDAP Interface Events/)).toBeNull();
  await chooseOption(screen.getByLabelText("Период", { selector: "button" }), "30d");
  expect(await screen.findByText("За выбранный период не получено наблюдений LDAP.")).toBeTruthy();
});

it("loads NTLM by request and keeps four signing states distinct from event level", async () => {
  setLocale("ru");
  const events = ["negotiated", "absent", "unparsed", "not_available"].map((signing, i) => ({
    row_id: String(i), client: "ws.example.test", target: "server.example.test", controller: "dc.example.test",
    event_id: [4023, 4022, 4032, 8004][i], observation: ["receiving_server", "receiving_server", "server_dc", "domain"][i],
    signing, occurrences: 1, observed_at_utc: observed,
  }));
  vi.mocked(api.reportV2Data).mockImplementation(async (_, params) => params.get("tab") === "ntlm_events"
    ? { ...result([], { ntlm_events: events }), state: "partial", coverage: { policy_incomplete: true } } : result(controls));
  renderReport();
  const tab = await screen.findByRole("tab", { name: "NTLM" });
  expect(vi.mocked(api.reportV2Data).mock.calls.some(([, p]) => p.get("tab") === "ntlm_events")).toBe(false);
  await userEvent.click(tab);
  expect(await screen.findByText("SIGN согласован")).toBeTruthy();
  expect(screen.getAllByText("Приём на контроллере")).toHaveLength(2);
  for (const state of ["SIGN отсутствует", "Флаги не разобраны", "Нет покрытия", "4023", "8004"])
    expect(screen.getByText(state)).toBeTruthy();
  expect(screen.queryByText(/Покрытие неполное/)).toBeNull();
  expect(screen.getByRole("link", { name: /CSV/ }).getAttribute("href")).toContain("tab=ntlm_events");
});

it("omits NTLM collection details even for administrators", async () => {
  setLocale("ru");
  vi.spyOn(appContext, "useEffectiveAccess").mockReturnValue({ capabilities: ["access.manage"], subject: { coarse_role: "admin" } } as ReturnType<typeof appContext.useEffectiveAccess>);
  const id = "d12d0459-eed3-471c-92ae-142bf03234c7";
  vi.mocked(api.reportV2Data).mockImplementation(async (_, params) => params.get("tab") === "ntlm_events"
    ? { ...result([], { ntlm_events: [{ row_id: "1", client: "pc.example.test", target: "peer.example.test",
      controller: "dc.example.test", event_id: 8004, observation: "domain", signing: "not_available", occurrences: 8, observed_at_utc: observed }] }),
      state: "partial", coverage: { policy_incomplete: true, ntlm_sources: [
        { controller: "dc.example.test", agent_id: id, state: "stale" },
        { controller: "dc2.example.test", state: "channel_disabled", channel_enabled: false, checked_at: observed },
      ] } }
    : result(controls));
  renderReport();
  await userEvent.click(await screen.findByRole("tab", { name: "NTLM" }));
  expect(await screen.findByText("peer.example.test")).toBeTruthy();
  expect(screen.queryByRole("link", { name: /Аудит Windows/ })).toBeNull();
  expect(screen.queryByText(/Текущее состояние сбора/)).toBeNull();
});

it("opens scoped DPAPI counts without export, names, event links or an attribution claim", async () => {
  setLocale("ru");
  const records = ["audit_success", "audit_failure", "unknown"].map((outcome, i) => ({
    row_id: String(i), hour_utc: observed, event_id: i === 0 ? 4692 : 4693, outcome, occurrences: i + 1,
  }));
  vi.mocked(api.reportV2Data).mockImplementation(async (_, params) => params.get("tab") === "dpapi_activity"
    ? result([], { dpapi_activity: records }) : result(controls));
  renderReport();
  const tab = await screen.findByRole("tab", { name: "DPAPI" });
  expect(vi.mocked(api.reportV2Data).mock.calls.some(([, p]) => p.get("tab") === "dpapi_activity")).toBe(false);
  await userEvent.click(tab);
  const table = await screen.findByRole("table", { name: "DPAPI" });
  for (const label of ["4692 · Резервное копирование", "Успех", "Отказ", "Не определена"])
    expect(within(table).getByText(label)).toBeTruthy();
  expect(within(table).queryByRole("link")).toBeNull();
  expect(screen.queryByRole("link", { name: /CSV|Аудит Windows/ })).toBeNull();
  expect(screen.queryByText("Что подтверждают эти записи")).toBeNull();
  expect(screen.queryByText(/Чтение резервного ключа домена выявляется отдельно по событию 4662/)).toBeNull();
});
