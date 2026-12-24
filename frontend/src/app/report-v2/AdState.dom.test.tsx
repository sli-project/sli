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
  vi.spyOn(api, "reportV2Data").mockResolvedValue(result(controls));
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

it("opens the failed population and counts every visible qualification", async () => {
  window.history.replaceState(null, "", "/app/report/ad.infrastructure?domain=2&qualification=failed");
  const rows = Array.from({ length: 24 }, (_, index) => ({
    ...controls[2], row_id: String(index), qualification: index < 6 ? "failed"
      : index === 6 ? "not_evaluated" : index === 7 ? "policy_not_defined" : "passed",
  }));
  vi.mocked(api.reportV2Data).mockResolvedValue(result([...rows,
    { ...controls[3], control_id: "domain.ldap_channel_binding", actual_value: "UNKNOWN" }]));
  renderReport();
  const failed = await screen.findByRole("button", { name: /^(Deviations|Failed) 6$/ });
  expect(failed.getAttribute("aria-pressed")).toBe("true");
  expect(screen.getByRole("button", { name: "All 24" })).toBeTruthy();
  expect(screen.getAllByRole("button", { name: "Controller registration in DNS" })).toHaveLength(6);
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
  expect(screen.queryByRole("tablist")).toBeNull();
  expect(screen.getByText(/^AD data as of /).closest("header")).toBeTruthy();
  expect(screen.getByText("OS version")).toBeTruthy();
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
  expect(screen.queryByText("Controller registration in DNS")).toBeNull();
  fireEvent.change(screen.getByRole("searchbox", { name: "Parameter or object" }), { target: { value: "no match" } });
  expect(screen.queryByText("Minimum password length")).toBeNull();
});

it("opens the DNS panel beside the four-column table and keeps the selected check in the URL", async () => {
  setLocale("ru");
  vi.mocked(api.reportV2Data).mockImplementation(async (_, params) => result(params.get("tab") === "controls" ? [{
    ...controls[2], ...dnsFailure, context: [{ code: "distinguished_name", label: "DN", value: "DC=example,DC=test" }],
  }] : []));
  renderReport();
  const toggle = await screen.findByRole("button", { name: "Регистрация контроллера в DNS" });
  const table = screen.getByRole("table", { name: "Параметры" });
  expect(within(table).getAllByRole("columnheader").map((header) => header.textContent)).toEqual(
    ["Проверка", "Объект", "Факт", "Требование"]);
  expect(within(table).getByText("Нет записи в DNS")).toBeTruthy();
  fireEvent.click(within(table).getByRole("cell", { name: "Нет записи в DNS" }));
  const panel = await screen.findByRole("dialog", { name: "Регистрация контроллера в DNS · dc01.example.test" });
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
  fireEvent.click(screen.getByRole("button", { name: "Controller registration in DNS" }));
  panel = await screen.findByRole("dialog", { name: "Controller registration in DNS · dc01.example.test" });
  expect(within(panel).queryByRole("link", { name: dnsBasis.title })).toBeNull();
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
    { row_id: "9:replication.pair", control_id: "replication.pair", label: "Replication", entity_type: "replication_link",
      category: "replication", entity_name: "DC-02 → DC-01", actual_value: "never", actual_text: "Never succeeded", qualification: "failed" },
    { row_id: "10:replication.pair", control_id: "replication.pair", label: "Replication", entity_type: "replication_link",
      category: "replication", entity_name: "DC-01 → DC-02", actual_value: "success", last_success_utc: "2026-12-22T10:46:00Z",
      qualification: "not_evaluated" },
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
  fireEvent.click(within(table).getByText("Never succeeded"));
  expect(screen.queryByText("DC=example,DC=test")).toBeNull();
  await chooseOption(screen.getByLabelText("Category", { selector: "button" }), "replication");
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(within(table).getByText("22.12, 17:46")).toBeTruthy();
  expect(screen.queryByRole("button", { name: "Passed 0" })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Not assessed 1" }));
  expect(within(table).getByText("22.12, 17:46")).toBeTruthy();
  expect(within(table).queryByText("Never succeeded")).toBeNull();
  expect(new URLSearchParams(window.location.search).get("domain")).toBe("2");
});

it.each(["controls", "replication_events", "ntlm_events", "ldap_audit", "dpapi_activity", "changes",
  "privileged_changes", "spn_collisions", "semantic", "unknown"])("normalizes the former %s URL once", async (tab) => {
  window.history.replaceState(null, "", "/app/report/ad.infrastructure?domain=2&tab=" + tab + "&period=custom&from=1&to=2");
  renderReport();
  await screen.findByRole("table", { name: "Parameters" });
  const search = new URLSearchParams(location.search);
  for (const key of ["tab", "period", "from", "to"]) expect(search.has(key)).toBe(false);
  expect(search.get("domain")).toBe("2");
  expect(api.reportV2Data).toHaveBeenCalledTimes(1);
});

it("shows the previous service value in report time and clears the last unknown on refresh", async () => {
  window.history.replaceState(null, "", "/app/report/ad.infrastructure?domain=2&qualification=not_evaluated");
  vi.mocked(api.reportV2Data)
    .mockResolvedValueOnce(result([{ ...controls[3], control_id: "dc.services", actual_value: "passed",
      previous_at_utc: "2026-12-21T09:05:00Z" }]))
    .mockResolvedValueOnce(result([controls[2]]));
  renderReport();
  const at = await screen.findByText(/16:05/);
  expect(at.closest(".sli-ds-muted")?.textContent).toMatch(/running/i);
  fireEvent.click(screen.getByRole("button", { name: /refresh/i }));
  await screen.findByRole("button", { name: "Controller registration in DNS" });
  await waitFor(() => expect(location.search).not.toContain("qualification"));
  expect(screen.queryByRole("button", { name: /Not assessed/ })).toBeNull();
  expect(api.reportV2Data).toHaveBeenCalledTimes(2);
});

it("retries a failed controls request and displays the empty result", async () => {
  vi.mocked(api.reportV2Data).mockRejectedValueOnce(new Error()).mockResolvedValueOnce(result([]));
  renderReport();
  const alert = await screen.findByRole("alert");
  fireEvent.click(within(alert).getByRole("button"));
  await waitFor(() => expect(api.reportV2Data).toHaveBeenCalledTimes(2));
  expect(screen.queryByRole("alert")).toBeNull();
});

it.each(["en", "ru"] as const)("opens both AD panels and searches visible facts in %s", async (locale) => {
  setLocale(locale);
  const ru = locale === "ru";
  const spn = ru ? "Повторяющиеся SPN" : "Duplicate SPNs";
  const pair = ru ? "Репликация" : "Replication";
  const rows = [
    { row_id: "2:domain.spn", domain_id: 2, control_id: "domain.spn", label: spn, entity_type: "domain",
      category: "policies", entity_name: "example.test", qualification: "failed", actual_value: 1,
      actual_text: ru ? "1 SPN у двух записей" : "1 SPN on two accounts", action: "setspn -D HTTP/test <account>",
      owners: [1, 2].map((id) => ({ entity_id: id, entity_name: "svc" + id, spn: "HTTP/test" })) },
    { row_id: "pair", domain_id: 2, control_id: "replication.pair", label: pair, entity_type: "replication_link",
      category: "replication", entity_name: "DC02 → DC01", qualification: "failed", actual_value: "since",
      last_success_utc: "2026-12-21T09:05:00Z", finding: ru ? "Ошибка 8524." : "Error 8524.",
      partitions: [{ naming_context: "DC=example,DC=test", last_replication_success_utc: "2026-12-21T09:05:00Z", consecutive_failure_count: 26 }] },
    { ...controls[3], label: ru ? "Обязательные службы" : "Required services", control_id: "dc.services", actual_value: "passed",
      previous_at_utc: "2026-12-21T09:05:00Z" },
  ];
  vi.mocked(api.reportV2Data).mockResolvedValue(result(rows));
  renderReport();
  const button = await screen.findByRole("button", { name: spn });
  expect(screen.getByText(ru ? "Нет с 21.12, 16:05" : "None since 21.12, 16:05")).toBeTruthy();
  fireEvent.click(button);
  const panel = await screen.findByRole("dialog");
  expect(within(panel).getByText(ru ? "Владелец" : "Owner")).toBeTruthy();
  expect(within(panel).getByRole("link", { name: "svc1" }).getAttribute("href")).toContain("/app/entities/1");
  const download = panel.querySelector("a[download]") as HTMLAnchorElement;
  expect(new URL(download.href).searchParams.get("lang")).toBe(locale);
  expect(new URL(download.href).searchParams.get("row_id")).toBe("2:domain.spn");
  fireEvent.keyDown(panel, { key: "Escape" });
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  fireEvent.click(screen.getByRole("button", { name: pair }));
  const details = await screen.findByRole("dialog");
  expect(within(details).getByText(ru ? "Ошибок подряд" : "Consecutive failures")).toBeTruthy();
  expect(within(details).getByText("26")).toBeTruthy();
  fireEvent.keyDown(details, { key: "Escape" });
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  const search = screen.getByRole("searchbox");
  for (const q of ["dc.services", ru ? "службы" : "services", ru ? "Работают" : "Running"]) {
    fireEvent.change(search, { target: { value: q } });
    expect(Boolean(screen.queryByText(rows[2].label))).toBe(q !== "dc.services");
    expect(new URL((document.querySelector("a[download]") as HTMLAnchorElement).href).searchParams.get("q")).toBe(q);
  }
  expect(api.reportV2Data).toHaveBeenCalledTimes(1);
});

it.each(["one", "healthy", "failed"])("orders the mockup checks for %s", async (state) => {
  setLocale("ru");
  const failed = state === "failed";
  const spn = { row_id: "2:domain.spn", control_id: "domain.spn", entity_name: "example.test", label: "Повторяющиеся SPN",
    qualification: failed ? "failed" : "passed", actual_text: failed ? "1 SPN у двух записей" : "Нет", actual_value: failed ? 1 : 0 };
  const quota = { row_id: "2:quota", label: "Квота", entity_name: "example.test", actual_value: 10, actual_text: "10", qualification: "policy_not_defined" };
  const replication = state === "one" ? [
    { row_id: "1:dc.replication", entity_name: "DC01", label: "Репликация", actual_value: "single_controller", qualification: "passed" },
  ] : ["DC01 → DC02", "DC02 → DC01"].map((entity_name, index) => ({
    entity_name, row_id: String(index), label: "Репликация", control_id: "replication.pair",
    qualification: failed && index ? "failed" : "passed", actual_value: failed && index ? "since" : "success",
    last_success_utc: failed && index ? "2026-12-21T09:05:00Z" : "2026-12-22T10:46:00Z",
  }));
  vi.mocked(api.reportV2Data).mockResolvedValue(result([spn, ...replication, quota]));
  renderReport();
  const table = await screen.findByRole("table");
  const facts = within(table).getAllByRole("row").slice(1).map((row) => within(row).getAllByRole("cell")[2].textContent);
  expect(facts).toEqual(failed ? ["Нет с 21.12, 16:05", "1 SPN у двух записей", "10", "22.12, 17:46"]
    : state === "one" ? ["10", "Один контроллер", "Нет"] : ["10", "22.12, 17:46", "22.12, 17:46", "Нет"]);
});

it("keeps loading separate from the empty result", async () => {
  let finish!: (value: ReportResultDto) => void;
  vi.mocked(api.reportV2Data).mockReturnValue(new Promise((resolve) => { finish = resolve; }));
  const { container } = renderReport();
  await waitFor(() => expect(container.querySelector('[data-state="loading"]')).toBeTruthy());
  expect(screen.queryByRole("table")).toBeNull();
  finish(result([]));
  await waitFor(() => expect(container.querySelector('[data-state="loading"]')).toBeNull());
});

it.each([
  ["en", "Controller registration in DNS", "Accessible"],
  ["ru", "Регистрация контроллера в DNS", "Доступна"],
] as const)("shows localized DNS label and SYSVOL accessibility in %s", async (locale, dnsLabel, accessible) => {
  setLocale(locale);
  vi.mocked(api.reportV2Data).mockResolvedValue(result([
    { ...controls[2], label: "DNS" },
    { row_id: "8:dc.sysvol", control_id: "dc.sysvol", label: "SYSVOL", entity_id: 8, entity_type: "domain_controller",
      entity_name: "dc01.example.test", actual_value: "passed", qualification: "passed", observed_at_utc: observed },
  ]));
  renderReport();
  expect(await screen.findByRole("button", { name: dnsLabel })).toBeTruthy();
  expect(screen.queryByRole("button", { name: "DNS" })).toBeNull();
  const sysvol = screen.getByRole("button", { name: locale === "ru" ? "Общая папка групповых политик" : "Group Policy share" });
  expect(within(sysvol.closest("tr")!).getByText(accessible)).toBeTruthy();
});
