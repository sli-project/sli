// @vitest-environment jsdom
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import serverEn from "../../../../config/i18n/server.en.json";
import serverRu from "../../../../config/i18n/server.ru.json";
import definitions from "../../../../server-dotnet/src/Sli.Server/Reporting/V2/report-definitions.json";
import type { ReportDefinitionDto, ReportResultDto } from "../../api/report-v2-types";
import * as app from "../../app/App";
import { localeRuntime, setLocale, t } from "../../i18n";
import { TimeZoneContext } from "../../shared/time-zone";
import { chooseOption } from "../../../tests/select-option";
import { WorkstationsPage } from "./route";
import { WORKSTATIONS_KEY, type StationActivity, type StationDetailResult } from "./model";
import { hardwareFixture } from "./WorkstationHardware.fixture";
import { profileScope, softwareFixture, softwarePath } from "./WorkstationSoftware.fixture";

const definition = { ...definitions.find(item => item.key === WORKSTATIONS_KEY), filter_options: {} } as unknown as ReportDefinitionDto;
const source = "00000000-0000-4000-8000-000000000001";
const stationId = "00000000-0000-4000-8000-000000000002";
const from = "2026-11-25T09:14:23.456Z", to = "2026-11-25T11:18:29.789Z";
const requests: URL[] = [], invalidRequests: string[] = [];
let revision = "initial", denied = false, detailMode: "normal" | "denied" | "events_denied" | "events_error" | "malformed" = "normal";
let client: QueryClient;
let directoryOnly = false;
let withWorkgroup = false;
let fleetEmpty = false;
let emptyActivity = false;
let developerPrograms = false;
let withHardware = false;
const station = (index = 0) => ({ station_id: index ? `00000000-0000-4000-8000-${String(index + 2).padStart(12, "0")}` : stationId,
  agent_key: index ? `00000000-0000-4000-8000-${String(index + 2).padStart(12, "0")}` : stationId,
  transport_agent_id: "00000000-0000-4000-8000-000000000003", source_instance_id: index ? `10000000-0000-4000-8000-${String(index).padStart(12, "0")}` : source,
  display_name: `WS-WORKSPACE-${String(index + 1).padStart(3, "0")}`, host_name: `WS-WORKSPACE-${String(index + 1).padStart(3, "0")}`,
  domain_id: 11, domain_name: "synthetic.invalid", server_id: 5, operating_system: "Windows 11", operating_system_version: "26100",
  model: withHardware ? "Atlas 240" : null,
  metadata_observed_at: "2026-11-25T08:00:00Z", agent_status: "active", last_seen: "2026-11-25T09:05:00Z",
  last_logon_utc: index === 0 ? "2026-11-25T09:03:00Z" : null,
  high_count: index === 0 ? standHeader ? 12 : emptyActivity || developerPrograms || standShaped || detailMode === "events_denied" ? 0 : 2 : 0,
  policy_revision: 4, applied_policy_revision: 4, collection_state: "enabled", journal_available: true,
  profile: { state: "supported", event_ids: [4624, 4625, 1102, 4698, 4732, 4733, 5001, 5010, 5012, 7036, 7040, 7045], channels: ["Security", "System", "Microsoft-Windows-Windows Defender/Operational"] },
});
const result = (overrides: Partial<ReportResultDto> = {}): ReportResultDto => ({ contract_id: "sli.report-result.v2", report_key: WORKSTATIONS_KEY,
  state: "ok", items: [], has_more: false, next_cursor: null, filtered_count: 205, metrics: [], series: {}, coverage: {},
  filter_options: {}, limitations: [], window: { from_utc: from, to_utc_exclusive: to }, collections: { paging: [{ start: 1, has_previous: false, previous_cursor: null }] }, ...overrides });
const events = [
  { id: 101, event_id: 4624, title_text: "Synthetic grouped sign-ins", participant: "SYNTHETIC\\alice", channel: "Security", journal_result: "success",
    time_created_utc: "2026-11-25T10:00:00Z", first_seen_utc: "2026-11-25T08:00:00Z", last_seen_utc: "2026-11-25T12:00:00Z", event_count: 39,
    journal_expandable: true, journal_evidence_available: true },
  { id: 102, event_id: 1102, title_text: "Synthetic audit cleared", participant: "SYNTHETIC\\operator", channel: "Security",
    time_created_utc: "2026-11-25T10:10:00Z", event_count: 1, journal_expandable: false, journal_evidence_available: true,
    journal_finding_id: 7, journal_severity: "high" },
  { id: 103, event_id: 4688, channel: "Security", journal_result: "success", event_count: 3, journal_expandable: true,
    time_created_utc: "2026-11-25T10:11:00Z", participant: "S-1-5-21-100000001-200000002-300000003-1001",
    workstation_event: { account: "WS-WORKSPACE-001\\alice", image_path: "C:\\Tools\\notepad.exe",
      parent_image_path: "C:\\Windows\\explorer.exe", command_line: 'notepad.exe "<draft>.txt"' } },
  { id: 104, event_id: 6416, channel: "Security", event_count: 1, time_created_utc: "2026-11-25T10:12:00Z",
    workstation_event: { device_class: "DiskDrive", device_name: "Example USB drive" } },
  { id: 105, event_id: 4688, channel: "Security", event_count: 1, time_created_utc: "2026-11-25T10:13:00Z",
    workstation_event: { image_path: "C:\\Tools\\calc.exe" } },
];
const activity = (): StationActivity => ({
  notable: emptyActivity || developerPrograms ? [] : [
    { fact: "new_program", severity: "medium", object: "Example newest", first: from, last: to, count: 1 },
    { fact: "service_outside_system", severity: "high", object: "Example earlier", first: from, last: from, count: 1 },
    { fact: "writable_program", severity: "high", object: "Example later", first: from, last: to, count: 2 },
  ],
  programs: developerPrograms ? [
    { name: "example.exe", path: "C:\\Users\\example\\AppData\\Local\\Programs\\example.exe",
      paths: ["C:\\Users\\example\\AppData\\Local\\Programs\\example.exe", "D:\\Tools\\example.exe"],
      severity: null, writable: true, first: from, last: to, count: 548, users: ["alex"] },
  ] : [{ name: "notepad.exe", path: "C:\\Tools\\notepad.exe", writable: false, first: from, last: to, count: 3, users: ["alex"] }],
  logons: [], devices: [],
});
const standActivity = (): StationActivity => ({
  notable: [{ fact: "appdata_programs", severity: "medium", object: null, count: 27, first: from, last: to,
    programs: ["C:\\Users\\example\\AppData\\Roaming\\Telegram Desktop\\Telegram.exe",
      "C:\\Users\\example\\AppData\\Local\\ms-playwright\\chrome-headless-shell.exe"] }],
  programs: [{ name: "bash.exe", path: "C:\\Program Files\\Git\\bin\\bash.exe", writable: false,
    first: from, last: to, count: 55, users: ["USER-ПК\\user"] }],
  logons: [{ account: "USER-ПК\\user", type: "2", last: "2026-11-29T09:10:27+07:00",
    count: 2143, failures: 35, failure_key: "a".repeat(64), sources: ["192.0.2.41"] }],
  devices: [{ class: "AudioEndpoint", name: "Головной телефон (Baseus Bowie 30 Max Hands-Free AG Audio)", first: from, last: to },
    { class: "HIDClass", name: "USB Input Device", first: from, last: to, count: 5, device_count: 4 },
    { class: "network", name: "Example adapter", first: from, last: to },
    { class: "PrintQueue", name: "Example queue", first: from, last: to }],
});
let standShaped = false;
let standHeader = false;
const detailResult = (program: string | null, failedLogons: string | null): StationDetailResult => ({ ...result({ items: [station()], filtered_count: 1,
  ...(detailMode === "denied" ? { access: { allowed: false } } : {}) }), detail: {
  station: detailMode === "malformed" ? { station_id: stationId } : station(),
  activity: standHeader ? { ...activity(), notable: Array.from({ length: 12 }, (_, index) => ({
    fact: "audit_policy_changed" as const, severity: "high" as const, object: String(index), first: from, last: to, count: 1,
  })) } : standShaped ? standActivity() : activity(),
  hardware: withHardware ? standShaped ? { ...hardwareFixture, changes: [], inventory: { ...hardwareFixture.inventory,
    computer: [{ id: "computer", model: "Default string", serial: "Default string" }],
    security: null,
    memory_module: [{ id: "ram", manufacturer: "Undefined", size: 17179869184 }],
  } } : hardwareFixture : null,
  events: { state: detailMode === "events_denied" ? "denied" : detailMode === "events_error" ? "error" : "ok",
    items: failedLogons ? [{ id: 106, event_id: 4625, channel: "Security", journal_result: "failure",
      participant: "USER-ПК\\user", event_count: 35, time_created_utc: "2026-11-29T09:10:27+07:00" }] : program ? events.filter(row => row.workstation_event?.image_path === program) : events, filtered_count: program ? null : 5, journal_event_count: 45, has_more: !program,
    next_cursor: "bound-next-event-page", window: { from_utc: from, to_utc_exclusive: to } },
  related: { journal: { allowed: detailMode !== "events_denied", params: { domain: 11, server: "WS-WORKSPACE-001", source_instance_id: source,
    source_plugin: "sli.workstations", period: "custom", from, to, tz: "UTC", collapse: "on" } }, problems: { allowed: true } },
} });

beforeEach(() => {
  denied = false; detailMode = "normal"; revision = "initial"; requests.length = 0; invalidRequests.length = 0;
  directoryOnly = false;
  withWorkgroup = false;
  fleetEmpty = false;
  emptyActivity = false;
  developerPrograms = false;
  withHardware = false;
  standShaped = false;
  standHeader = false;
  localStorage.clear();
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  vi.spyOn(app, "useEffectiveAccess").mockImplementation(() => ({ subject: { type: "session", id: 7 }, evaluated_at_utc: revision,
    capabilities: ["workstations.read", "access.manage"], reports: [{ report_key: WORKSTATIONS_KEY, allowed: !denied }] }) as unknown as ReturnType<typeof app.useEffectiveAccess>);
  vi.spyOn(app, "useTimeZone").mockReturnValue({ timeZone: "UTC", setTimeZone: vi.fn() } as ReturnType<typeof app.useTimeZone>);
  const query = new URLSearchParams({ nav_view: "overview", domain_id: "11", domain: "22", search: "WS-", collection: "enabled",
    period: "custom", from, to, limit: "50" });
  window.history.replaceState(null, "", `/app/report/workstations.overview?${query}`);
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL) => {
    const url = new URL(String(input), window.location.origin); requests.push(url);
    if (!url.pathname.includes("/data") && !url.pathname.includes("/detail")) return new Response(JSON.stringify({ ...definition, access: { allowed: !denied } }));
    const allowed = new Set([...definition.params.map(param => param.key), "from", "to", "tz", "limit", "cursor"]);
    const unknown = [...url.searchParams.keys()].filter(key => !allowed.has(key));
    if (unknown.length) { invalidRequests.push(...unknown); return new Response(JSON.stringify({ error: "report_parameter_unknown" }), { status: 400 }); }
    if (denied) return new Response(JSON.stringify({ error: "workstation_access_denied" }), { status: 403 });
    if (url.pathname.includes("/detail")) {
      const detail = detailResult(url.searchParams.get("program"), url.searchParams.get("failed_logons"));
      if (url.pathname.includes("ws%3Aad%3A1")) {
        detail.detail!.station = { station_id: "ws:ad:1", agent_key: null, display_name: "WS-AD-1",
          collection_state: "unbound", profile: { state: "unbound" } };
        detail.detail!.events = { ...detail.detail!.events, state: "not_collected", items: [] };
      }
      return Response.json(detail);
    }
    if (fleetEmpty) return new Response(JSON.stringify(result({ state: "empty", items: [], filtered_count: 0 })));
    if (directoryOnly) {
      const items = Array.from({ length: 3 }, (_, index) => ({
        station_id: `ws:ad:${index + 1}`, display_name: `WS-AD-${index + 1}`, operating_system: "Windows 11",
        last_logon_utc: null, agent_key: null, agent_version: null, domain_name: "example.test",
        collection_state: "unbound", profile: { state: "unbound" },
      }));
      return new Response(JSON.stringify(result({ items, filtered_count: 3 })));
    }
    if (withWorkgroup) return new Response(JSON.stringify(result({
      items: [station(), { ...station(1), domain_id: 3, domain_name: null }], filtered_count: 2,
    })));
    const total = url.searchParams.get("source_instance_id") === source ? 1 : 205;
    const limit = Number(url.searchParams.get("limit")), offset = url.searchParams.has("cursor") ? 200 : 0;
    const items = Array.from({ length: Math.max(0, Math.min(limit, total - offset)) }, (_, index) => station(index + offset));
    return new Response(JSON.stringify(result({ items, filtered_count: total, has_more: offset + items.length < total, next_cursor: "bound-fleet-page",
      collections: { paging: [{ start: offset + 1, has_previous: offset > 0, previous_cursor: null }] } })));
  }));
});
afterEach(() => { cleanup(); client?.clear(); setLocale("ru"); vi.unstubAllGlobals(); vi.restoreAllMocks(); });
function mount() {
  client = new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  const page = () => <TimeZoneContext.Provider value={{ timeZone: "UTC", setTimeZone: () => undefined }}>
    <QueryClientProvider client={client}><WorkstationsPage/></QueryClientProvider>
  </TimeZoneContext.Provider>;
  const view = render(page());
  return { ...view, refresh: () => view.rerender(page()) };
}

async function openAllEvents() {
  await screen.findByRole("table", { name: t("workstations.activity.important") });
  fireEvent.click(screen.getByRole("tab", { name: t("workstations.workspace.events") }));
  return screen.findByRole("table", { name: t("workstations.workspace.station_events") });
}

it.each([
  ["en", ["Account", "Source", "Logon type", "Result"], "local", "Interactive", "Failure: incorrect password", "Failure", "Status code"],
  ["ru", ["Учётная запись", "Источник", "Тип входа", "Результат"], "локально", "Интерактивный", "Отказ: неверный пароль", "Отказ", "Код состояния"],
] as const)("shows readable workstation events in %s and puts unknown codes in details", async (locale, headers, local, logonType, refusal, failure, status) => {
  setLocale(locale);
  const respond = vi.mocked(fetch).getMockImplementation()!;
  vi.mocked(fetch).mockImplementation(async (input, options) => {
    const response = await respond(input, options);
    if (!String(input).includes("detail_part=events")) return response;
    const catalog = new Headers(options?.headers).get("Accept-Language") === "en" ? serverEn : serverRu;
    const result = await response.json() as StationDetailResult;
    result.detail!.events.items = [
      { id: 213, event_id: 4625, channel: "Security", time_created_utc: from, journal_result: "failure", participant: "S-1-0-0",
        station_event: { account: "WORKSTATION\\example-user", source_local: true, logon_type: "2", failure_reason: catalog["workstations.event.failure.incorrect_password"] } },
      { id: 214, event_id: 4625, channel: "Security", time_created_utc: from, journal_result: "failure", participant: "S-1-0-0",
        station_event: { source: "192.0.2.5", logon_type: "3", failure_status: "0xC0000022" } },
    ];
    return Response.json(result);
  });
  mount();
  fireEvent.click(await screen.findByRole("link", { name: "WS-WORKSPACE-001" }));
  const table = await openAllEvents();
  for (const header of headers) expect(within(table).getByRole("columnheader", { name: header })).toBeTruthy();
  const localRow = within(table).getByRole("cell", { name: "WORKSTATION\\example-user" }).closest("tr")!;
  for (const value of [local, logonType, refusal]) expect(within(localRow).getByRole("cell", { name: value })).toBeTruthy();
  const remoteRow = within(table).getByRole("cell", { name: "192.0.2.5" }).closest("tr")!;
  expect(within(remoteRow).getByRole("cell", { name: failure })).toBeTruthy();
  expect(within(table).queryByText(/S-1-0-0|0xC0000022/)).toBeNull();
  fireEvent.click(within(remoteRow).getByRole("link"));
  expect(await screen.findByText(status)).toBeTruthy();
  expect(screen.getByText("0xC0000022")).toBeTruthy();
});

it.each(["en", "ru"] as const)("separates local targets from initiators and explains Defender changes in %s", async locale => {
  setLocale(locale);
  const respond = vi.mocked(fetch).getMockImplementation()!;
  vi.mocked(fetch).mockImplementation(async (input, options) => {
    const response = await respond(input, options);
    if (!String(input).includes("detail_part=events")) return response;
    const result = await response.json() as StationDetailResult;
    result.detail!.events.items = [
      { id: 311, channel: "Security", event_id: 4781, station_event: { account: "renamed", initiator: "fixture-admin" } },
      ...["+ Exclusions\\Paths\\C:\\Fixture", "− Exclusions\\Paths\\C:\\Fixture", "HKLM\\Defender\\DisableRealtimeMonitoring = 0x1"].map((account, i) => ({
        id: 312 + i, channel: "Microsoft-Windows-Windows Defender/Operational", event_id: 5007, station_event: { object: account },
      })),
    ];
    return Response.json(result);
  });
  mount();
  fireEvent.click(await screen.findByRole("link", { name: "WS-WORKSPACE-001" }));
  const table = within(await openAllEvents());
  const rename = table.getByRole("link", { name: t("workstations.workspace.event_4781") }).closest("tr")!;
  expect(within(rename).getByText("renamed")).toBeTruthy();
  expect(within(rename).getByText("fixture-admin")).toBeTruthy();
  for (const key of ["exclusion_added", "exclusion_removed", "realtime_disabled"] as const)
    expect(table.getByRole("link", { name: t(`workstations.workspace.${key}`) })).toBeTruthy();
});

it.each(["en", "ru"] as const)("shows the folder action, path and subject in station rows and details in %s", async locale => {
  setLocale(locale);
  const messages = locale === "en" ? serverEn : serverRu;
  const path = "C:\\Reports\\sales & orders.xlsx", account = "EXAMPLE\\alice";
  const action = messages["workstations.event.file.write"];
  const title = messages["workstations.event.file.access"] + " · " + action;
  const respond = vi.mocked(fetch).getMockImplementation()!;
  vi.mocked(fetch).mockImplementation(async (input, options) => {
    const response = await respond(input, options);
    if (!String(input).includes("detail_part=events")) return response;
    const result = await response.json() as StationDetailResult;
    result.detail!.events.items = [
      { id: 301, channel: "Security", event_id: 4663, title_text: title, participant: path,
        station_event: { account, path, action } },
      { id: 302, channel: "Security", event_id: 4660, title_text: messages["workstations.event.file.deleted"],
        station_event: { account, path: null, action: messages["workstations.event.file.delete"], handle: "0x99" } },
      { id: 303, channel: "Security", event_id: 4670, title_text: messages["workstations.event.file.permissions_changed"],
        station_event: { account, path, action: messages["workstations.event.file.permissions"] } },
    ];
    return Response.json(result);
  });
  mount();
  fireEvent.click(await screen.findByRole("link", { name: "WS-WORKSPACE-001" }));
  const table = await openAllEvents();
  const access = within(table).getByRole("link", { name: title });
  for (const link of [access, within(table).getByRole("link", { name: messages["workstations.event.file.permissions_changed"] })]) {
    const row = within(link.closest("tr")!);
    expect(row.getByTitle(path).textContent).toContain(path);
    expect(row.getByRole("cell", { name: account })).toBeTruthy();
  }
  const deletion = within(table).getByRole("link", { name: messages["workstations.event.file.deleted"] });
  expect(deletion.closest("tr")!.textContent).toContain(messages["workstations.event.file.delete"]);
  expect(within(deletion.closest("tr")!).getByText(/— · .*0x99/)).toBeTruthy();
  fireEvent.click(access);
  const facts = within(await screen.findByRole("region", { name: t("workstations.workspace.event_facts") }));
  for (const value of [account, path, action]) expect(facts.getByText(value)).toBeTruthy();
});

it("keeps one station header and opens all first-seen paths beside a separate service", async () => {
  setLocale("ru");
  const respond = vi.mocked(fetch).getMockImplementation()!;
  const programs = ["C:\\Build\\testhost.exe", "C:\\Build\\esbuild.exe"];
  vi.mocked(fetch).mockImplementation(async (input, options) => {
    const response = await respond(input, options);
    if (!String(input).includes("detail_part=activity")) return response;
    const result = await response.json() as StationDetailResult;
    result.detail!.activity!.notable = [
      { fact: "new_program", severity: "medium", object: "C:\\Build", first: from, last: to, count: 2, programs },
      { fact: "service_installed", severity: "high", object: "ExampleService", first: from, last: to, count: 1 },
    ];
    return Response.json(result);
  });
  mount();
  fireEvent.click(await screen.findByRole("link", { name: "WS-WORKSPACE-001" }));
  const table = within(await screen.findByRole("table", { name: "Важное" }));
  expect(screen.getByRole("heading", { name: "WS-WORKSPACE-001" })).toBeTruthy();
  expect(screen.getByRole("button", { name: "Сбор данных" })).toBeTruthy();
  expect(table.getByText("ExampleService")).toBeTruthy();
  expect(table.getByText("Впервые замечены программы в папке (2)")).toBeTruthy();
  fireEvent.click(table.getByText("C:\\Build"));
  for (const path of programs) expect(screen.getByText(path)).toBeTruthy();
});

it("shows shared logon facts on an Important group", async () => {
  setLocale("ru");
  const respond = vi.mocked(fetch).getMockImplementation()!;
  vi.mocked(fetch).mockImplementation(async (input, options) => {
    const response = await respond(input, options);
    if (!String(input).includes("detail_part=activity")) return response;
    const result = await response.json() as StationDetailResult;
    result.detail!.activity!.notable = [{ fact: "logon_failure_burst", severity: "medium", object: "WORKSTATION\\example-user",
      first: from, last: to, count: 10, logon: { source_local: true, logon_type: "2", result: "failure", failure_reason: "неверный пароль" } }];
    return Response.json(result);
  });
  mount();
  fireEvent.click(await screen.findByRole("link", { name: "WS-WORKSPACE-001" }));
  const table = await screen.findByRole("table", { name: "Важное" });
  expect(within(table).getByRole("columnheader", { name: "Учётная запись" })).toBeTruthy();
  for (const name of ["WORKSTATION\\example-user", "локально", "Интерактивный", "Отказ: неверный пароль"])
    expect(within(table).getByRole("cell", { name })).toBeTruthy();
});

function filterFleetToStation() {
  const fleet = new URL(window.location.href);
  fleet.searchParams.set("source_instance_id", source);
  window.history.replaceState(null, "", fleet);
}

function mockSoftware(initial: { canReview?: boolean; notCollected?: boolean; extraRows?: number; error?: boolean; profileName?: string } = {}) {
  filterFleetToStation();
  const fallback = vi.mocked(fetch).getMockImplementation()!;
  const state = { ...initial, reviewed: false };
  const reads: URLSearchParams[] = [], writes: { path: string; reviewed: boolean }[] = [];
  vi.mocked(fetch).mockImplementation(async (input, options) => {
    const url = new URL(String(input), window.location.origin);
    if (!url.pathname.includes("/software")) return fallback(input, options);
    if (url.pathname.endsWith("/review")) {
      expect(options?.method).toBe("POST");
      const { reviewed } = JSON.parse(String(options?.body));
      writes.push({ path: url.pathname, reviewed });
      state.reviewed = reviewed;
      return Response.json({ change_id: url.pathname.split("/").at(-2), review_state: reviewed ? "reviewed" : "not_reviewed",
        reviewed_at_utc: reviewed ? to : null, reviewed_by: reviewed ? "local" : null });
    }
    reads.push(url.searchParams);
    return state.error ? Response.json({ error: "workstation_software_unavailable" }, { status: 503 })
      : Response.json(softwareFixture(url.searchParams, state));
  });
  return { state, reads, writes };
}

async function openInstalledSoftware() {
  const link = await screen.findByRole("link", { name: "WS-WORKSPACE-001" });
  fireEvent.click(link);
  fireEvent.click(await screen.findByRole("tab", { name: "Installed software" }));
}

const installedSoftwareTable = () => screen.findByRole("table", { name: "Installed software" });

it("keeps unresolved profile identifiers out of software changes", async () => {
  setLocale("en");
  mockSoftware({ profileName: profileScope.slice(5) });
  mount();
  await openInstalledSoftware();
  await installedSoftwareTable();
  fireEvent.click(screen.getByRole("radio", { name: "Changes" }));
  const table = await installedSoftwareTable();
  expect(table.textContent).not.toContain("S-1-5-21-");
});

it("shows the workstation account name in the software area and area filter", async () => {
  setLocale("ru");
  const profileName = "ws-profile.example.test\\user";
  const profileLabel = `Профиль ${profileName}`;
  const { reads } = mockSoftware({ profileName });
  mount();
  fireEvent.click(await screen.findByRole("link", { name: "WS-WORKSPACE-001" }));
  fireEvent.click(await screen.findByRole("tab", { name: "Установленное ПО" }));
  const table = await screen.findByRole("table", { name: "Установленное ПО" });
  expect(within(table).getByRole("columnheader", { name: "Область" })).toBeTruthy();
  expect(within(table).getByText(profileLabel).closest("td")).toBeTruthy();

  await userEvent.click(screen.getByRole("button", { name: /Область/ }));
  await userEvent.click(await screen.findByRole("option", { name: profileLabel }));
  await waitFor(() => expect(reads.at(-1)?.get("scope")).toBe(profileScope));
});

it("shows independent software inventory and change views using the server's filters and counts", async () => {
  setLocale("en");
  const { reads } = mockSoftware();
  mount();
  await openInstalledSoftware();
  let table = await installedSoftwareTable();
  expect(within(table).getAllByRole("columnheader").map(cell => cell.textContent)).toEqual([
    "Application / publisher", "Version", "Area", "Change", "Review status",
  ]);
  expect(screen.getAllByRole("tab").map(tab => tab.textContent?.replace(/\s+\d.*$/, ""))).toEqual([
    "Important", "Installed software", "Logons", "Devices", "Hardware", "All events", "Launch history",
  ]);
  expect(screen.getByRole("button", { name: "All applications 3" })).toBeTruthy();
  expect(within(table).getByText("Microsoft Store · Example User")).toBeTruthy();
  expect(within(table).getByText("All users")).toBeTruthy();
  expect(screen.getByText(/^Last software check: /)).toBeTruthy();
  expect(reads.at(-1)?.toString()).toBe("mode=all&window=latest&filter=all&scope=&search=&page=1&limit=50");

  fireEvent.click(screen.getByRole("radio", { name: "Changes" }));
  table = await installedSoftwareTable();
  expect(within(table).getAllByRole("columnheader").map(cell => cell.textContent)).toEqual([
    "Application / publisher", "Change", "Before", "After", "Area", "Review status",
  ]);
  expect(within(table).getByText("Entry not found")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Not found 1" }));
  table = await installedSoftwareTable();
  expect(within(table).getAllByRole("row")).toHaveLength(2);
  expect(reads.at(-1)?.get("filter")).toBe("not_found");
  fireEvent.click(screen.getByRole("radio", { name: "All unreviewed" }));
  await waitFor(() => expect(reads.at(-1)?.get("window")).toBe("unreviewed"));
  fireEvent.click(await screen.findByRole("button", { name: "All changes 3" }));
  await installedSoftwareTable();
  await chooseOption(screen.getByRole("button", { name: /Area/ }), profileScope);
  const search = screen.getByRole("searchbox", { name: "Name, publisher, version, profile" });
  fireEvent.change(search, { target: { value: "Example User" } });
  await waitFor(() => expect(Object.fromEntries(reads.at(-1)!)).toMatchObject({
    mode: "changes", window: "unreviewed", scope: profileScope, search: "Example User", page: "1", limit: "50",
  }));
});

it("expands the whole row and refreshes review state and counts after marking and clearing", async () => {
  setLocale("en");
  const { writes } = mockSoftware();
  mount();
  await openInstalledSoftware();
  const table = await installedSoftwareTable();
  fireEvent.click(within(table).getByRole("button", { name: /Example Editor/ }));
  const details = within(table).getByText(softwarePath).closest("td") as HTMLTableCellElement;
  expect(softwarePath).toHaveLength(300);
  expect(details.colSpan).toBe(5);
  expect(within(details).getByText("1.9")).toBeTruthy();
  expect(within(details).getByText("2.1")).toBeTruthy();
  expect(within(details).getByText("Registry (64-bit view) · Profile Example User")).toBeTruthy();
  expect(within(details).getByText("Date from source")).toBeTruthy();
  fireEvent.click(within(details).getByRole("button", { name: "Mark as reviewed" }));
  const clear = await within(details).findByRole("button", { name: "Remove review mark" });
  expect(writes[0]).toEqual({ path: `/api/v2/reports/${WORKSTATIONS_KEY}/rows/${stationId}/software/changes/00000000-0000-4000-8000-000000000051/review`, reviewed: true });
  expect(within(table).getByText("Reviewed")).toBeTruthy();
  expect(screen.getByRole("button", { name: "Unreviewed 1" })).toBeTruthy();
  await waitFor(() => expect((clear as HTMLButtonElement).disabled).toBe(false));
  fireEvent.click(clear);
  expect(await within(details).findByRole("button", { name: "Mark as reviewed" })).toBeTruthy();
  expect(writes[1].reviewed).toBe(false);
  expect(screen.getByRole("button", { name: "Unreviewed 2" })).toBeTruthy();
});

it("keeps the window, filters, page size, page and expanded row after changing tabs", async () => {
  setLocale("en");
  const { reads } = mockSoftware({ canReview: false, extraRows: 27 });
  mount();
  await openInstalledSoftware();
  await installedSoftwareTable();
  fireEvent.click(screen.getByRole("radio", { name: "Changes" }));
  await installedSoftwareTable();
  fireEvent.click(screen.getByRole("radio", { name: "All unreviewed" }));
  await installedSoftwareTable();
  fireEvent.click(screen.getByRole("button", { name: "Versions changed 28" }));
  await installedSoftwareTable();
  fireEvent.click(screen.getByRole("radio", { name: "25" }));
  await installedSoftwareTable();
  fireEvent.click(screen.getByRole("button", { name: "Next" }));
  let table = await installedSoftwareTable();
  expect(within(table).getAllByRole("row")).toHaveLength(4);
  fireEvent.click(within(table).getByRole("button", { name: /Example Extra 26/ }));
  expect(within(table).getByText("Check interval")).toBeTruthy();
  expect(within(table).queryByRole("button", { name: "Mark as reviewed" })).toBeNull();
  fireEvent.click(screen.getByRole("tab", { name: /^Launch history/ }));
  expect(await screen.findByRole("table", { name: "Launch history" })).toBeTruthy();
  fireEvent.click(screen.getByRole("tab", { name: "Installed software" }));
  table = await installedSoftwareTable();
  expect(within(table).getByRole("button", { name: /Example Extra 26/ }).getAttribute("aria-expanded")).toBe("true");
  expect(Object.fromEntries(reads.at(-1)!)).toMatchObject({ mode: "changes", window: "unreviewed", filter: "version_changed", page: "2", limit: "25" });
});

it("names the software load error and returns the empty inventory message after retry", async () => {
  setLocale("en");
  const { state } = mockSoftware({ error: true, notCollected: true });
  mount();
  await openInstalledSoftware();
  expect((await screen.findByRole("alert")).textContent).toContain("Could not load installed software for WS-WORKSPACE-001.");
  state.error = false;
  fireEvent.click(screen.getByRole("button", { name: "Retry" }));
  const table = await installedSoftwareTable();
  expect(within(table).getByText("The agent has not sent a software inventory yet.")).toBeTruthy();
  expect(screen.getByText("Last software check: —")).toBeTruthy();
});

it("opens launch history for a legacy programs deep link", async () => {
  setLocale("en");
  const url = new URL(window.location.href);
  url.searchParams.set("station", stationId);
  url.searchParams.set("station_tab", "programs");
  window.history.replaceState(null, "", url);
  mount();
  expect(within(await screen.findByRole("table", { name: "Launch history" })).getByRole("button", { name: "notepad.exe" })).toBeTruthy();
  expect(screen.getByRole("tab", { name: /^Launch history/ }).getAttribute("aria-selected")).toBe("true");
  expect(vi.mocked(fetch).mock.calls.some(([input]) => String(input).includes("/software"))).toBe(false);
});

it("clears the prior fleet failure while a retry is awaiting the server", async () => {
  setLocale("en"); mount();
  const title = t("workstations.overview.stations");
  await screen.findByRole("table", { name: title });
  const fetchMock = vi.mocked(fetch);
  const respond = fetchMock.getMockImplementation()!;
  fetchMock.mockImplementation((input, options) => String(input).includes("/data?")
    ? Promise.resolve(new Response(JSON.stringify({ error: "report_read_timeout" }), { status: 503 }))
    : respond(input, options));
  void client.refetchQueries({ queryKey: [WORKSTATIONS_KEY] });
  await screen.findByText(t("reports.states.error.text"));
  const retry = await screen.findByRole("button", { name: t("state.retry") });

  let release!: () => void;
  const pending = new Promise<void>(resolve => { release = resolve; });
  fetchMock.mockImplementation(async (input, options) => {
    if (String(input).includes("/data?")) await pending;
    return respond(input, options);
  });
  fireEvent.click(retry);
  await waitFor(() => expect(screen.queryByText(t("reports.states.error.text"))).toBeNull());
  expect(screen.queryByRole("table", { name: title })).toBeNull();
  release();
  expect(await screen.findByRole("table", { name: title })).toBeTruthy();
});

it("opens ranked activity by default, with high importance first and latest facts first within a severity", async () => {
  setLocale("en"); mount();
  fireEvent.click(await screen.findByRole("link", { name: "WS-WORKSPACE-001" }));
  const table = await screen.findByRole("table", { name: "Important" });
  expect(screen.getByRole("tab", { name: "Important 2 high" }).getAttribute("aria-selected")).toBe("true");
  const rows = within(table).getAllByRole("row").slice(1);
  expect(rows.map(row => within(row).getAllByRole("cell")[2].textContent))
    .toEqual(["Example later", "Example earlier", "Example newest"]);
  for (const row of rows) {
    const detail = within(row).getByRole("button");
    expect(detail.getAttribute("aria-expanded")).toBe("false");
    fireEvent.click(row);
    expect(detail.getAttribute("aria-expanded")).toBe("true");
    expect(within(screen.getByRole("dialog")).getByText("What to do")).toBeTruthy();
  }
});

it("shows the period-specific empty state when there are no notable facts", async () => {
  setLocale("en"); emptyActivity = true; mount();
  fireEvent.click(await screen.findByRole("link", { name: "WS-WORKSPACE-001" }));
  expect(await screen.findByText("No important events in the selected period.")).toBeTruthy();
});

it("shows ordinary developer tools without severity and lists every executable path", async () => {
  setLocale("en"); developerPrograms = true; mount();
  fireEvent.click(await screen.findByRole("link", { name: "WS-WORKSPACE-001" }));
  expect(await screen.findByRole("tab", { name: "Important 0 high" })).toBeTruthy();
  fireEvent.click(await screen.findByRole("tab", { name: "Launch history 1" }));
  const programs = await screen.findByRole("table", { name: "Launch history" });
  const program = within(programs).getByRole("row", { name: /example\.exe/ });
  expect(within(programs).queryByRole("columnheader", { name: "Importance" })).toBeNull();
  expect(within(program).getByText("548")).toBeTruthy();
  fireEvent.click(program);
  const drawer = within(screen.getByRole("dialog", { name: "example.exe" }));
  expect(drawer.getByText("C:\\Users\\example\\AppData\\Local\\Programs\\example.exe")).toBeTruthy();
  expect(drawer.getByText("D:\\Tools\\example.exe")).toBeTruthy();
  const href = new URL(drawer.getByRole("link", { name: "All events" }).getAttribute("href")!, window.location.origin);
  expect(href.searchParams.get("program")).toBe("example.exe");
});

it("shows the hardware tab and history independently of journal access, with a model column the operator can enable", async () => {
  setLocale("en"); withHardware = true; detailMode = "events_denied";
  filterFleetToStation();
  mount();
  const fleet = await screen.findByRole("table", { name: t("workstations.overview.stations") });
  expect(within(fleet).queryByRole("columnheader", { name: "Model" })).toBeNull();
  fireEvent.click(screen.getByText(t("table.columns"), { selector: "summary" }));
  fireEvent.click(screen.getByRole("checkbox", { name: "Model" }));
  expect(within(fleet).getAllByRole("cell", { name: "Atlas 240" }).length).toBeGreaterThan(0);
  fireEvent.click(await screen.findByRole("link", { name: "WS-WORKSPACE-001" }));
  const important = await screen.findByRole("table", { name: "Important" });
  const ranked = within(important).getAllByRole("row").slice(1);
  expect(ranked.map(row => within(row).getAllByRole("cell")[1].textContent)).toEqual([
    "Disk added", "Memory · Changed", "BIOS/UEFI · Version changed",
  ]);
  expect(screen.getAllByRole("tab").map(tab => tab.textContent).slice(-4)).toEqual(["Devices", "Hardware", "All events", "Launch history"]);
  fireEvent.click(screen.getByRole("tab", { name: "Hardware" }));
  const history = await screen.findByRole("table", { name: "Hardware changes" });
  expect(screen.getAllByText("Hardware changes")).toHaveLength(1);
  expect(within(history).getByText("16 GB → 32 GB")).toBeTruthy();
  expect(within(history).getByText("1.12 → 1.15")).toBeTruthy();
  expect(within(screen.getByRole("table", { name: "BitLocker volumes" })).getByText("C:")).toBeTruthy();
  const monitors = within(screen.getByRole("table", { name: "Monitors" }));
  expect(monitors.getByText("TEST-DISPLAY-002")).toBeTruthy();
  expect(monitors.queryByText("—")).toBeNull();
});

it("shows a single inventory message before the agent sends any hardware", async () => {
  setLocale("ru"); mount();
  fireEvent.click(await screen.findByRole("link", { name: "WS-WORKSPACE-001" }));
  fireEvent.click(await screen.findByRole("tab", { name: "Оборудование" }));
  expect(await screen.findByText("Опись оборудования ещё не получена от агента")).toBeTruthy();
  expect(screen.queryByRole("table")).toBeNull();
});

it("opens program details and requests the selected program's events from there", async () => {
  setLocale("en"); mount();
  fireEvent.click(await screen.findByRole("link", { name: "WS-WORKSPACE-001" }));
  fireEvent.click(await screen.findByRole("tab", { name: "Launch history 1" }));
  const programs = await screen.findByRole("table", { name: "Launch history" });
  expect(within(programs).queryByRole("columnheader", { name: t("workstations.workspace.process_path") })).toBeNull();
  fireEvent.click(within(programs).getByRole("button", { name: "notepad.exe" }));
  const drawer = screen.getByRole("dialog", { name: "notepad.exe" });
  expect(within(drawer).getByText("WS-WORKSPACE-001")).toBeTruthy();
  expect(within(drawer).getByText("C:\\Tools\\notepad.exe")).toBeTruthy();
  expect(requests.some(url => url.searchParams.get("detail_part") === "events")).toBe(false);
  fireEvent.click(within(drawer).getByRole("link", { name: "All events" }));
  const table = await screen.findByRole("table", { name: t("workstations.workspace.station_events") });
  expect(within(table).getAllByRole("row")).toHaveLength(2);
  expect(within(table).queryByRole("columnheader", { name: "Importance" })).toBeNull();
  expect(screen.queryByText(/Page 1 of/)).toBeNull();
  expect(screen.queryByText(/Event window| · UTC/)).toBeNull();
  const request = requests.filter(url => url.pathname.endsWith("/detail")).at(-1)!;
  expect(request.searchParams.get("program")).toBe("C:\\Tools\\notepad.exe");
  expect(request.searchParams.has("event_cursor")).toBe(false);
  fireEvent.click(screen.getByRole("button", { name: /Clear program filter/ }));
  await waitFor(() => expect(within(screen.getByRole("table", { name: t("workstations.workspace.station_events") })).getAllByRole("row")).toHaveLength(6));
});

it.each([false, true])("gives the applicable action for an empty fleet with filters=%s", async (filtered) => {
  fleetEmpty = true;
  if (!filtered) window.history.replaceState(null, "", "/app/report/workstations.overview");
  mount();
  expect(await screen.findByText(t(filtered ? "workstations.workspace.fleet_empty_filtered" : "workstations.workspace.fleet_empty"))).toBeTruthy();
});

it("shows all three AD workstations before an agent is installed", async () => {
  setLocale("ru"); directoryOnly = true;
  window.history.replaceState(null, "", "/app/report/workstations.overview");
  mount();
  const table = await screen.findByRole("table", { name: t("workstations.overview.stations") });
  const rows = within(table).getAllByRole("row");
  expect(within(rows[0]).getAllByRole("columnheader").map(cell => cell.textContent)).toEqual([
    t("workstations.overview.station"), t("workstations.overview.os"),
    t("workstations.overview.logon"), t("workstations.overview.agent"),
    t("workstations.overview.hardware_changed"),
  ]);
  expect(rows).toHaveLength(4);
  rows.slice(1).forEach((row, index) => {
    const cells = within(row).getAllByRole("cell");
    expect(within(cells[0]).getByRole("link", { name: `WS-AD-${index + 1}`, description: "example.test" })).toBeTruthy();
    expect(cells[1].textContent).toBe("Windows 11");
    expect(cells[2].textContent).toBe("—");
    expect(cells[3].textContent).toContain(t("workstations.overview.agent_missing"));
    expect(within(cells[3]).getByRole("link", { name: t("workstations.overview.install_agent") }).getAttribute("href"))
      .toBe("/app/agents?register=1");
  });
  expect(screen.queryByText(t("state.partial.title"))).toBeNull();
});

it("shows the workgroup station with an empty domain subtitle under a selected AD domain", async () => {
  withWorkgroup = true;
  window.history.replaceState(null, "", "/app/report/workstations.overview?domain=11");
  mount();
  const station = await screen.findByRole("link", { name: "WS-WORKSPACE-002" });
  expect(within(station).queryByText("—")).toBeNull();
  expect(screen.getByRole("link", { name: "WS-WORKSPACE-001", description: "synthetic.invalid" })).toBeTruthy();
  expect(requests.find(url => url.pathname.endsWith("/data"))?.searchParams.get("domain")).toBe("11");
});

it.each(["ru", "en"] as const)("pages the fleet and narrows 200 rows to a single source (%s)", async locale => {
  setLocale(locale); mount();
  const tableName = t("workstations.overview.stations");
  const fleetRows = () => (screen.getByRole("table", { name: tableName }) as HTMLTableElement).tBodies[0].rows;
  await screen.findByRole("table", { name: tableName });
  fireEvent.click(screen.getByRole("radio", { name: "200" }));
  await waitFor(() => expect(fleetRows().length).toBe(200));
  expect(requests.filter(url => url.pathname.endsWith("/data")).at(-1)?.searchParams.get("limit")).toBe("200");
  expect(screen.queryByRole("region", { name: t("reports.summaryAria") })).toBeNull();
  expect(screen.queryByText(t("state.partial.title"))).toBeNull();
  expect(screen.queryByRole("columnheader", { name: t("workstations.workspace.collection") })).toBeNull();
  expect(within(fleetRows()[0]).getByRole("img", { name: t("workstations.workspace.collection_enabled") }).getAttribute("title"))
    .toBe(t("workstations.workspace.collection_enabled"));
  const fleet = new URLSearchParams(window.location.search); fleet.set("source_instance_id", source);
  window.history.pushState(null, "", `${window.location.pathname}?${fleet}`); window.dispatchEvent(new PopStateEvent("popstate"));
  await waitFor(() => expect(fleetRows().length).toBe(1));
  expect(screen.getByRole("link", { name: "WS-WORKSPACE-001" })).toBeTruthy();
  expect(new URLSearchParams(window.location.search).get("limit")).toBe("200");
  expect(invalidRequests).toEqual([]);
});

it.each(["ru", "en"] as const)("uses the real registry for fleet → full station → grouped fact → permitted evidence → collection → exact return (%s)", async locale => {
  setLocale(locale);
  const fleet = new URLSearchParams(window.location.search);
  fleet.set("limit", "200");
  fleet.set("source_instance_id", source);
  window.history.replaceState(null, "", `${window.location.pathname}?${fleet}`);
  mount();
  fireEvent.click(await screen.findByRole("link", { name: "WS-WORKSPACE-001" }));
  await openAllEvents();
  expect(screen.queryByRole("dialog")).toBeNull();
  fireEvent.click(screen.getByRole("link", { name: t("workstations.workspace.event_4624") }));
  const facts = await screen.findByRole("region", { name: t("workstations.workspace.event_facts") });
  expect(within(facts).getByRole("heading", { name: t("workstations.workspace.event_4624") }).getAttribute("title")).toBe("Synthetic grouped sign-ins");
  expect(within(facts).getByText("39")).toBeTruthy();
  expect(within(facts).queryByText(/Saved event|Сохранённ/)).toBeNull();
  expect(within(facts).getByText(t("workstations.workspace.group_boundary"))).toBeTruthy();
  expect(within(facts).queryByRole("link", { name: t("workstations.workspace.original") })).toBeNull();
  const groupLink = new URL(within(facts).getByRole("link", { name: t("workstations.workspace.group_journal") }).getAttribute("href")!, window.location.origin);
  expect(groupLink.searchParams.get("source_instance_id")).toBe(source); expect(groupLink.searchParams.get("expand")).toBe("101");
  fireEvent.click(screen.getByRole("button", { name: t("workstations.workspace.back_events") }));
  fireEvent.click(await screen.findByRole("link", { name: t("workstations.workspace.event_1102") }));
  const evidence = new URL(screen.getByRole("link", { name: t("workstations.workspace.original") }).getAttribute("href")!, window.location.origin);
  expect(evidence.pathname).toBe("/app/events/102");
  expect(evidence.searchParams.get("return_to")).toBe(window.location.pathname + window.location.search);
  expect(screen.getByRole("link", { name: new RegExp(t("workstations.workspace.finding", { id: "7" })) }).getAttribute("href")).toContain("id=7");
  fireEvent.click(screen.getByRole("button", { name: t("workstations.workspace.collection_tab") }));
  expect(await screen.findByRole("table", { name: t("workstations.workspace.profile_events") })).toBeTruthy();
  expect(screen.getByText(source)).toBeTruthy();
  fireEvent.click(screen.getByRole("link", { name: t("workstations.workspace.back_fleet") }));
  await screen.findByRole("table", { name: t("workstations.overview.stations") });
  const returned = new URLSearchParams(window.location.search);
  for (const [key, value] of fleet) expect(returned.get(key)).toBe(value);
  expect(returned.has("station")).toBe(false);
  expect(returned.get("selected_station")).toBe(stationId);
  expect(invalidRequests).toEqual([]);
  const detailCalls = requests.filter(url => url.pathname.includes("/detail"));
  expect(detailCalls.length).toBeGreaterThan(0);
  for (const url of detailCalls) {
    expect(url.searchParams.get("domain")).toBe("11"); expect(url.searchParams.get("source_instance_id")).toBe(source);
    expect(url.searchParams.get("from")).toBe(from); expect(url.searchParams.get("to")).toBe(to);
    expect(url.searchParams.has("search")).toBe(false); expect(url.searchParams.has("collection")).toBe(false);
  }
});

it.each(["en", "ru"] as const)("localizes classes in station events and device details (%s)", async locale => {
  setLocale(locale);
  const classes = ["network", "PrintQueue", "AudioEndpoint", "HIDClass"];
  const labels = locale === "ru" ? ["Сетевой адаптер", "Принтер", "Аудио", "Устройство ввода"]
    : ["Network", "Printer", "Audio", "Input device"];
  const respond = vi.mocked(fetch).getMockImplementation()!;
  vi.mocked(fetch).mockImplementation(async (input, options) => {
    const response = await respond(input, options);
    if (!String(input).includes("detail_part=events")) return response;
    const result = await response.json() as StationDetailResult;
    result.detail!.events.items = classes.map((device_class, i) => ({
      ...events[3], id: 410 + i, workstation_event: { device_class, device_name: `Device ${i}` },
    }));
    return Response.json(result);
  });
  mount();
  fireEvent.click(await screen.findByRole("link", { name: "WS-WORKSPACE-001" }));
  await openAllEvents();
  for (const [i, label] of labels.entries()) {
    const link = await screen.findByRole("link", { name: new RegExp(`Device ${i}`) });
    expect(link.closest("tr")?.textContent).toContain(label);
    fireEvent.click(link);
    const facts = await screen.findByRole("region", { name: t("workstations.workspace.event_facts") });
    expect(within(facts).getByText(label)).toBeTruthy();
    fireEvent.click(screen.getByRole("button", { name: t("workstations.workspace.back_events") }));
  }
});

it.each(["en", "ru"] as const)("shows the program, parent, account, device and collected command line (%s)", async locale => {
  setLocale(locale); mount();
  const firstStation = await screen.findByRole("link", { name: "WS-WORKSPACE-001" });
  const fleetRow = firstStation.closest("tr")!;
  expect(within(fleetRow).getByText("Windows 11 24H2").title).toBe("Windows 11 26100");
  expect(within(fleetRow).getByText(/\b0?9:03\b/)).toBeTruthy();
  const missingLogon = (await screen.findByRole("link", { name: "WS-WORKSPACE-002" })).closest("tr")!;
  expect(within(missingLogon).getAllByRole("cell")[2].textContent).toBe("—");
  fireEvent.click(firstStation);
  await openAllEvents();
  const process = await screen.findByRole("link", { name: /notepad\.exe/ });
  const row = within(process.closest("tr")!);
  expect(row.getByText(/explorer\.exe/)).toBeTruthy();
  expect(row.getByText("WS-WORKSPACE-001\\alice")).toBeTruthy();
  expect(row.getByText("3")).toBeTruthy();
  expect(row.getByText('notepad.exe "<draft>.txt"')).toBeTruthy();
  expect(row.queryByText(/Saved event|Сохранённ/)).toBeNull();
  expect(screen.getByText(new RegExp(t("workstations.activity.device_storage")))).toBeTruthy();
  expect(screen.getByRole("link", { name: /Example USB drive/ })).toBeTruthy();
  fireEvent.click(process);
  const facts = await screen.findByRole("region", { name: t("workstations.workspace.event_facts") });
  expect(within(facts).getByText("C:\\Tools\\notepad.exe")).toBeTruthy();
  expect(within(facts).getByText('notepad.exe "<draft>.txt"')).toBeTruthy();
  expect(facts.querySelector("draft")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: t("workstations.workspace.back_events") }));
  fireEvent.click(await screen.findByRole("link", { name: /calc\.exe/ }));
  const noCommand = await screen.findByRole("region", { name: t("workstations.workspace.event_facts") });
  expect(within(noCommand).queryByText(t("workstations.workspace.command_line"))).toBeNull();
});

it("opens a direct station URL independently of the fleet page and resets only event paging when its size changes", async () => {
  const query = new URLSearchParams(window.location.search);
  query.set("station", stationId); query.set("cursor", "bound-fleet-page"); query.set("event_cursor", "bound-event-page");
  query.set("event_history", "[null]"); query.set("event_page", "1"); query.set("event_limit", "25");
  window.history.replaceState(null, "", `/app/report/workstations.overview?${query}`);
  mount(); await screen.findByRole("table", { name: t("workstations.workspace.station_events") });
  expect(requests.some(url => url.pathname.endsWith("/data"))).toBe(false);
  expect(requests.some(url => url.searchParams.get("detail_part") === "activity")).toBe(false);
  expect(requests.find(url => url.searchParams.get("detail_part") === "events")?.searchParams.get("event_cursor")).toBe("bound-event-page");
  fireEvent.click(screen.getByRole("radio", { name: "200" }));
  await waitFor(() => expect(requests.filter(url => url.pathname.includes("/detail")).at(-1)?.searchParams.get("event_limit")).toBe("200"));
  const last = requests.filter(url => url.pathname.includes("/detail")).at(-1)!;
  expect(last.searchParams.has("event_cursor")).toBe(false); expect(last.searchParams.has("cursor")).toBe(false);
  expect(new URLSearchParams(window.location.search).get("cursor")).toBe("bound-fleet-page");
  expect(invalidRequests).toEqual([]);
});

it("restores the original fleet time and cursor after applying a different station event window", async () => {
  mount(); fireEvent.click(await screen.findByRole("link", { name: "WS-WORKSPACE-001" }));
  await openAllEvents();
  fireEvent.click(screen.getByLabelText(new RegExp(t("period.custom")), { selector: "summary" }));
  fireEvent.change(screen.getByLabelText(t("period.from")), { target: { value: "2026-11-25T09:30:00.123" } });
  fireEvent.click(screen.getByRole("button", { name: t("filters.apply") }));
  await waitFor(() => expect(new URLSearchParams(window.location.search).get("from")).toBe("2026-11-25T09:30:00.123Z"));
  fireEvent.click(screen.getByRole("link", { name: t("workstations.workspace.back_fleet") }));
  await screen.findByRole("table", { name: t("workstations.overview.stations") });
  expect(new URLSearchParams(window.location.search).get("from")).toBe(from);
  expect(new URLSearchParams(window.location.search).get("to")).toBe(to);
});

it("clears opened station data when the effective session loses access", async () => {
  const view = mount(); fireEvent.click(await screen.findByRole("link", { name: "WS-WORKSPACE-001" }));
  await openAllEvents();
  denied = true; revision = "revoked"; view.refresh();
  await waitFor(() => expect(screen.queryByText("Synthetic audit cleared")).toBeNull());
  expect(screen.queryByText("SYNTHETIC\\alice")).toBeNull();
  expect(screen.queryByRole("heading", { name: "WS-WORKSPACE-001" })).toBeNull();
});

it.each(["denied", "malformed"] as const)("fails closed on a %s station detail result", async mode => {
  detailMode = mode; mount(); fireEvent.click(await screen.findByRole("link", { name: "WS-WORKSPACE-001" }));
  await screen.findByRole("alert");
  expect(screen.queryByText("Synthetic audit cleared")).toBeNull();
  expect(screen.queryByRole("table", { name: t("workstations.workspace.station_events") })).toBeNull();
});

it("keeps collection metadata available while independently denying the journal branch", async () => {
  detailMode = "events_denied"; mount(); fireEvent.click(await screen.findByRole("link", { name: "WS-WORKSPACE-001" }));
  expect(await screen.findByText(t("workstations.workspace.events_denied"))).toBeTruthy();
  expect(screen.queryByText("Synthetic grouped sign-ins")).toBeNull();
  expect(screen.queryByRole("link", { name: t("workstations.workspace.open_journal") })).toBeNull();
  expect(screen.queryByRole("link", { name: /Programs: 1|Программ: 1/ })).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: t("workstations.workspace.collection_tab") }));
  expect(await screen.findByText(source)).toBeTruthy();
});

it("paints Important without a journal request and keeps the same activity while changing tabs", async () => {
  setLocale("ru"); mount();
  fireEvent.click(await screen.findByRole("link", { name: "WS-WORKSPACE-001" }));
  await screen.findByRole("table", { name: "Важное" });
  const importantTab = screen.getByRole("tab", { name: /^Важное\s.+/ });
  expect(importantTab.getAttribute("aria-selected")).toBe("true");
  const activityRequests = () => requests.filter(url => url.pathname.endsWith("/detail") && url.searchParams.get("detail_part") === "activity");
  expect(activityRequests()).toHaveLength(1);
  expect(requests.filter(url => url.searchParams.get("detail_part") === "events")).toHaveLength(0);
  fireEvent.click(screen.getByRole("tab", { name: "История запусков 1" }));
  expect(await screen.findByRole("cell", { name: "alex" })).toBeTruthy();
  fireEvent.click(screen.getByRole("tab", { name: t("workstations.workspace.events") }));
  await screen.findByRole("table", { name: t("workstations.workspace.station_events") });
  fireEvent.click(importantTab);
  expect(screen.getByRole("table", { name: "Важное" })).toBeTruthy();
  expect(activityRequests()).toHaveLength(1);
});

it("shows the grouped AppData launches, named interactive logons, and a scoped failure link", async () => {
  setLocale("ru"); standShaped = true; mount();
  fireEvent.click(await screen.findByRole("link", { name: "WS-WORKSPACE-001" }));
  const important = await screen.findByRole("table", { name: "Важное" });
  expect(within(important).queryByText(/ms-playwright/)).toBeNull();
  fireEvent.click(within(important).getByRole("button", { name: /Telegram Desktop.*Telegram.exe.*\+1/ }));
  expect(within(screen.getByRole("dialog")).getByText(/ms-playwright/)).toBeTruthy();
  expect(within(important).getByText("27 наблюдений")).toBeTruthy();
  expect(within(important).queryByText("Высокая")).toBeNull();
  fireEvent.click(screen.getByRole("tab", { name: /^История запусков/ }));
  expect(await screen.findByText("USER-ПК\\user")).toBeTruthy();
  expect(screen.getByText("55")).toBeTruthy();
  fireEvent.click(screen.getByRole("tab", { name: /^Входы/ }));
  const logons = await screen.findByRole("table", { name: "Входы" });
  const link = within(logons).getByRole("link", { name: "35 неудачных" });
  const href = new URL(link.getAttribute("href")!, window.location.origin);
  expect(href.searchParams.get("view")).toBe("authentication");
  expect(href.searchParams.get("failed_logons")).toBe("a".repeat(64));
  expect(within(logons).getByText("192.0.2.41")).toBeTruthy();
  fireEvent.click(link);
  const failures = await screen.findByRole("table", { name: t("workstations.workspace.station_events") });
  expect(within(failures).getByText("35")).toBeTruthy();
  expect(within(failures).getAllByRole("row")).toHaveLength(2);
  fireEvent.click(screen.getByRole("tab", { name: /^Устройства/ }));
  const devices = await screen.findByRole("table", { name: "Устройства" });
  expect(within(devices).getByText("Сетевой адаптер")).toBeTruthy();
  expect(within(devices).getByText("Принтер")).toBeTruthy();
  expect(within(devices).getByText("Устройство ввода")).toBeTruthy();
  expect(within(devices).getByText("Аудио")).toBeTruthy();
  expect(within(devices).getAllByText(/Baseus Bowie/)).toHaveLength(1);
  expect(within(devices).getByText("USB Input Device ×4")).toBeTruthy();
  expect(within(devices).queryByRole("columnheader", { name: t("workstations.activity.importance") })).toBeNull();
});

it("filters the fleet as the station name is typed and shows the new columns", async () => {
  setLocale("en"); mount();
  const fleet = await screen.findByRole("table", { name: t("workstations.overview.stations") });
  expect(within(fleet).getByRole("columnheader", { name: "High" })).toBeTruthy();
  expect(within(fleet).getByRole("link", { name: "2 high" }).getAttribute("href")).toContain("station_tab=important");
  expect(within(fleet).getByRole("columnheader", { name: "Hardware" })).toBeTruthy();
  expect(screen.queryByRole("button", { name: t("filters.apply") })).toBeNull();
  fireEvent.change(screen.getByRole("searchbox", { name: t("workstations.workspace.search") }), { target: { value: "USER-ПК" } });
  await waitFor(() => expect(requests.some(url => url.pathname.endsWith("/data") && url.searchParams.get("search") === "USER-ПК")).toBe(true));
});

it("uses Russian agreement for twelve high items and a header without a leading dash", async () => {
  standHeader = true; setLocale("ru"); mount();
  fireEvent.click(await screen.findByRole("link", { name: "WS-WORKSPACE-001" }));
  expect(await screen.findByRole("tab", { name: "Важное 12 высоких" })).toBeTruthy();
  const header = screen.getByRole("heading", { name: "WS-WORKSPACE-001" }).closest("header")!;
  expect(within(header).queryByText("—")).toBeNull();
  expect(within(header).queryByText(t("workstations.workspace.collection_enabled"))).toBeNull();
});

it("keeps the station name while the card is pending and names a failed card", async () => {
  setLocale("en"); mount();
  const link = await screen.findByRole("link", { name: "WS-WORKSPACE-001" });
  const fetchFixture = vi.mocked(fetch).getMockImplementation()!;
  let complete!: (response: Response) => void;
  vi.mocked(fetch).mockImplementation((input, options) => String(input).includes("/detail?")
    ? new Promise(resolve => { complete = resolve; }) : fetchFixture(input, options));
  fireEvent.click(link);
  expect(screen.getByRole("heading", { name: "WS-WORKSPACE-001" })).toBeTruthy();
  expect(screen.queryByRole("alert")).toBeNull();
  await waitFor(() => expect(complete).toBeTypeOf("function"));
  complete(new Response("{}", { status: 503 }));
  const error = await screen.findByRole("alert");
  expect(error.textContent).toContain("Could not load the card for workstation WS-WORKSPACE-001");
  expect(within(error).getByRole("button", { name: t("state.retry") })).toBeTruthy();
});

it("names the failed Launch history tab while keeping the Logons and Hardware data available", async () => {
  setLocale("en"); standShaped = true; withHardware = true; mount();
  const fetchFixture = vi.mocked(fetch).getMockImplementation()!;
  let failPrograms = true;
  vi.mocked(fetch).mockImplementation(async (input, options) => {
    const response = await fetchFixture(input, options);
    if (!failPrograms || !String(input).includes("detail_part=activity")) return response;
    const body: StationDetailResult = await response.json();
    body.detail!.failed_parts = ["programs"];
    body.detail!.activity!.programs = [];
    return Response.json(body);
  });
  fireEvent.click(await screen.findByRole("link", { name: "WS-WORKSPACE-001" }));
  fireEvent.click(await screen.findByRole("tab", { name: /^Launch history/ }));
  const error = await screen.findByRole("alert");
  expect(error.textContent).toContain("Could not load launch history for WS-WORKSPACE-001.");
  expect(within(error).getByRole("button", { name: t("state.retry") })).toBeTruthy();
  fireEvent.click(screen.getByRole("tab", { name: /^Logons/ }));
  expect(await screen.findByText("USER-ПК\\user")).toBeTruthy();
  expect(screen.queryByRole("alert")).toBeNull();
  fireEvent.click(screen.getByRole("tab", { name: "Hardware" }));
  expect(await screen.findByText(/No hardware changes in the selected period/i)).toBeTruthy();
  expect(screen.queryByRole("alert")).toBeNull();
  fireEvent.click(screen.getByRole("tab", { name: "Launch history" }));
  failPrograms = false;
  fireEvent.click(within(await screen.findByRole("alert")).getByRole("button", { name: t("state.retry") }));
  expect(await screen.findByRole("button", { name: "bash.exe" })).toBeTruthy();
  expect(screen.queryByRole("alert")).toBeNull();
});

it("requests the next Launch history page and keeps the complete tab count", async () => {
  setLocale("en"); mount();
  const fetchFixture = vi.mocked(fetch).getMockImplementation()!;
  vi.mocked(fetch).mockImplementation(async (input, options) => {
    const response = await fetchFixture(input, options);
    const url = new URL(String(input), window.location.origin);
    if (url.searchParams.get("detail_part") !== "activity") return response;
    const body = await response.json() as StationDetailResult;
    const detail = body.detail!;
    const template = detail.activity!.programs[0];
    const start = url.searchParams.get("activity_page") === "programs:50" ? 50 : 0;
    detail.activity_totals = { programs: 51 };
    detail.activity!.programs = Array.from({ length: start ? 1 : 50 }, (_, index) => ({
      ...template, name: `program-${start + index}.exe`,
    }));
    return Response.json(body);
  });
  fireEvent.click(await screen.findByRole("link", { name: "WS-WORKSPACE-001" }));
  fireEvent.click(await screen.findByRole("tab", { name: "Launch history 51" }));
  expect(await screen.findByRole("button", { name: "program-0.exe" })).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: t("table.next") }));
  expect(await screen.findByRole("button", { name: "program-50.exe" })).toBeTruthy();
  expect(screen.queryByRole("button", { name: "program-0.exe" })).toBeNull();
  expect(requests.some(url => url.searchParams.get("activity_page") === "programs:50"
    && url.searchParams.get("activity_limit") === "50")).toBe(true);
});

it("omits missing firmware fields and dates the hardware inventory without an empty change table", async () => {
  standShaped = true; withHardware = true; setLocale("ru"); mount();
  fireEvent.click(await screen.findByRole("link", { name: "WS-WORKSPACE-001" }));
  await screen.findByRole("table", { name: "Важное" });
  fireEvent.click(screen.getByRole("tab", { name: "Оборудование" }));
  expect(await screen.findByText(/Опись от .+ За выбранный период изменений оборудования нет/)).toBeTruthy();
  expect(screen.queryByText("Default string")).toBeNull();
  expect(screen.queryByText("Undefined")).toBeNull();
  expect(screen.queryByText(t("workstations.hardware.secure_boot"))).toBeNull();
  expect(screen.queryByRole("table", { name: t("workstations.hardware.history") })).toBeNull();
});

it("offers the authorized agent download for a directory-only workstation without journal tabs", async () => {
  setLocale("en"); directoryOnly = true; mount();
  fireEvent.click(await screen.findByRole("link", { name: "WS-AD-1" }));
  expect(await screen.findByText("No agent is installed on WS-AD-1")).toBeTruthy();
  expect(screen.getByRole("link", { name: "Install agent" }).getAttribute("href")).toBe("/app/agents?register=1");
  expect(screen.queryByRole("tablist")).toBeNull();
});

it("names the station and offers retry when a direct event request fails", async () => {
  setLocale("en"); detailMode = "events_error";
  const query = new URLSearchParams(window.location.search);
  query.set("station", stationId); query.set("station_tab", "events");
  window.history.replaceState(null, "", `/app/report/workstations.overview?${query}`);
  mount();
  expect(await screen.findByText("Could not load events for WS-WORKSPACE-001.")).toBeTruthy();
  expect(screen.getByRole("button", { name: t("state.retry") })).toBeTruthy();
});
