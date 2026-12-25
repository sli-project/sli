// @vitest-environment jsdom
import { chooseOption } from "../../../tests/select-option";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { localeRuntime, setLocale, t } from "../../i18n";
import { ReportRenderer } from "../../app/report-v2/ReportRenderer";
import type { Change, PolicyRow } from "./GpoPolicyCard";
import { projectedSettings as displayLegacySettingRows, type Setting } from "./gpo-settings";
import gpoDeclaration from "../../../../server-dotnet/src/Sli.Server/Gpo/declaration.json";

const older = "2026-11-21T12:00:00Z";
const newer = "2026-11-22T02:00:00Z";
const policies = [
  { id: "linked", display_name: "Linked policy", guid: "b0be2c76-bdae-4110-a727-6158b8f606d3", modification_time: older, link_count: 2, setting_count: 3,
    computer_directory_version: 7, computer_sysvol_version: 7, user_directory_version: 3, user_sysvol_version: 3,
    gpo_status: "UserSettingsDisabled", owner: "Example Operators" },
  { id: "updated", display_name: "Updated policy", modification_time: newer, link_count: 0, setting_count: 1,
    guid: "b0be2c76-bdae-4110-a727-6158b8f606d4",
    computer_directory_version: 12, computer_sysvol_version: 11, user_directory_version: 1, user_sysvol_version: 1, unlinked: true },
  { id: "unobserved", display_name: "Unobserved links", modification_time: older, link_count: null,
    guid: "b0be2c76-bdae-4110-a727-6158b8f606d5",
    computer_directory_version: 7, computer_sysvol_version: null },
];
const snapshot = { observed_at: newer, computer_directory_version: 7, computer_sysvol_version: 7 };
const auditGuid = "{0CCE9215-69AE-11D9-BED3-505054503030}";
const details = {
  settings: [
    { id: "timeout", side: "computer", setting_name: "Timeout", path: "Security/Screen lock", category: "Security", value_display: "600 seconds" },
    { id: "audit", side: "computer", setting_name: "Audit", category: "Logging", value_display: "<img src=x>" },
    { id: "audit-subcategory", side: "computer", setting_name: auditGuid, category: "AuditSetting", value_display: "3" },
    { id: "audit-legacy", side: "computer", setting_name: "{0CCE9242-69AE-11D9-BED3-505054503030}", category: "AuditSetting" },
    { id: "audit-logoff", side: "computer", setting_name: "{0CCE9216-69AE-11D9-BED3-505054503030}", category: "AuditSetting", value_display: "0" },
    { id: "audit-lockout", side: "computer", setting_name: "{0CCE9217-69AE-11D9-BED3-505054503030}", category: "AuditSetting", value_display: "1" },
    { id: "audit-special", side: "computer", setting_name: "{0CCE921B-69AE-11D9-BED3-505054503030}", category: "AuditSetting", value_display: "2" },
    { id: "registry", side: "computer", setting_name: "Example", path: "Software\\Example", category: "Registry", value_display: "42" },
    { id: "inactivity", side: "computer", setting_name: "InactivityTimeoutSecs", category: "Registry",
      path: "Software\\Microsoft\\Windows\\CurrentVersion\\Policies\\System\\InactivityTimeoutSecs", value_display: "891" },
    { id: "service", side: "computer", setting_name: "SeServiceLogonRight", path: "UserRightsAssignment", category: "User Rights Assignment",
      value_display: "LOCAL SERVICE\nNETWORK SERVICE" },
    { id: "masked", side: "computer", setting_name: "Protected setting", category: "Security", value_display: "значение скрыто" },
    { id: "theme", side: "user", setting_name: "Theme", category: "Desktop", value_display: "Enabled" },
  ] satisfies Setting[],
  links: [{ id: "link", scope_name: "Workstations", scope_type: "ou", path: "example.test → Workstations",
    scope_dn: "OU=Workstations,DC=example,DC=test", inherited: true, order: 1, enabled: true, enforced: false,
    wmi_name: "Windows servers", wmi_state: "observed", wmi_queries: ["root\\cimv2: SELECT * FROM Win32_OperatingSystem"] }],
  permissions: [{ id: "permission", trustee_name: "Domain Admins", trustee_sid: "S-1-5-21-100000001-200000002-300000003-512", permission: "GpoEditDeleteModifySecurity" },
    { id: "delegated", trustee_sid: "S-1-5-21-100000001-200000002-300000003-1001", permission: "GpoEdit" },
    { id: "denied", trustee_name: "Example Team", permission: "GpoEdit", denied: true }],
  versions: [snapshot, { ...snapshot, observed_at: older, computer_directory_version: 6, computer_sysvol_version: 6 }],
};
const changes: Change[] = [{ id: "change", object_id: "timeout", object_type: "gpo_setting", field: "value_display", kind: "attribute_changed",
  name: "Timeout", observed_at: newer, before_value: "900 seconds", after_value: "600 seconds" }];
const snapshots = [
  { id: "snapshot-4", observed_at: newer, computer_directory_version: 12, computer_sysvol_version: 11 },
  { id: "snapshot-3", observed_at: older, computer_directory_version: 7, computer_sysvol_version: 7 },
  { id: "duplicate", computer_directory_version: 7, computer_sysvol_version: 7, observed_at: "2026-11-21T14:00:00Z" },
  { id: "snapshot-2", computer_directory_version: 6, computer_sysvol_version: 6, observed_at: "2026-11-20T12:00:00Z" },
  { id: "snapshot-1", computer_directory_version: 5, computer_sysvol_version: 5, observed_at: "2026-11-19T12:00:00Z" },
];
const comparison = [
  { id: "change-1", side: "computer", setting_name: "Timeout", path: "Security/Timeout", kind: "changed", before_value: "900 seconds", after_value: "600 seconds" },
  { id: "change-2", side: "user", setting_name: "Theme", path: "Desktop/Theme", kind: "added", after_value: "Enabled" },
  { id: "change-3", side: "user", setting_name: "Wallpaper", path: "Desktop/Wallpaper", kind: "removed", before_value: "<img src=x>" },
];
const requests: URL[] = [];
const inventorySnapshot = "10000000-0000-0000-0000-000000000001";
const nextSnapshot = "10000000-0000-0000-0000-000000000002";
let latestSnapshot: string;
let expiredSnapshot: string | undefined;
let inventoryPolicies: PolicyRow[];
let rawSettings: Setting[];
let projectedSettings: Setting[] | undefined;
let visibleSettingRows: Setting[] | undefined;
let inventoryState: "partial" | "error";
let aces: Array<Record<string, unknown>> | undefined;
let cardLinks: Array<Record<string, unknown>> | undefined;
let eventCoverage: Record<string, unknown> | undefined;
let policyEvents: Record<string, unknown>[] = [];
let onEventFetch: ((url: URL, signal?: AbortSignal) => Promise<Response> | Response | undefined) | undefined;
let linkedScopesOverride: Array<Record<string, unknown>> | undefined;
let linkedTruncated = false;

beforeEach(() => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  setLocale("en");
  requests.length = 0;
  eventCoverage = undefined;
  policyEvents = [];
  onEventFetch = undefined;
  linkedScopesOverride = undefined;
  linkedTruncated = false;
  latestSnapshot = inventorySnapshot;
  expiredSnapshot = undefined;
  inventoryPolicies = policies;
  rawSettings = details.settings;
  projectedSettings = undefined;
  visibleSettingRows = undefined;
  inventoryState = "partial";
  aces = undefined;
  cardLinks = undefined;
  window.history.replaceState(null, "", "/app/report/ad.gpo.v2?domain=7");
  vi.stubGlobal("fetch", vi.fn(async (input: RequestInfo | URL, init?: RequestInit) => {
    const url = new URL(String(input), window.location.origin);
    requests.push(url);
    const id = url.searchParams.get("policy_id");
    const history = id && url.searchParams.get("tab") === "changes";
    const linked = url.searchParams.get("tab") === "linked_scopes";
    const snapshotList = url.searchParams.has("snapshots");
    const before = url.searchParams.get("before_snapshot");
    const exact = url.searchParams.get("snapshot");
    const supportsVisible = visibleSettingRows !== undefined;
    const eventRequest = url.searchParams.get("policy_events") === "1";
    if (eventRequest && onEventFetch) {
      const custom = await onEventFetch(url, init?.signal ?? undefined);
      if (custom) return custom;
    }
    if (eventRequest && eventCoverage?.simulate_failure) return Response.json({ error: "unavailable" }, { status: 503 });
    const requestsVisible = url.searchParams.get("visible_settings") === "1";
    if (requestsVisible && !supportsVisible) return Response.json({ error: "report_parameter_unknown:visible_settings" }, { status: 400 });
    if (exact && url.searchParams.get("domain") !== "7") return Response.json({ error: "denied" }, { status: 403 });
    if (exact && (exact === expiredSnapshot || ![inventorySnapshot, nextSnapshot].includes(exact))) {
      return Response.json({ error: "missing" }, { status: 404 });
    }
    const observedAt = (exact ?? latestSnapshot) === inventorySnapshot ? older : newer;
    const selected = (exact ?? latestSnapshot) === nextSnapshot ? {
      ...details, setting_rows: undefined, visible_setting_rows: undefined, settings: [{ ...details.settings[0], value_display: "1200 seconds" }],
      links: [{ ...details.links[0], scope_name: "New Workstations" }],
      versions: [{ ...snapshot, computer_directory_version: 12, computer_sysvol_version: 11 }],
    } : { ...details, settings: rawSettings, aces, links: cardLinks ?? details.links, setting_rows: projectedSettings,
      visible_setting_rows: requestsVisible ? visibleSettingRows : undefined, versions: [
      id === "updated" || id === policies[1].guid ? { ...policies[1], observed_at: older } : { ...snapshot, observed_at: older },
    ] };
    const data = { contract_id: "sli.report-result.v2", report_key: "ad.gpo.v2", state: id ? "partial" : inventoryState,
      items: (id ? policies.filter((row) => row.id === id || row.guid === id) : inventoryPolicies).map(row => ({
        ...row, link_count: id ? (row.id === "linked" ? 1 : row.link_count) : row.link_count,
        setting_count: row.id === "linked" ? (selected.visible_setting_rows ?? selected.setting_rows ?? selected.settings).length : row.setting_count,
      })),
      collections: linked ? { linked_scopes: linkedScopesOverride ?? details.links.map((row) => ({ ...row, gpo_guid: policies[0].guid, gpo_name: policies[0].display_name })) }
        : !id ? url.searchParams.get("tab") === "changes" ? { changes } : {} : eventRequest ? { policy_events: policyEvents } : history ? { changes: id === "unobserved" ? [] : changes } :
        snapshotList ? { snapshots: id === "linked" ? snapshots : [{ ...policies[1], id: inventorySnapshot, observed_at: older }] } :
          before ? { snapshot_comparison: before === "snapshot-2" ? [] : comparison } : selected,
      has_more: false, next_cursor: null, series: {},
      window: url.searchParams.get("tab") === "changes" ? { from_utc: older, to_utc_exclusive: newer } : {},
      metrics: [], filter_options: {},
      coverage: { snapshot_id: exact ?? latestSnapshot, domain_id: 7, observed_at_utc: observedAt,
        domain_sid: "S-1-5-21-100000001-200000002-300000003", policy_sources: aces ? { acl: "observed" } : {},
        ...(linked ? { truncated: linkedTruncated, links_state: { status: "observed" } } : {}),
        ...(eventRequest ? eventCoverage : {}), policy_history_state: history ? id === "unobserved" ? "empty" : "ok" : undefined },
      limitations: [{ code: "fixture", text: "Removed collection explanation" }],
    };
    return new Response(JSON.stringify(url.pathname.endsWith("/data") ? data : {
      ...gpoDeclaration.declaration, filter_options: {}, policy_events: eventCoverage !== undefined, visible_settings: supportsVisible ? true : undefined,
    }),
      { headers: { "Content-Type": "application/json" } });
  }));
});
afterEach(() => { cleanup(); setLocale("ru"); vi.unstubAllGlobals(); vi.restoreAllMocks(); });

function renderReport() {
  return render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>
    <ReportRenderer reportKey="ad.gpo.v2"/>
  </QueryClientProvider>);
}

it("keeps source failures off policy rows and labels each part's status icon", async () => {
  inventoryPolicies = [{ ...policies[0], gpo_status: "AllSettingsEnabled", computer_setting_count: 3, user_setting_count: 0,
    reasons: [{ code: "source_failed", category: "unverified", title: "Required source could not be read" },
      { code: "gpt_unavailable", category: "unverified", title: "GPT unavailable" },
      { code: "empty_enabled_side", category: "assignment", title: "Enabled side without settings" }] },
  { ...policies[1], gpo_status: "AllSettingsEnabled", user_setting_count: null }];
  renderReport();
  const row = await screen.findByRole("row", { name: /Linked policy/ });
  expect(row.textContent).not.toMatch(/Required source could not be read|GPT unavailable|Enabled side without settings/);
  expect(within(row).getByRole("img", { name: "User: Enabled, no settings" }).title).toBe("User: Enabled, no settings");
  expect(within(row).getByRole("img", { name: "Computer: Enabled" }).title).toBe("Computer: Enabled");
  const updated = await screen.findByRole("row", { name: /Updated policy/ });
  expect(within(updated).getByRole("img", { name: "User: Enabled" })).toBeTruthy();
});

function openAddress(address: string) {
  cleanup();
  window.history.replaceState(null, "", address);
  return renderReport();
}

function openDetails(id = "linked", tab = "settings", selected?: string) {
  const params = new URLSearchParams({ policy_id: id, domain: "7", snapshot: inventorySnapshot, detail_tab: tab });
  if (selected) params.set("setting", selected);
  return openAddress("/app/report/ad.gpo.v2?" + params);
}

it.each([
  ["en", "Audit Logon", "Success and failure", "Advanced Audit Policy Configuration"],
  ["ru", "Аудит входа в систему", "Успех и отказ", "Расширенная конфигурация политики аудита"],
] as const)("shows readable audit settings for %s", async (locale, name, value, path) => {
  setLocale(locale);
  const { container } = openDetails("linked", "settings", "audit-subcategory");
  const setting = await screen.findByRole("button", { name });
  expect(within(setting.closest("tr")!).getByText(value)).toBeTruthy();
  for (const [label, mode] of locale === "en"
    ? [["Logoff", "Not configured"], ["Account Lockout", "Success"], ["Special Logon", "Failure"]]
    : [["Выход из системы", "Не задано"], ["Блокировка учётной записи", "Успех"], ["Особый вход", "Отказ"]]) {
    const item = screen.getByRole("button", { name: label });
    expect(within(item.closest("tr")!).getByText(mode)).toBeTruthy();
  }
  expect(screen.getByRole("button", { name: locale === "en" ? "Kerberos Authentication Service" : /Служба проверки подлинности Kerberos/ })).toBeTruthy();
  expect(screen.getAllByText(value).length).toBeGreaterThan(0);
  expect(screen.getAllByText(new RegExp(path)).length).toBeGreaterThan(0);
  expect(screen.queryByText(/^(PolicyTarget|SettingValue|SubcategoryGuid|AuditSetting)$/i)).toBeNull();
  expect(screen.queryByText(/SubcategoryName|Extension|RegistrySetting|KeyPath|Blocked|Audit mode|Режим аудита/)).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Example" }));
  expect(screen.getByText("Software\\Example", { selector: "dd" })).toBeTruthy();
  expect(screen.getByText("42", { selector: "dd" })).toBeTruthy();
  expect(container.querySelector('[role="tabpanel"]')!.textContent).not.toMatch(/[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}/i);
});

it("links the inventory name by GUID and keeps its filtered list address", async () => {
  renderReport();
  const search = await screen.findByRole("searchbox", { name: "Policy name or GUID" });
  const guidQuery = `{${policies[1].guid.toUpperCase()}}`;
  fireEvent.change(search, { target: { value: guidQuery } });
  const policy = await screen.findByRole("link", { name: "Updated policy" }, { timeout: 1000 });
  const detail = new URL(policy.getAttribute("href")!, window.location.origin);
  expect(detail.searchParams.get("domain")).toBe("7");
  expect(detail.searchParams.get("policy")).toBe(policies[1].guid);
  expect(detail.searchParams.has("policy_id")).toBe(false);
  expect(detail.searchParams.has("snapshot")).toBe(false);
  expect(detail.searchParams.get("detail_tab")).toBe("settings");
  const back = new URL(detail.searchParams.get("return_to")!, window.location.origin);
  expect(back.searchParams.get("q")).toBe(guidQuery);
  expect(requests.filter((request) => request.searchParams.has("policy_id"))).toHaveLength(0);
});

it("opens a settings count on the counted observation with both components visible", async () => {
  visibleSettingRows = [
    { id: "setting-name", side: "computer", category: "SecurityOptions", path: "SecurityOptions/SystemAccessPolicyName",
      setting_name: "ForceLogoffWhenHourExpire", value_display: "1" },
    { id: "purpose", side: "computer", category: "EFSRecovery Agent", setting_name: "Purpose", value_display: "1.3.6.1.4.1.311.10.3.4.1" },
    details.settings.at(-1)!,
  ];
  projectedSettings = [
    { ...visibleSettingRows[0], setting_name: "SystemAccessPolicyName", value_display: "ForceLogoffWhenHourExpire" },
    { ...visibleSettingRows[0], id: "setting-value", path: "SecurityOptions/SettingNumber", setting_name: "SettingNumber" },
    ...visibleSettingRows.slice(1),
  ];
  renderReport();
  const link = await screen.findByRole("link", { name: "Linked policy: 3 settings" });
  const exportLink = screen.getByRole("link", { name: "Export CSV" });
  expect(new URL((exportLink as HTMLAnchorElement).href).searchParams.get("visible_settings")).toBe("1");
  const address = link.getAttribute("href")!;
  const detail = new URL(address, window.location.origin);
  expect(detail.searchParams.get("snapshot")).toBe(inventorySnapshot);
  latestSnapshot = nextSnapshot;

  openAddress(address);
  const table = await screen.findByRole("table", { name: "Settings" });
  expect(requests.find((request) => request.searchParams.get("snapshot") === inventorySnapshot)?.searchParams.get("visible_settings")).toBe("1");
  expect(screen.getByRole("tab", { name: "Settings 3" })).toBeTruthy();
  expect(within(table).getAllByRole("row")).toHaveLength(4);
  expect(within(table).getByRole("button", { name: "Theme" })).toBeTruthy();
  expect(within(table).getByRole("row", { name: /Force sign-out.*Enabled/ })).toBeTruthy();
  expect(within(table).getByRole("row", { name: /Certificate purpose.*Encrypting File System/ })).toBeTruthy();
  fireEvent.click(within(table).getByRole("button", { name: /Force sign-out/ }));
  expect(new URL(window.location.href).searchParams.get("setting")).toBe("setting-name");
  expect(screen.getByRole("button", { name: "Computer 2" })).toBeTruthy();
  const user = screen.getByRole("button", { name: "User 1" });
  fireEvent.click(user);
  expect(within(table).getAllByRole("row")).toHaveLength(2);
  expect(within(table).getByRole("button", { name: "Theme" })).toBeTruthy();
  const all = screen.getByRole("button", { name: "All settings 3" });
  fireEvent.click(all);
  expect(within(table).getAllByRole("row")).toHaveLength(4);
});

it("shows the inventory error without a settings link when the collection failed", async () => {
  inventoryState = "error";
  renderReport();
  expect(await screen.findByRole("alert")).toBeTruthy();
  expect(screen.queryByRole("link", { name: "Linked policy: 3 settings" })).toBeNull();
});

it("sorts recent changes first and exports the active filter and sort", async () => {
  renderReport();
  const table = await screen.findByRole("table", { name: "Group Policies" });
  expect(within(table).getAllByRole("row")[1].textContent).toContain("Updated policy");
  expect(requests.find((url) => url.pathname.endsWith("/data"))?.searchParams.get("domain")).toBe("7");
  expect(screen.queryByText("Removed collection explanation")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "With deviations 1" }));
  expect(within(table).getAllByRole("row")).toHaveLength(2);
  fireEvent.click(screen.getByRole("button", { name: "Unlinked 1" }));
  expect(within(table).getAllByRole("row")).toHaveLength(2);
  const exportUrl = new URL(screen.getByRole("link", { name: "Export CSV" }).getAttribute("href")!, window.location.origin);
  expect(exportUrl.searchParams.get("view")).toBe("unlinked");
  fireEvent.change(screen.getByRole("searchbox", { name: "Policy name or GUID" }), { target: { value: "Unobserved" } });
  expect(screen.getByRole("button", { name: "Unlinked" }).getAttribute("aria-pressed")).toBe("true");
  expect(within(table).queryByText("Unobserved links")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "All 1" }));
  expect(within(table).getByText("Unobserved links")).toBeTruthy();
});

it("opens the latest policy by GUID and pins its history request to the returned revision", async () => {
  renderReport();
  const link = await screen.findByRole("link", { name: /^Linked policy$/ });
  const address = link.getAttribute("href")!;
  latestSnapshot = nextSnapshot;
  openAddress(address);
  await screen.findByRole("heading", { name: "Linked policy" });
  expect(screen.getByRole("tab", { name: "Settings 1" }).getAttribute("aria-selected")).toBe("true");
  fireEvent.click(screen.getByRole("tab", { name: "Links 1" }));
  expect(await screen.findByText("New Workstations")).toBeTruthy();
  expect(screen.queryByText("Workstations")).toBeNull();
  expect(document.querySelector("time")?.dateTime).toBe(newer);
  expect(window.location.search).not.toContain("snapshot=");
  fireEvent.click(screen.getByRole("tab", { name: "Permissions" }));
  expect(screen.getByText("Edit, delete, and modify permissions")).toBeTruthy();
  fireEvent.click(screen.getByRole("tab", { name: "Versions" }));
  expect(within(await screen.findByRole("table", { name: "Version history" })).getByText("12 / 11")).toBeTruthy();
  fireEvent.click(await screen.findByRole("tab", { name: "Changes" }));
  expect(await screen.findByText("900 seconds →", { exact: false })).toBeTruthy();
  expect(screen.getByText("600 seconds")).toBeTruthy();
  fireEvent.click(screen.getByRole("tab", { name: "Settings 1" }));
  expect(screen.getByText("1200 seconds")).toBeTruthy();
  expect(screen.queryByText("600 seconds")).toBeNull();
  expect(screen.queryByRole("table", { name: "Group Policies" })).toBeNull();
  const historyRequests = requests.filter(url => url.searchParams.get("tab") === "changes" && url.searchParams.has("snapshot"));
  expect(historyRequests).toHaveLength(1);
  expect(historyRequests[0].searchParams.get("snapshot")).toBe(nextSnapshot);
  const back = screen.getByRole("link", { name: "Back to policies" });
  openAddress(back.getAttribute("href")!);
  expect(await screen.findByRole("link", { name: "Linked policy" })).toBe(document.activeElement);
});

it("finds settings by path and value, expands history inline, and renders host values as text", async () => {
  openDetails("linked", "settings", "timeout");
  const card = await screen.findByRole("tabpanel");
  const search = await within(card).findByRole("searchbox", { name: "Search by name, path or value" });
  fireEvent.change(search, { target: { value: "Screen lock" } });
  const timeout = within(card).getByRole("button", { name: "Timeout" });
  expect(timeout.getAttribute("aria-expanded")).toBe("true");
  const path = within(card).getByText("Security/Screen lock", { selector: "dd" });
  expect(path.closest("details")?.open).toBe(false);
  expect(await within(card).findByText(/was 900 seconds/)).toBeTruthy();
  fireEvent.change(search, { target: { value: "<img" } });
  expect(within(card).getByText("<img src=x>")).toBeTruthy();
  expect(card.querySelector("img")).toBeNull();
  fireEvent.change(search, { target: { value: "" } });
  await chooseOption(within(card).getByLabelText("Section", { selector: "button" }), "Logging");
  expect(within(card).queryByText("Timeout")).toBeNull();
  fireEvent.click(within(card).getByRole("button", { name: "User 1" }));
  expect(within(card).getByRole("button", { name: "Theme" })).toBeTruthy();
  fireEvent.click(within(card).getByRole("button", { name: "Theme" }));
  expect(new URLSearchParams(window.location.search).get("setting")).toBe("theme");
});

it("compares from the selected history row and lets the administrator choose an earlier version", async () => {
  openDetails("linked", "versions");
  const card = within(await screen.findByRole("tabpanel"));
  const history = within(await card.findByRole("table", { name: "Version history" }));
  expect(history.getAllByText("7 / 7")).toHaveLength(1);
  fireEvent.click(within(history.getByRole("row", { name: /7 \/ 7/ })).getByRole("button", { name: "Compare versions" }));
  expect(await card.findByText("No changes")).toBeTruthy();
  const before = card.getByLabelText("Earlier version", { selector: "button" });
  await chooseOption(before, "snapshot-1");
  const result = within(await card.findByRole("table", { name: "Version comparison" }));
  expect(result.getByRole("row", { name: /Timeout.*Changed.*900 seconds.*600 seconds/ })).toBeTruthy();
  expect(result.getByRole("row", { name: /Theme.*Added.*Enabled/ })).toBeTruthy();
  expect(result.getByRole("row", { name: /Wallpaper.*Removed.*<img src=x>/ })).toBeTruthy();
  expect(card.queryByRole("img")).toBeNull();
  const request = requests.find((url) => url.searchParams.get("before_snapshot") === "snapshot-1")!;
  expect(Object.fromEntries(request.searchParams)).toMatchObject({ policy_id: "linked", domain: "7", before_snapshot: "snapshot-1", after_snapshot: "snapshot-3" });
});

it("keeps versions visible when a policy has fewer than two comparable snapshots", async () => {
  openDetails("updated", "versions");
  const card = within(await screen.findByRole("tabpanel"));
  const history = await card.findByRole("table", { name: "Version history" });
  expect(within(history).getAllByRole("row")).toHaveLength(2);
  expect(card.queryByRole("button", { name: "Compare versions" })).toBeNull();
});

it("opens the exact set counted in the list after a newer collection arrives", async () => {
  renderReport();
  const link = await screen.findByRole("link", { name: new RegExp(`Linked policy.*${details.settings.length} settings`) });
  const address = link.getAttribute("href")!;
  expect(new URL(address, window.location.origin).searchParams.get("snapshot")).toBe(inventorySnapshot);
  latestSnapshot = nextSnapshot;
  openAddress(address);
  const settings = await screen.findByRole("table", { name: "Settings" });
  const visible = details.settings.filter((row) => row.id !== "masked").length;
  expect(within(settings).getAllByRole("row")).toHaveLength(visible + 1);
  expect(await screen.findByRole("tab", { name: `Settings ${visible}` })).toBeTruthy();
  expect(screen.getByRole("button", { name: "Theme" })).toBeTruthy();
  expect(screen.queryByText("1200 seconds")).toBeNull();
});

it("shows the default policy columns and lets users show user versions", async () => {
  inventoryPolicies = policies.map(row => ({ ...row, link_count: 1, unlinked: false, computer_sysvol_version: row.computer_directory_version }));
  renderReport();
  const table = await screen.findByRole("table", { name: "Group Policies" });
  expect(within(table).getByRole("columnheader", { name: "Links" })).toBeTruthy();
  expect(within(table).getByRole("columnheader", { name: "Computer AD / SYSVOL" })).toBeTruthy();
  expect(within(table).queryByRole("columnheader", { name: "User AD / SYSVOL" })).toBeNull();
  expect(within(table).getByRole("img", { name: "User: Disabled" })).toBeTruthy();
  expect(within(table).queryByRole("columnheader", { name: "Owner" })).toBeNull();
  expect(screen.getByRole("button", { name: "Unlinked" })).toBeTruthy();
  expect(within(table).getAllByTitle("Modified in the last 7 days").length).toBeGreaterThan(0);
  const user = userEvent.setup();
  await user.click(screen.getByText("Columns"));
  await user.click(screen.getByRole("checkbox", { name: "User AD / SYSVOL" }));
  expect(within(table).getByRole("columnheader", { name: "User AD / SYSVOL" })).toBeTruthy();
});

it("presents the list range, density, and optional columns for eleven policies", async () => {
  inventoryPolicies = [
    ...policies,
    ...Array.from({ length: 8 }, (_, index) => ({ ...policies[0], id: `list-${index}`, display_name: `Example policy ${index}`,
      guid: `b0be2c76-bdae-4110-a727-${String(615800001000 + index)}` })),
  ];
  const user = userEvent.setup();
  renderReport();
  const table = await screen.findByRole("table", { name: "Group Policies" });
  expect(screen.getByText("1–11 of 11")).toBeTruthy();
  const compact = screen.getByRole("button", { name: "Compact" });
  await user.click(compact);
  expect(compact.getAttribute("aria-pressed")).toBe("true");
  await user.click(screen.getByText("Columns"));
  expect(screen.queryByRole("checkbox", { name: "Owner" })).toBeNull();
  expect(within(table).getByRole("columnheader", { name: "Parts" })).toBeTruthy();
});

it("shows localized values, searchable categories, and protects masked values", async () => {
  setLocale("ru");
  openDetails("linked");
  const card = within(await screen.findByRole("tabpanel"));
  const inactivity = await card.findByRole("button", { name: /бездейств/i });
  expect(inactivity.closest("tr")!.textContent).toMatch(/14\s+мин\s+51\s+с/);
  fireEvent.click(inactivity);
  expect(card.getByText(/Блокирует сеанс/)).toBeTruthy();
  expect(card.queryByRole("button", { name: "Protected setting" })).toBeNull();
  expect(card.queryByText("Значение параметра скрыто")).toBeNull();
  fireEvent.change(card.getByRole("searchbox"), { target: { value: "Назначение прав" } });
  const service = card.getByRole("button", { name: "Вход в систему как служба" }).closest("tr")!;
  expect(within(service).getByText("Учётные записи и группы (2)")).toBeTruthy();
  fireEvent.click(within(service).getByRole("button"));
  expect(card.getByText("LOCAL SERVICE")).toBeTruthy();
  expect(card.getByText("NETWORK SERVICE")).toBeTruthy();
  expect(card.queryByRole("button", { name: /бездейств/i })).toBeNull();
});

it("labels Windows rights and mapped registry settings and formats account policy units in Russian", async () => {
  setLocale("ru");
  projectedSettings = [
    { id: "audit-right", side: "computer", category: "User Rights Assignment", setting_name: "SeAuditPrivilege",
      value_display: "LOCAL SERVICE\nNETWORK SERVICE" },
    { id: "signature", side: "computer", category: "Registry", setting_name: "EnableSecuritySignature",
      path: "MACHINE\\System\\CurrentControlSet\\Services\\LanManServer\\Parameters\\EnableSecuritySignature", value_display: "1" },
    { id: "duration", side: "computer", category: "Account Policy", setting_name: "LockoutDuration", value_display: "15" },
    { id: "threshold", side: "computer", category: "Account Policy", setting_name: "LockoutBadCount", value_display: "10" },
    { id: "age", side: "computer", category: "Account Policy", setting_name: "MaximumPasswordAge", value_display: "42" },
  ];
  openDetails();
  const table = within(await screen.findByRole("table", { name: "Настройки" }));
  expect(table.getByRole("row", { name: /Создание аудитов безопасности.*Учётные записи и группы/ })).toBeTruthy();
  expect(table.getByRole("row", { name: /Сетевой сервер Microsoft: цифровая подпись связи.*Включено/ })).toBeTruthy();
  expect(table.getByRole("row", { name: /15\s+мин/ })).toBeTruthy();
  expect(table.getByRole("row", { name: /10 попыток/ })).toBeTruthy();
  expect(table.getByRole("row", { name: /42\s+дн\.?/ })).toBeTruthy();
});

it("shows who can edit and marks delegated grants without flagging administrators or denied permissions", async () => {
  openDetails("linked", "rights");
  const table = within(await screen.findByRole("table", { name: "Permissions" }));
  expect(table.getByRole("row", { name: /Unresolved account.*Edit settings.*Can edit/ })).toBeTruthy();
  expect(within(table.getByRole("row", { name: /Domain Admins/ })).queryByText("Can edit")).toBeNull();
  expect(table.getByRole("row", { name: /Example Team.*Denied: Edit settings/ })).toBeTruthy();
});

it.each([
  ["en", "There are no Group Policy changes in the selected period."],
  ["ru", "За выбранный период изменений групповых политик нет."],
] as const)("shows an empty policy history without a placeholder table in %s", async (locale, message) => {
  setLocale(locale);
  openDetails("unobserved", "changes");
  const card = within(await screen.findByRole("tabpanel"));
  expect(await card.findByText(message)).toBeTruthy();
  expect(card.queryByRole("table")).toBeNull();
});

it("reports an expired snapshot without loading the current policy or its history", async () => {
  expiredSnapshot = inventorySnapshot;
  latestSnapshot = nextSnapshot;
  openDetails("linked", "links");
  expect(await screen.findByText("Policy data for the selected time is unavailable.")).toBeTruthy();
  expect(screen.getByRole("link", { name: "Back to policies" }).getAttribute("href")).toContain("domain=7");
  expect(requests.filter((url) => url.pathname.endsWith("/data")).map((url) => url.searchParams.get("snapshot"))).toEqual([inventorySnapshot]);
});

it("names the unavailable setting in the selected policy version", async () => {
  openDetails("linked", "settings", "missing-setting");
  expect(await screen.findByText("The selected setting is missing from the policy data for that time.")).toBeTruthy();
  expect(await screen.findByRole("button", { name: "Timeout" })).toBeTruthy();
});

it("searches 120 observed computer settings and expands the complete value and source", async () => {
  const value = "EXAMPLE\\Helpdesk\nEXAMPLE\\Operations\nEXAMPLE\\Audit\nEXAMPLE\\Service Desk";
  const path = "HKLM\\Software\\Policies\\Example\\AuthorizedPrincipals";
  projectedSettings = [
    ...Array.from({ length: 119 }, (_, index) => ({
      id: `setting-${index}`, side: "computer", category: "Registry", setting_name: `Value${index}`, value_display: String(index),
    })),
    { id: "principals", side: "computer", category: "Registry", setting_name: path, path, value_display: value,
      source_xml_path: "/GPO/Computer/ExtensionData/Extension/RegistrySetting", source_status: "observed" },
  ] as typeof details.settings;
  openDetails();
  const computer = await screen.findByRole("button", { name: "Computer 120" });
  fireEvent.click(computer);
  fireEvent.change(screen.getByRole("searchbox"), { target: { value: "AuthorizedPrincipals" } });
  fireEvent.click(screen.getByRole("button", { name: "AuthorizedPrincipals" }));
  expect(screen.getByText(value, { selector: "dd", normalizer: (text) => text })).toBeTruthy();
  expect(screen.getByText(path, { selector: "dd" })).toBeTruthy();
  expect(screen.getByText("/GPO/Computer/ExtensionData/Extension/RegistrySetting")).toBeTruthy();
});

it("distinguishes unavailable links and SYSVOL from an observed zero and opens version details", async () => {
  renderReport();
  const table = within(await screen.findByRole("table", { name: "Group Policies" }));
  expect(table.getByRole("row", { name: /Unobserved links.*Links not collected.*7.*SYSVOL not read/ })).toBeTruthy();
  const mismatch = table.getByRole("link", { name: /12 \/ 11.*Versions differ/ });
  const address = mismatch.getAttribute("href")!;
  expect(new URL(address, window.location.origin).searchParams.get("detail_tab")).toBe("versions");
  fireEvent.click(screen.getByRole("button", { name: "Unlinked 1" }));
  expect(table.getByRole("row", { name: /Updated policy/ })).toBeTruthy();
  expect(table.queryByRole("row", { name: /Unobserved links/ })).toBeNull();
  openAddress(address);
  expect(await screen.findByText("Computer: AD and SYSVOL versions differ")).toBeTruthy();
});

it("opens a single-table inventory with quick links to the full card", async () => {
  renderReport();
  const table = within(await screen.findByRole("table", { name: "Group Policies" }));
  fireEvent.click(table.getByRole("row", { name: /Linked policy/ }));
  const preview = within(await screen.findByRole("dialog", { name: "Linked policy" }));
  expect(preview.queryByRole("table")).toBeNull();
  const open = new URL(preview.getByRole("link", { name: "Links" }).getAttribute("href")!, window.location.origin);
  expect(Object.fromEntries(open.searchParams)).toMatchObject({ detail_tab: "links", snapshot: inventorySnapshot });
  expect(screen.getByRole("table", { name: "Group Policies" })).toBeTruthy();
});

it("counts the same change records on the list and the history tab", async () => {
  renderReport();
  const title = await screen.findByRole("heading", { name: "Recent GPO changes" });
  expect(title.closest("header")?.textContent).toContain("1");
  fireEvent.click(within(title.closest("section")!).getByRole("button"));
  const history = await screen.findByRole("table", { name: "Changes" });
  expect(within(history).getAllByRole("row").filter(row => within(row).queryAllByRole("cell").length)).toHaveLength(1);
});

it("showcases observed inheritance and WMI in both links views", async () => {
  renderReport();
  fireEvent.click(await screen.findByRole("tab", { name: "Links and inheritance" }));
  const scope = await screen.findByText(/Workstations · 1/);
  expect(scope.closest("details")?.open).toBe(false);
  expect(scope.closest("details")?.querySelector("table")).toBeNull();
  fireEvent.click(scope);
  expect(scope.closest("details")?.open).toBe(true);
  const inventory = within(await screen.findByRole("table", { name: "Links and inheritance" }));
  const row = inventory.getByRole("row", { name: /Linked policy.*Workstations.*OU.*example.test.*Inherited.*Yes.*No.*1.*Windows servers/ });
  fireEvent.click(within(row).getByText("Source data"));
  expect(within(row).getByText(/SELECT \* FROM Win32_OperatingSystem/)).toBeTruthy();
  expect(within(row).queryByText(/client.*applied/i)).toBeNull();
  openDetails("linked", "links");
  const card = within(await screen.findByRole("table", { name: "Links" }));
  expect(card.getByRole("row", { name: /Workstations.*Inherited.*Windows servers/ })).toBeTruthy();
});

it("keeps a deep link to a filtered masked setting out of the table and clipboard", async () => {
  openDetails("linked", "settings", "masked");
  const card = within(await screen.findByRole("tabpanel"));
  expect(card.getByText(/selected setting is missing/)).toBeTruthy();
  expect(card.queryByRole("button", { name: "Copy value" })).toBeNull();
});

it("restores the chosen page, sort, table scroll and focus after opening a policy", async () => {
  vi.spyOn(window, "scrollTo").mockImplementation(() => undefined);
  inventoryPolicies = [
    ...Array.from({ length: 25 }, (_, index) => ({ ...policies[0], id: `policy-${index}`, display_name: `Example policy ${index}`,
      guid: `b0be2c76-bdae-4110-a727-${String(615800000000 + index)}` })),
    ...policies,
  ];
  openAddress("/app/report/ad.gpo.v2?tab=gpos&domain=7&sort=display_name&direction=asc&page=2&page_size=25");
  const policy = await screen.findByRole("link", { name: "Updated policy" });
  const scroll = policy.closest<HTMLElement>(".sli-ds-table__scroll")!;
  scroll.scrollTop = 135;
  policy.addEventListener("click", (event) => event.preventDefault());
  fireEvent.click(policy);
  openAddress(policy.getAttribute("href")!);
  const back = await screen.findByRole("link", { name: "Back to policies" });
  openAddress(back.getAttribute("href")!);
  const restored = await screen.findByRole("link", { name: "Updated policy" });
  expect(restored).toBe(document.activeElement);
  expect(restored.closest<HTMLElement>(".sli-ds-table__scroll")?.scrollTop).toBe(135);
  expect(screen.getByText("26–28 of 28")).toBeTruthy();
  expect(screen.getByRole("columnheader", { name: /Policy.*ascending/ })).toBeTruthy();
});

it("passes the selected period and exact policy observation to the history query", async () => {
  openDetails("linked", "changes");
  const card = within(await screen.findByRole("tabpanel"));
  expect(await card.findByText("600 seconds")).toBeTruthy();
  await chooseOption(card.getByLabelText("Period", { selector: "button" }), "7d");
  expect(await card.findByText("600 seconds")).toBeTruthy();
  expect(requests.some((url) => url.searchParams.get("period") === "7d" &&
    url.searchParams.get("policy_id") === "linked" && url.searchParams.get("snapshot") === inventorySnapshot)).toBe(true);
});

it("shows the policy owner and permission entries without per-row source data", async () => {
  aces = [{ id: "ace", ace_index: 0, trustee_name: "Delegated Operators", trustee_sid: "S-1-5-21-100000001-200000002-300000003-1001",
    rights: ["modify_permissions"], denied: true, inherited: true }];
  openDetails("linked", "rights");
  const table = within(await screen.findByRole("table", { name: "Permissions" }));
  const tab = within(screen.getByRole("tabpanel"));
  expect(tab.getByText("Owner")).toBeTruthy();
  expect(tab.getByText("Example Operators").closest("details")).toBeNull();
  expect(table.getByRole("row", { name: /Delegated Operators.*Denied: Modify permissions.*Inherited/ })).toBeTruthy();
  expect(table.queryByText("Domain Admins")).toBeNull();
  expect(table.queryByText("Source data")).toBeNull();
});

it("counts grouped links, retains inheritance exceptions and marks exact repeats", async () => {
  const direct = { id: "link:root", link_id: "link", scope_name: "example.test", scope_type: "domain",
    enabled: true, enforced: false, order: 6, inherited: false };
  cardLinks = [
    direct, { ...direct, id: "repeat:root", link_id: "repeat" },
    { ...direct, id: "link:work", scope_name: "Workstations", scope_type: "ou", inherited: true },
    { ...direct, id: "link:dev", scope_name: "Development", scope_type: "ou", inherited: true, outcome: "unknown" },
    { ...direct, id: "link:blocked", scope_name: "Isolated", scope_type: "ou", inherited: true, outcome: "blocked" },
  ];
  openDetails("linked", "links");
  expect(await screen.findByRole("tab", { name: "Links 2" })).toBeTruthy();
  const links = within(screen.getByRole("table", { name: "Links" }));
  const linked = links.getByRole("row", { name: /Linked to domain example.test ×2/ });
  const descendants = within(linked).getByText("Inherited links ×2");
  expect(links.queryByText("Not collected")).toBeNull();
  expect(descendants.closest("details")?.open).toBe(false);
  expect(within(linked).getByText("Development")).toBeTruthy();
  expect(links.getByRole("row", { name: /Isolated.*Inheritance blocked/ })).toBeTruthy();
  expect(links.queryByRole("columnheader", { name: "Order" })).toBeNull();
});

it("uses a dash for an unavailable right while keeping the named subject", async () => {
  aces = [{ id: "unavailable-right", trustee_name: "Example Operators", denied: null }];
  openDetails("linked", "rights");
  const table = within(await screen.findByRole("table", { name: "Permissions" }));
  const row = table.getByRole("row", { name: /Example Operators/ });
  expect(within(row).getByRole("cell", { name: "—" })).toBeTruthy();
  expect(table.queryByText(/not collected/i)).toBeNull();
});

it("uses Windows parameter labels and the same count for known group lists", async () => {
  setLocale("ru");
  const names = ["Expiration Date", "Issued To", "Options", "Allow New CAs", "Require UPNNaming Constraints", "Trust Third Party CAs"];
  projectedSettings = [
    ...names.map<Setting>((setting_name, index) => ({ id: String(index), side: "computer", category: "EFSRecovery Agent", setting_name })),
    { id: "group-right", side: "computer", category: "User Rights Assignment", setting_name: "SeBackupPrivilege",
      value_display: "BUILTIN\\Backup Operators\nNT AUTHORITY\\Authenticated Users\nEveryone" },
  ];
  openDetails();
  const table = within(await screen.findByRole("table", { name: "Настройки" }));
  for (const name of names) expect(table.queryByRole("button", { name })).toBeNull();
  for (const name of ["Срок действия", "Кому выдан", "Параметры сертификата", "Разрешить новые центры сертификации",
    "Требовать ограничения имён участников-пользователей (UPN)", "Доверять сторонним центрам сертификации"]) {
    expect(table.getByRole("button", { name })).toBeTruthy();
  }
  expect(table.getByText("3 группы")).toBeTruthy();
});

it("displays named security settings and omits certificate blobs, masked values and duplicate rows", async () => {
  projectedSettings = [
    { id: "setting-name", side: "computer", category: "SecurityOptions", setting_name: "SystemAccessPolicyName",
      path: "SecurityOptions/SystemAccessPolicyName", value_display: "ForceLogoffWhenHourExpire" },
    { id: "setting-value", side: "computer", category: "SecurityOptions", setting_name: "SettingNumber",
      path: "SecurityOptions/SettingNumber", value_display: "1" },
    { id: "purpose", side: "computer", category: "EFSRecovery Agent", setting_name: "Purpose", value_display: "1.3.6.1.4.1.311.10.3.4.1" },
    { id: "data", side: "computer", category: "EFSRecovery Agent", setting_name: "Data", value_display: "02000000".repeat(40) },
    { id: "masked", side: "computer", category: "Account Policy", setting_name: "Hidden", value_display: "значение скрыто" },
  ];
  projectedSettings.push({ ...projectedSettings[2], id: "duplicate" });
  openDetails();
  expect(await screen.findByRole("tab", { name: "Settings 2" })).toBeTruthy();
  const table = within(screen.getByRole("table", { name: "Settings" }));
  expect(table.getByRole("row", { name: /Force sign-out.*Enabled/ })).toBeTruthy();
  expect(table.getByRole("row", { name: /Certificate purpose.*Encrypting File System/ })).toBeTruthy();
  expect(table.queryByRole("columnheader", { name: "Path" })).toBeNull();
  expect(table.queryByText(/Setting Number|02000000|1\.3\.6\.1|Hidden/)).toBeNull();
});

it.each(["legacy", "current"])("renders the same normalized settings with a %s server", async (apiVersion) => {
  const blob = "0123456789abcdef".repeat(3);
  const setting = (id: string, category: string, setting_name: string, value_display?: string, path?: string): Setting =>
    ({ id, side: "computer", category, setting_name, value_display, path });
  const complexity = setting("complexity-off", "Account Policy", "PasswordComplexity", "0", "Security/PasswordComplexity");
  const duration = setting("duration", "Account Policy", "LockoutDuration", "1", "Security/LockoutDuration");
  const purpose = setting("purpose", "EFSRecovery Agent", "Purpose", "2.999.1000.1.1");
  const audit = setting("unknown-audit", "AuditSetting", "10000000-0000-0000-0000-000000000001", "4");
  const option = setting("option-name", "SecurityOptions", "ExampleOption", undefined, "SecurityOptions/SystemAccessPolicyName");
  const expected = [audit, complexity, duration, purpose, option];
  projectedSettings = [audit, { ...audit, id: "audit-duplicate", setting_name: "10000000-0000-0000-0000-000000000002" },
    complexity, { ...complexity, id: "complexity-duplicate", value_display: "false" },
    duration, { ...duration, id: "duration-duplicate", value_display: "01" },
    purpose, { ...purpose, id: "purpose-duplicate", setting_name: "purpose", value_display: "2.999.1000.1.2" },
    { ...option, setting_name: "SystemAccessPolicyName", value_display: "ExampleOption" },
    setting("option-value", "SecurityOptions", "SettingString", blob, "SecurityOptions/SettingString"),
  ];
  if (apiVersion === "current") {
    visibleSettingRows = expected;
    expect(displayLegacySettingRows(projectedSettings).map(row => row.id)).toEqual(expected.map(row => row.id));
  }

  openDetails();
  expect(await screen.findByRole("tab", { name: "Settings 5" })).toBeTruthy();
  const table = within(screen.getByRole("table", { name: "Settings" }));
  expect(table.getAllByRole("row")).toHaveLength(6);
  expect(table.getByRole("row", { name: /Password must meet complexity.*Disabled/ })).toBeTruthy();
  expect(table.getByRole("row", { name: /Account lockout duration.*1 min/ })).toBeTruthy();
  expect(table.getByRole("button", { name: "Audit subcategory" })).toBeTruthy();
  expect(table.getByRole("button", { name: "Certificate purpose" })).toBeTruthy();
  fireEvent.click(table.getByRole("button", { name: "Example Option" }));
  expect(new URL(window.location.href).searchParams.get("setting")).toBe("option-name");
  expect(table.queryByText(blob, { exact: false })).toBeNull();
});

it.each([
  ["en", false, 1], ["ru", false, 2], ["en", true, 1], ["ru", true, 1],
] as const)("negotiates the EFS count with locale %s and visible support %s", async (language, negotiated, cards) => {
  setLocale(language);
  const efsPurpose = { id: "literal", side: "computer", category: "EFSRecovery Agent", setting_name: "Purpose",
    path: "EFSRecovery Agent/Purpose", value_display: "Encrypting File System" } satisfies Setting;
  const oidPurpose = { ...efsPurpose, value_display: "1.3.6.1.4.1.311.10.3.4.1" };
  projectedSettings = [efsPurpose, { ...oidPurpose, id: "oid" }];
  if (negotiated) visibleSettingRows = [oidPurpose];

  renderReport();
  const expectedListCount = negotiated ? 1 : 2;
  const link = await screen.findByRole("link", { name: language === "en"
    ? `Linked policy: ${expectedListCount} settings` : `Linked policy: настройки (${expectedListCount})` });
  openAddress(link.getAttribute("href")!);
  expect(await screen.findByRole("tab", { name: `${language === "en" ? "Settings" : "Настройки"} ${cards}` })).toBeTruthy();
  const dataRequests = requests.filter(request => request.pathname.endsWith("/data") && request.searchParams.get("tab") !== "changes");
  expect(dataRequests).toHaveLength(2);
  expect(dataRequests.every((request) => request.searchParams.has("visible_settings") === negotiated)).toBe(true);
});

it("collapses only the complete default ACL and exposes an observed permission exception", async () => {
  const domain = "S-1-5-21-100000001-200000002-300000003";
  const all = "00000000-0000-0000-0000-000000000000";
  aces = [
    [domain + "-512", 0xf01ff, all], [domain + "-519", 0xf01ff, all], ["S-1-5-18", 0xf01ff, all],
    ["S-1-5-9", 0x20094, all], ["S-1-5-11", 0x20094, all], ["S-1-5-11", 0x100, "edacfd8f-ffb3-11d1-b41d-00a0c968f939"],
  ].map(([trustee_sid, access_mask, object_type], index) => ({
    id: String(index), trustee_sid, access_mask, object_type, inherited: false, denied: false, propagation_flags: 0,
  }));
  openDetails("linked", "rights");
  const defaults = await screen.findByText("Default permissions");
  expect(defaults.closest("details")?.open).toBe(false);
  expect(within(defaults.closest("details")!).getByText("Enterprise Domain Controllers")).toBeTruthy();
  aces = [...aces, { id: "exception", trustee_name: "Example operators", access_mask: 0x10000, denied: true }];
  openDetails("linked", "rights");
  expect(await screen.findByRole("row", { name: /Example operators.*Denied: Delete the object/ })).toBeTruthy();
  expect(screen.queryByText("Default permissions")).toBeNull();
});


it.each([true, false])("keeps policy changes, application and attribution distinct with agent administration %s", async (manage) => {
  eventCoverage = { policy_events_state: "partial", policy_events_manage: manage, policy_events_truncated: true };
  policyEvents = [5136, 5137, 5141, 6144, 6145, 1058].map(event_id => ({
    event_id, controller: "dc.example.test", channel: event_id === 1058 ? "System" : "Security", observed_at: newer,
    actor: event_id === 5136 ? "AD\\editor" : event_id === 6144 ? "DO-NOT-ATTRIBUTE" : null,
  }));
  openDetails("linked", "changes");
  const events = within(await screen.findByRole("table", { name: "Controller events" }));
  expect(events.getByText("Security 5136")).toBeTruthy();
  expect(events.getByText("System 1058")).toBeTruthy();
  expect(events.getByText("AD\\editor")).toBeTruthy();
  expect(events.queryByText("DO-NOT-ATTRIBUTE")).toBeNull();
  expect(events.getByText("Security settings applied on this controller")).toBeTruthy();
  expect(events.getByText(/does not identify the failing policy/)).toBeTruthy();
  expect(screen.getByText(/Collection may be incomplete/)).toBeTruthy();
  expect(screen.getByText(/latest 100 matching events/)).toBeTruthy();
  expect(screen.queryByRole("link", { name: "Open agent settings" })?.getAttribute("href")).toBe(manage ? "/app/agents" : undefined);
  expect(screen.getByText("Changes between snapshots")).toBeTruthy();
});

it("does not show controller rows, administration or empty claims for a restricted viewer", async () => {
  eventCoverage = { policy_events_state: "restricted", policy_events_manage: true };
  policyEvents = [{ event_id: 5136, actor: "HIDDEN_ACTOR" }];
  openDetails("linked", "changes");
  expect(await screen.findByText("You do not have access to these controller events.")).toBeTruthy();
  expect(screen.queryByText("HIDDEN_ACTOR")).toBeNull();
  expect(screen.queryByRole("link", { name: "Open agent settings" })).toBeNull();
  expect(screen.queryByText("No events in this period.")).toBeNull();
});

it("shows the controller access limit when no matching events can be displayed", async () => {
  eventCoverage = { policy_events_state: "limited" };
  openDetails("linked", "changes");
  expect(await screen.findByText("Only controller logs you can access are shown.")).toBeTruthy();
  expect(screen.queryByText("No events in this period.")).toBeNull();
  expect(screen.queryByRole("table", { name: "Controller events" })).toBeNull();
});

it("loads event facts only on demand and keeps the snapshot history usable if they fail", async () => {
  eventCoverage = { simulate_failure: true };
  openDetails("linked", "settings", "timeout");
  await screen.findByText(/was 900 seconds/);
  expect(requests.some(url => url.searchParams.has("policy_events"))).toBe(false);
  fireEvent.click(screen.getByRole("tab", { name: "Changes" }));
  const alert = await screen.findByRole("alert");
  expect(within(alert).getByText("Controller events could not be loaded.")).toBeTruthy();
  expect(within(alert).getByRole("button", { name: "Retry" })).toBeTruthy();
  expect(screen.getByText("900 seconds →", { exact: false })).toBeTruthy();
  const calls = requests.filter(url => url.searchParams.get("policy_events") === "1");
  expect(calls).toHaveLength(1);
  expect(calls[0].searchParams.get("snapshot")).toBe(inventorySnapshot);
  expect(screen.queryByText("No events in this period.")).toBeNull();
});

it.each([
  ["en", "Controller events could not be loaded.", "Retry", "Controller events"],
  ["ru", "Не удалось загрузить события контроллеров.", "Повторить", "События контроллеров"],
] as const)("retries only controller events after an error state and loads them in %s", async (locale, errorText, retryLabel, caption) => {
  setLocale(locale);
  eventCoverage = { policy_events_state: "error" };
  openDetails("linked", "changes");
  const alert = await screen.findByRole("alert");
  expect(within(alert).getByText(errorText)).toBeTruthy();
  expect(screen.getByText("900 seconds →", { exact: false })).toBeTruthy();
  const historyBefore = requests.filter(url => url.searchParams.get("tab") === "changes" && !url.searchParams.has("policy_events")).length;
  const eventsBefore = requests.filter(url => url.searchParams.get("policy_events") === "1").length;
  eventCoverage = { policy_events_state: "ok" };
  policyEvents = [{ event_id: 5136, controller: "dc.example.test", channel: "Security", observed_at: newer, actor: "EXAMPLE\\editor" }];
  fireEvent.click(within(alert).getByRole("button", { name: retryLabel }));
  const table = within(await screen.findByRole("table", { name: caption }));
  expect(table.getByText("Security 5136")).toBeTruthy();
  expect(table.getByText("EXAMPLE\\editor")).toBeTruthy();
  expect(requests.filter(url => url.searchParams.get("tab") === "changes" && !url.searchParams.has("policy_events"))).toHaveLength(historyBefore);
  expect(requests.filter(url => url.searchParams.get("policy_events") === "1")).toHaveLength(eventsBefore + 1);
});

it.each([
  ["en", "No events in this period."],
  ["ru", "За этот период событий нет."],
] as const)("shows an empty period message for ok controller events in %s", async (locale, emptyText) => {
  setLocale(locale);
  eventCoverage = { policy_events_state: "ok" };
  policyEvents = [];
  openDetails("linked", "changes");
  expect(await screen.findByText(emptyText)).toBeTruthy();
  expect(screen.queryByRole("alert")).toBeNull();
  expect(screen.queryByRole("button", { name: t("state.retry") })).toBeNull();
});

it("keeps unavailable controller events distinct from load errors", async () => {
  eventCoverage = { policy_events_state: "unavailable" };
  openDetails("linked", "changes");
  expect(await screen.findByText("Controller events for this policy are unavailable.")).toBeTruthy();
  expect(screen.queryByRole("alert")).toBeNull();
  expect(screen.queryByRole("button", { name: "Retry" })).toBeNull();
});

it("aborts the previous controller events request when switching periods", async () => {
  eventCoverage = { policy_events_state: "ok" };
  policyEvents = [{ event_id: 1058, controller: "dc.example.test", channel: "System", observed_at: newer, actor: null }];
  const signals = new Map<string, AbortSignal | undefined>();
  onEventFetch = (url, signal) => {
    const period = url.searchParams.get("period") ?? "";
    signals.set(period, signal);
    if (period === "90d") {
      return new Promise<Response>((_resolve, reject) => {
        signal?.addEventListener("abort", () => reject(new DOMException("Aborted", "AbortError")));
      });
    }
    return undefined;
  };
  openDetails("linked", "changes");
  const card = within(await screen.findByRole("tabpanel"));
  await vi.waitFor(() => expect(signals.has("90d")).toBe(true));
  expect(signals.get("90d")?.aborted).toBe(false);
  await chooseOption(card.getByLabelText("Period", { selector: "button" }), "7d");
  await vi.waitFor(() => expect(signals.get("90d")?.aborted).toBe(true));
  const table = within(await screen.findByRole("table", { name: "Controller events" }));
  expect(table.getByText("System 1058")).toBeTruthy();
});

it("still treats legacy audit, metadata and certificate fields as XML", async () => {
  rawSettings = ["PolicyTarget", "SettingValue", "Blocked", "Data"].map(setting_name => ({
    id: setting_name, setting_name, side: "computer", path: "Extension/" + setting_name,
    category: setting_name === "Data" ? "Certificates" : "AuditSetting",
  }));
  const original = changes.length;
  for (const row of rawSettings) changes.push({ ...changes[0], id: row.id, object_id: row.id, name: row.id,
    before_value: row.id === "Data" ? "private-certificate" : "1", after_value: "2" });
  try {
    openDetails("linked", "changes");
    const table = (await screen.findByText(t("reports.gpo.audit.mode"))).closest("table")!;
    expect(table.textContent).toContain(t("reports.gpo.audit.success") + " → " + t("reports.gpo.audit.failure"));
    expect(table.textContent).toContain(t("reports.gpo.audit.path", { side: t("reports.gpo.audit.computer_configuration") }));
    expect(table.textContent).not.toMatch(/private-certificate|PolicyTarget|SettingValue|Blocked/);
  } finally {
    changes.splice(original);
  }
});

it.each(["en", "ru"] as const)("keeps template labels and values in history and comparisons (%s)", async locale => {
  setLocale(locale);
  const diff = locale === "ru" ? "Включено → Отключено" : "Enabled → Disabled";
  const names = ["Data", "Blocked", "PolicyTarget", "SettingValue", "Extension", "AdmSetting"];
  rawSettings = [...names, "RawData"].map(setting_name => ({
    id: setting_name, setting_name, side: "computer", path: "Policy",
    category: setting_name === "SettingValue" ? "Audit preferences" : "Certificates",
    value_display: setting_name === "RawData" ? "значение скрыто" : "Disabled",
  }));
  const oldChanges = changes.length;
  const oldComparison = comparison.length;
  for (const row of rawSettings) {
    const values = { before_value: "Enabled", after_value: row.value_display! };
    changes.push({ ...changes[0], ...values, id: row.id, object_id: row.id, name: row.id });
    comparison.push({ ...comparison[0], ...row, ...values, setting_name: row.id, path: "Policy" });
  }
  const removed = { ...changes[0], id: "gone", object_id: "gone", name: "Blocked", path: "Policy",
    kind: "object_removed", field: "", before_value: "", after_value: "" };
  changes.push(removed, { ...removed, id: "legacy", object_id: "legacy", path: "Security/Blocked" });
  try {
    openDetails("linked", "changes");
    await screen.findByText("Data");
    for (const name of names) {
      expect(screen.getAllByText(name).some(cell => cell.closest("tr")?.textContent?.includes(diff))).toBe(true);
    }
    expect(screen.getAllByText("Blocked")).toHaveLength(2);
    expect(screen.queryByText(/значение скрыто/)).toBeNull();
    openDetails("linked", "versions");
    const history = within(await screen.findByRole("table", { name: t("reports.gpo.version_history") }));
    fireEvent.click(within(history.getByRole("row", { name: /7 \/ 7/ })).getByRole("button"));
    await screen.findByText(t("reports.gpo.snapshot_comparison_equal"));
    await chooseOption(screen.getByLabelText(t("reports.gpo.version_before"), { selector: "button" }), "snapshot-1");
    await screen.findByText("Data");
    for (const name of names) expect(screen.getByText(name).closest("tr")?.textContent).toContain(diff);
    expect(screen.queryByText("RawData")).toBeNull();
  } finally {
    changes.splice(oldChanges);
    comparison.splice(oldComparison);
  }
});

it.each(["en", "ru"] as const)("shows one template with localized values in settings, changes and versions (%s)", async locale => {
  setLocale(locale);
  const enabled = locale === "ru" ? "Включено" : "Enabled";
  const disabled = locale === "ru" ? "Отключено" : "Disabled";
  const template = { id: "template", side: "computer" as const, category: "Display", setting_name: "BitLocker",
    path: "Policy", source_xml_path: "Extension/Policy", value_display: "Enabled\nCount: 42\nShow: Disabled" };
  rawSettings = [template];
  projectedSettings = [template];
  visibleSettingRows = [template];
  const change = { ...changes[0], id: "template-change", object_id: template.id, name: "BitLocker", before_value: "Enabled", after_value: "Disabled" };
  changes.push(change);
  comparison.push({ ...comparison[0], id: "template-diff", setting_name: "BitLocker", path: "Policy", before_value: "Enabled", after_value: "Disabled" });
  try {
    openDetails("linked", "settings", template.id);
    const button = await screen.findByRole("button", { name: "BitLocker" });
    const table = button.closest("table")!;
    expect(button.getAttribute("aria-expanded")).toBe("true");
    expect(table.querySelector("dd")?.textContent).toBe(enabled + "\nCount: 42\nShow: " + disabled);
    expect(table.textContent).not.toMatch(/Category|Explain|Policy|State|Supported/);
    openDetails("linked", "changes");
    const diff = enabled + " → " + disabled;
    expect((await screen.findByText("BitLocker")).closest("tr")?.textContent).toContain(diff);
    openDetails("linked", "versions");
    const history = within(await screen.findByRole("table", { name: t("reports.gpo.version_history") }));
    fireEvent.click(within(history.getByRole("row", { name: /7 \/ 7/ })).getByRole("button"));
    await screen.findByText(t("reports.gpo.snapshot_comparison_equal"));
    await chooseOption(screen.getByLabelText(t("reports.gpo.version_before"), { selector: "button" }), "snapshot-1");
    expect((await screen.findByText("BitLocker")).closest("tr")?.textContent).toContain(diff);
  } finally {
    changes.pop();
    comparison.pop();
  }
});

it("T47: shows sequential winning order per OU group across pagination, dashes inactive/unknown/truncated, and displays server winning_order in PolicyCardLinks", async () => {
  const user = userEvent.setup();
  const baseOu = { scope_name: "Finance", scope_type: "ou", scope_dn: "OU=Finance,DC=example,DC=test", path: "Finance", inherited: false, enabled: true, enforced: false };
  const unknownOu = { scope_name: "Lab", scope_type: "ou", scope_dn: "OU=Lab,DC=example,DC=test", path: "Lab", inherited: false, enabled: true, enforced: false };
  linkedScopesOverride = [
    { ...baseOu, id: "all-dis", gpo_name: "All Disabled Enforced", enforced: true, gpo_status: "AllSettingsDisabled", order: 1 },
    { ...baseOu, id: "comp-dis", gpo_name: "User Half Active", gpo_status: "ComputerSettingsDisabled", order: 1 },
    { ...baseOu, id: "user-dis", gpo_name: "Computer Half Active", gpo_status: "UserSettingsDisabled", order: 2 },
    { ...baseOu, id: "no-stat", gpo_name: "Missing Status Active", order: 3 },
    { ...baseOu, id: "link-dis", gpo_name: "Disabled Link", enabled: false, order: 4 },
    { ...baseOu, id: "link-blk", gpo_name: "Blocked Link", path: "example.test → Finance", inherited: true, inheritance_blocked: true, order: 1 },
    ...Array.from({ length: 24 }, (_, idx) => ({
      ...baseOu, id: `extra-${idx}`, gpo_name: `Extra Policy ${idx + 1}`, order: idx + 4,
    })),
    { ...unknownOu, id: "unk-ok", gpo_name: "Lab Active", order: 1 },
    { ...unknownOu, id: "unk-bad", gpo_name: "Lab Unknown", outcome: "unknown", order: 2 },
  ];
  const orderCol = (table: HTMLElement) => {
    const headers = within(table).getAllByRole("columnheader").map((th) => th.textContent?.trim());
    const idx = headers.indexOf("Order");
    expect(idx, `Order column missing in headers: ${JSON.stringify(headers)}`).toBeGreaterThanOrEqual(0);
    return idx;
  };
  const dataRows = (table: HTMLElement) => [...table.querySelectorAll<HTMLElement>("tbody tr")];
  const cellAt = (row: HTMLElement, col: number) => {
    const cells = within(row).getAllByRole("cell");
    expect(cells[col], `col ${col} missing in row: ${row.innerHTML}`).toBeTruthy();
    return cells[col].textContent?.trim();
  };

  openAddress("/app/report/ad.gpo.v2?domain=7&tab=linked_scopes");
  const financeSummary = await screen.findByText(/Finance · 30/);
  await user.click(financeSummary);
  const financeTable = await screen.findByRole("table", { name: "Links and inheritance" });
  const col = orderCol(financeTable);
  const firstPageRows = dataRows(financeTable);
  expect(firstPageRows[0].textContent).toContain("Extra Policy 24");
  expect(cellAt(firstPageRows[0], col)).toBe("1");
  expect(firstPageRows[1].textContent).toContain("Extra Policy 23");
  expect(cellAt(firstPageRows[1], col)).toBe("2");
  expect(firstPageRows[2].textContent).toContain("Extra Policy 22");
  expect(cellAt(firstPageRows[2], col)).toBe("3");
  expect(firstPageRows[24].textContent).toContain("Missing Status Active");
  expect(cellAt(firstPageRows[24], col)).toBe("25");
  expect(firstPageRows.map((row) => cellAt(row, col))).toEqual([
    ...Array.from({ length: 27 }, (_, i) => String(i + 1)),
    "—", "—", "—",
  ]);

  // Go to page 2 -> active rows #26 and #27 keep their ranks, inactive rows (AllSettingsDisabled, Disabled, Blocked) have "—"
  const nextButtons = screen.getAllByRole("button", { name: /Next|Следующая/ });
  await user.click(nextButtons[0]);
  const page2Rows = dataRows(financeTable);
  expect(page2Rows.find((r) => r.textContent?.includes("Computer Half Active"))).toBeTruthy();
  expect(cellAt(page2Rows.find((r) => r.textContent?.includes("Computer Half Active"))!, col)).toBe("26");
  expect(page2Rows.find((r) => r.textContent?.includes("User Half Active"))).toBeTruthy();
  expect(cellAt(page2Rows.find((r) => r.textContent?.includes("User Half Active"))!, col)).toBe("27");
  for (const name of ["All Disabled Enforced", "Disabled Link", "Blocked Link"]) {
    const row = page2Rows.find((r) => r.textContent?.includes(name));
    expect(row, name).toBeTruthy();
    expect(cellAt(row!, col)).toBe("—");
  }

  // Group with outcome: "unknown" shows "—" for every row in that group
  await user.click(financeSummary);
  await user.click(screen.getByText(/Lab · 2/));
  const labTable = await screen.findByRole("table", { name: "Links and inheritance" });
  const labCol = orderCol(labTable);
  for (const row of dataRows(labTable)) {
    expect(cellAt(row, labCol)).toBe("—");
  }

  // Truncated response -> all rows in Finance also show "—"
  linkedTruncated = true;
  openAddress("/app/report/ad.gpo.v2?domain=7&tab=linked_scopes");
  await user.click(await screen.findByText(/Finance · 30/));
  const truncTable = await screen.findByRole("table", { name: "Links and inheritance" });
  const truncCol = orderCol(truncTable);
  for (const row of dataRows(truncTable)) {
    expect(cellAt(row, truncCol)).toBe("—");
  }

  // PolicyCardLinks displays server winning_order (1 and —) instead of raw gPLink order (6 and 11)
  cardLinks = [
    { id: "c1", scope_name: "example.test", scope_type: "domain", path: "example.test", enabled: true, enforced: false, order: 6, winning_order: 1, inherited: false },
    { id: "c2", scope_name: "Sales", scope_type: "ou", path: "Sales", enabled: true, enforced: false, order: 11, winning_order: null, inherited: false },
  ];
  openDetails("linked", "links");
  const cardTable = await screen.findByRole("table", { name: "Links" });
  const cardCol = orderCol(cardTable);
  const cardRows = dataRows(cardTable);
  expect(cellAt(cardRows.find((r) => r.textContent?.includes("example.test"))!, cardCol)).toBe("1");
  expect(cellAt(cardRows.find((r) => r.textContent?.includes("Sales"))!, cardCol)).toBe("—");
  expect(cardRows.map((r) => cellAt(r, cardCol))).toEqual(["—", "1"]);
});
