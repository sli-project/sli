// @vitest-environment jsdom
import { cleanup, fireEvent, render, screen, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { events } from "../../../../config/event_storage_meanings.json";
import { entries as radius } from "../../../../config/radius_event_catalog.json";
import type { AgentItem } from "../../api/client";
import { getLocale, localeRuntime, setLocale, t } from "../../i18n";
import { en } from "../../i18n/en";
import { ru } from "../../i18n/ru";
import { authenticationPolicyChannel, managedDcChannels, smbAuditChannel } from "./agent-actions";
import { AgentCollectionControls } from "./agent-collection-controls";
import { collectionTitleKey, indexCollectionTitles } from "./agent-collection-logs";

const scheduler = "Microsoft-Windows-TaskScheduler/Operational";
const channels = { Security: true, System: true, "Directory Service": false, [scheduler]: true };
const initialLocale = getLocale();
const save = vi.fn();
const fetchMock = vi.fn(() => { throw new Error("Unexpected request"); });

function view(ids?: number[], fields: Partial<AgentItem> = {}, configured: Record<string, boolean> = channels) {
  const agent: AgentItem = {
    id: "dc-a", host_id: "a", status: "active", last_seen: null, policy_revision: 7, applied_policy_revision: 6,
    certificates: [], rights_probe: {}, assigned_modules: [{ module_id: "sli.windows.ad-dc", enabled: true,
      config: { channels: configured, initial_read_hours: 24, ...(ids !== undefined && { allow_event_ids: ids }) } }],
    ...fields,
  };
  return render(<AgentCollectionControls agent={agent} busy={false} save={save} timeZone="UTC"/>);
}

const open = (name: string) => fireEvent.click(screen.getByRole("button", { name }));
const shared = () => fireEvent.click(screen.getByRole("button", { name: new RegExp(t("agents.collectionLogs.shared")) }));
const search = (value: string) => fireEvent.change(screen.getByRole("searchbox"), { target: { value } });

beforeEach(() => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => {});
  vi.stubGlobal("fetch", fetchMock);
});

afterEach(() => {
  cleanup();
  setLocale(initialLocale);
  vi.unstubAllGlobals();
  vi.restoreAllMocks();
  expect(fetchMock).not.toHaveBeenCalled();
  expect(save).not.toHaveBeenCalled();
});

it("only maps titles whose complete channel, provider and number identify DC facts or summaries", () => {
  const available = new Set<string>([...managedDcChannels, "Microsoft-Windows-PrintService/Admin"]);
  const eligible = new Set(events.filter(item => item.layer === "fact" || item.layer === "summary")
    .map(item => `events.semantic.${item.channel}:${item.provider}:${item.event_id}.title`));
  for (const key of Object.keys(en)) {
    const parts = /^events\.semantic\.([^:]+):([^:]+):(\d+)\.title$/.exec(key);
    if (!parts || !available.has(parts[1])) continue;
    const mapped = collectionTitleKey(parts[1], Number(parts[3]));
    if (mapped) expect(eligible.has(mapped), mapped).toBe(true);
    if (eligible.has(key) && Object.hasOwn(ru, key)) expect(mapped).toBe(key);
  }
  const catalog = events.filter(item => available.has(item.channel) && ["fact", "summary"].includes(item.layer));
  expect(catalog).toHaveLength(224);
  expect(new Set(catalog.map(item => JSON.stringify([item.channel, item.event_id]))).size).toBe(224);
  for (const item of catalog) {
    const key = collectionTitleKey(item.channel, item.event_id);
    const nps = item.channel === "Security" && item.provider === "Microsoft-Windows-Security-Auditing" && item.event_id === 6272;
    expect(key).toBe(nps ? "agents.collectionLogs.security.npsGranted"
      : `events.semantic.${item.channel}:${item.provider}:${item.event_id}.title`);
    expect(Object.hasOwn(ru, key!)).toBe(true);
    expect(Object.hasOwn(en, key!)).toBe(true);
  }
  const [nps] = catalog.filter(item => item.channel === "Security" && item.event_id === 6272);
  expect(nps).toMatchObject({ layer: "fact", kind: "NPS granted access", provider: "Microsoft-Windows-Security-Auditing" });
  const descriptor = radius.filter(item => item.channel === nps.channel && item.event_id === nps.event_id);
  expect(descriptor).toHaveLength(1);
  expect(descriptor[0]).toMatchObject({ provider_name: nps.provider, title: "NPS разрешил запрос доступа" });
});

it("withholds the local NPS title when the same channel and number identify a second provider", () => {
  const index = indexCollectionTitles([...Object.keys(en), "events.semantic.Security:Other-Provider:6272.title"]);
  expect(index.get("Security")?.get(6272)).toBeNull();
  expect(collectionTitleKey("System", 6272)).toBeUndefined();
  expect(collectionTitleKey("Security", 65535)).toBeUndefined();
});

it.each(["ru", "en"] as const)("finds the named Security 6272 by number and translated text in %s", locale => {
  setLocale(locale);
  view([6272, 4624]);
  const title = locale === "ru" ? "NPS разрешил запрос доступа" : "NPS granted access";
  open("Security");
  search("6272");
  expect.soft(screen.getByText("6272").closest("tr")?.textContent).toContain(title);
  search(locale === "ru" ? "ЗАПРОС ДОСТУПА" : "GRANTED ACC");
  expect(screen.queryByText("6272")?.closest("tr")?.textContent).toContain(title);
  expect(screen.queryByText("4624")).toBeNull();
  open("System");
  search("6272");
  expect(screen.getByRole("status").textContent).toBe(t("agents.collectionLogs.noMatches"));
  expect(screen.queryByText(title)).toBeNull();
});

it.each(["ru", "en"] as const)("opens one log by keyboard and searches by translated title and ID in %s", async locale => {
  setLocale(locale);
  const user = userEvent.setup();
  view([4624, 4625, 101]);
  const security = screen.getByRole("button", { name: "Security" });
  const successful = locale === "ru" ? "Успешный вход" : "Successful logon";
  const failed = locale === "ru" ? "Неуспешный вход" : "Failed logon";
  expect(screen.queryByRole("searchbox")).toBeNull();
  security.focus();
  await user.keyboard("{Enter}");
  expect(security.getAttribute("aria-expanded")).toBe("true");
  expect(screen.getByText(successful)).toBeTruthy();
  expect(screen.getByText(failed)).toBeTruthy();
  search(failed.toUpperCase());
  expect(screen.queryByText(successful)).toBeNull();
  expect(screen.getByText(failed)).toBeTruthy();
  search(" 4624 ");
  expect(screen.getByText(successful)).toBeTruthy();
  expect(screen.queryByText(failed)).toBeNull();
  search("101");
  expect(screen.getByRole("status").textContent).toBe(t("agents.collectionLogs.noMatches"));
  open(t("filters.reset"));
  expect(screen.getByText(failed)).toBeTruthy();
  open("System");
  expect(security.getAttribute("aria-expanded")).toBe("false");
  const system = t("events.semantic.System:Application Management Group Policy:101.title");
  const task = t("events.semantic.Microsoft-Windows-TaskScheduler/Operational:Microsoft-Windows-TaskScheduler:101.title");
  expect(screen.getByText(system)).toBeTruthy();
  expect(screen.queryByText(task)).toBeNull();
  search("999");
  open(t("agents.collectionLogs.scheduler.name"));
  expect(screen.getByRole("searchbox")).toHaveProperty("value", "");
  expect(screen.getByText(task)).toBeTruthy();
  expect(screen.queryByText(system)).toBeNull();
  shared();
  const common = screen.getByRole("table", { name: t("agents.collectionLogs.shared") });
  expect(within(common).getByText("101").closest("tr")?.textContent).toContain(system);
  expect(within(common).getByText("101").closest("tr")?.textContent).toContain(task);
  const systemButton = screen.getByRole("button", { name: "System" });
  systemButton.focus();
  await user.keyboard(" ");
  expect(systemButton.getAttribute("aria-expanded")).toBe("true");
  await user.keyboard(" ");
  expect(screen.queryByRole("searchbox")).toBeNull();
});

it.each(["ru", "en"] as const)("returns focus only to the active search after keyboard reset in %s", async locale => {
  setLocale(locale);
  const user = userEvent.setup();
  const first = within(view([4624, 4625]).container);
  await user.click(first.getByRole("button", { name: "Security" }));
  const other = first.getByRole("searchbox");
  await user.type(other, "4625");

  const second = within(view([4624, 4625], { id: "dc-b", host_id: "b" }).container);
  await user.click(second.getByRole("button", { name: new RegExp(t("agents.collectionLogs.shared")) }));
  const field = second.getByRole("searchbox");
  await user.type(field, "99999");
  expect(second.getByRole("status").textContent).toBe(t("agents.collectionLogs.noMatches"));
  await user.tab();
  const reset = second.getByRole("button", { name: t("filters.reset") });
  expect(document.activeElement).toBe(reset);
  await user.keyboard("{Enter}");
  expect(field).toHaveProperty("value", "");
  expect(reset).toHaveProperty("disabled", true);
  expect(document.activeElement).toBe(field);
  await user.keyboard("4624");
  expect(field).toHaveProperty("value", "4624");
  expect(second.getByText("4624")).toBeTruthy();
  expect(second.queryByText("4625")).toBeNull();
  expect(other).toHaveProperty("value", "4625");
  expect(first.getByText("4625")).toBeTruthy();
  expect(first.queryByText("4624")).toBeNull();
});

it.each(["46", "  "])("returns focus and the first page after pointer reset of %j", async term => {
  const user = userEvent.setup();
  view(Array.from({ length: 150 }, (_, index) => 4600 + index));
  shared();
  const field = screen.getByRole("searchbox");
  await user.type(field, term);
  await user.click(screen.getByRole("button", { name: t("table.next") }));
  expect(screen.queryByText("4600")).toBeNull();
  expect(screen.getByText("4650")).toBeTruthy();
  await user.click(screen.getByRole("button", { name: t("filters.reset") }));
  expect(field).toHaveProperty("value", "");
  expect(screen.getByText("4600")).toBeTruthy();
  expect(screen.queryByText("4650")).toBeNull();
  expect(document.activeElement).toBe(field);
  await user.keyboard("4749");
  expect(field).toHaveProperty("value", "4749");
  expect(screen.getByText("4749")).toBeTruthy();
  expect(screen.queryByText("4600")).toBeNull();
});

it.each(["ru", "en"] as const)("searches the reference when no shared IDs were specified in %s", locale => {
  setLocale(locale);
  view();
  open("Security");
  search("4624");
  const name = locale === "ru" ? "Успешный вход" : "Successful logon";
  expect(screen.getByText("4624").closest("tr")?.textContent).toContain(name);
  search(name.toUpperCase());
  expect(screen.getByText(name)).toBeTruthy();
  search("6272");
  expect(screen.getByText("6272").closest("tr")?.textContent).toContain(t("agents.collectionLogs.security.npsGranted"));
  search("4656");
  expect(screen.getByRole("status").textContent).toBe(t("agents.collectionLogs.noMatches"));
  expect(screen.getByText(t("agents.collectionLogs.defaultIds"))).toBeTruthy();
  expect(screen.getByText(t("agents.collectionLogs.reference"))).toBeTruthy();
});

it.each(["ru", "en"] as const)("searches SMB types independently of the shared IDs in %s", locale => {
  setLocale(locale);
  for (const ids of [undefined, [], [4624]]) {
    const result = view(ids, {}, { ...channels, [smbAuditChannel]: true });
    open(t("agents.collectionLogs.smb.name"));
    search("3000");
    const name = t("events.semantic.Microsoft-Windows-SMBServer/Audit:Microsoft-Windows-SMBServer:3000.title");
    expect(screen.getByText("3000").closest("tr")?.textContent).toContain(name);
    search(name);
    expect(screen.getByText("3000")).toBeTruthy();
    expect(screen.getByText(t("agents.collectionLogs.independent"))).toBeTruthy();
    expect(screen.getByText(t("agents.collectionLogs.reference"))).toBeTruthy();
    search("4624");
    expect(screen.getByRole("status").textContent).toBe(t("agents.collectionLogs.noMatches"));
    result.unmount();
  }
});

it.each(["ru", "en"] as const)("does not attribute shared IDs to disabled logs in %s", locale => {
  setLocale(locale);
  view([101, 106], {}, { ...channels, [scheduler]: false });
  shared();
  const table = screen.getByRole("table", { name: t("agents.collectionLogs.shared") });
  const row = within(table).getByText("101").closest("tr")!;
  expect(row.textContent).toContain(t("events.semantic.System:Application Management Group Policy:101.title"));
  expect(row.textContent).not.toContain(t("events.semantic.Microsoft-Windows-TaskScheduler/Operational:Microsoft-Windows-TaskScheduler:101.title"));
  expect(within(table).getByText("106").closest("tr")?.textContent).toContain(t("agents.collectionLogs.noTitle"));
});

it.each(["ru", "en"] as const)("counts a single ID and clears its details when switching agents in %s", async locale => {
  setLocale(locale);
  const result = view([4624]);
  const count = t("agents.collectionLogs.count", { count: 1 });
  const name = t("events.semantic.Security:Microsoft-Windows-Security-Auditing:4624.title");
  expect(result.container.textContent).not.toContain("4624");
  expect(screen.getByText(count)).toBeTruthy();
  shared();
  expect(screen.getByText("4624").closest("tr")?.textContent).toContain(name);
  search("4624");
  const user = userEvent.setup();
  await user.click(screen.getByRole("button", { name: t("filters.reset") }));
  expect(document.activeElement).toBe(screen.getByRole("searchbox"));
  await user.keyboard("4624");
  expect(screen.getByRole("searchbox")).toHaveProperty("value", "4624");
  const other: AgentItem = {
    id: "dc-b", host_id: "b", status: "active", last_seen: null, policy_revision: 7, applied_policy_revision: 6,
    certificates: [], rights_probe: {}, assigned_modules: [{ module_id: "sli.windows.ad-dc", enabled: true,
      config: { channels, allow_event_ids: [65535] } }],
  };
  result.rerender(<AgentCollectionControls agent={other} busy={false} save={save} timeZone="UTC"/>);
  expect(screen.queryByRole("searchbox")).toBeNull();
  expect(result.container.textContent).not.toMatch(/4624|65535/);
  expect(result.container.textContent).not.toContain(name);
  expect(screen.getByText(count)).toBeTruthy();
  shared();
  expect(screen.getByRole("searchbox")).toHaveProperty("value", "");
  expect(screen.getByText("65535").closest("tr")?.textContent).toContain(t("agents.collectionLogs.noTitle"));
});

it("keeps the legacy three logs when PrintService is the only extension", () => {
  view([316], {}, { Security: true, System: true, "Directory Service": true, "Microsoft-Windows-PrintService/Admin": true });
  const print = t("agents.collectionLogs.print.name");
  const table = screen.getByRole("table", { name: t("agents.collectionLogs.logs") });
  for (const name of ["Security", "System", "Directory Service", print]) {
    expect(within(table).getByRole("button", { name }).closest("tr")?.textContent).toContain(t("agents.on"));
  }
  for (const name of ["DNS Server", t("agents.collectionLogs.shell.name"), t("agents.collectionLogs.scheduler.name")]) {
    expect(within(table).queryByRole("button", { name })).toBeNull();
  }
  open(print);
  expect(screen.getByText(t("events.semantic.Microsoft-Windows-PrintService/Admin:Microsoft-Windows-PrintService:316.title"))).toBeTruthy();
});

it("keeps all unmatched, excluded and unavailable IDs searchable past the first page", () => {
  const ids = [...Array.from({ length: 150 }, (_, i) => i + 4608), 141, 4778, 6272, 65535];
  view(ids, { dc_unavailable_event_ids: [4625] });
  expect(screen.queryByText(ids.join(", "))).toBeNull();
  open("Security");
  expect(screen.getByText("4624")).toBeTruthy();
  expect(screen.queryByText("4625")).toBeNull();
  expect(screen.queryByText("4656")).toBeNull();
  search("6272");
  expect(events.some(item => item.channel === "Security" && item.provider === "Microsoft-Windows-Security-Auditing"
    && item.event_id === 6272 && item.layer === "fact")).toBe(true);
  expect(screen.getByText("6272").closest("tr")?.textContent).toContain(t("agents.collectionLogs.security.npsGranted"));
  shared();
  for (const id of ["141", "4656", "4778", "6272", "4757", "65535", "4625"]) {
    search(id);
    const row = screen.getByText(id).closest("tr")!;
    const expected = id === "4757" ? "events.semantic.Security:Microsoft-Windows-Security-Auditing:4757.title"
      : id === "6272" ? "agents.collectionLogs.security.npsGranted"
        : id === "4625" ? "agents.collectionLogs.unsupported" : "agents.collectionLogs.noTitle";
    expect(row.textContent).toContain(t(expected));
  }
});

it("keeps the module default, no IDs and channels outside the shared list distinct", () => {
  const result = view();
  expect(screen.getByText(t("agents.collectionLogs.defaultIds"))).toBeTruthy();
  expect(screen.queryByText(t("agents.dcNoAllowedIds"))).toBeNull();
  result.unmount();
  view([], {}, { ...channels, [authenticationPolicyChannel]: true, [smbAuditChannel]: true });
  expect(screen.queryByText(t("agents.dcNoAllowedIds"))).toBeNull();
  expect(screen.getByText(t("agents.collectionLogs.emptySelection"))).toBeTruthy();
  for (const name of [t("agents.collectionLogs.authentication.name"), t("agents.collectionLogs.smb.name")]) {
    open(name);
    expect(screen.getByText(t("agents.collectionLogs.independent"))).toBeTruthy();
    expect(screen.getByText(t("agents.collectionLogs.reference"))).toBeTruthy();
    expect(screen.getByRole("searchbox")).toHaveProperty("value", "");
    search("4624");
    expect(screen.getByRole("status").textContent).toBe(t("agents.collectionLogs.noMatches"));
  }
});

it("keeps diagnostics for the applied revision separate from saved settings and from actual event counts", () => {
  const stamp = "2026-12-26T03:00:00Z";
  view([4624], { last_packet_at: stamp, eventlog_diagnostics: { reported_at: stamp, items: [
    { channel: "Directory Service", observed_at_utc: stamp, policy_revision: 6, error: null },
    { channel: "Reported only", observed_at_utc: stamp, policy_revision: 6, error: null },
    { channel: "Old channel", observed_at_utc: stamp, policy_revision: 5, error: null },
  ] } });
  expect(screen.getByText("Directory Service, Reported only")).toBeTruthy();
  expect(screen.queryByText("Old channel")).toBeNull();
  expect(screen.getByRole("button", { name: "Directory Service" }).closest("tr")?.textContent).toContain(t("agents.off"));
  expect(screen.getByRole("button", { name: "Reported only" }).closest("tr")?.textContent).toContain(t("agents.collectionLogs.notConfigured"));
  expect(screen.getByText(t("agents.collectionLogs.unavailable"))).toBeTruthy();
  expect(screen.queryByText(/03:00/)).toBeNull();
});

it("does not attach a DC list to workstation or disabled DC modules", () => {
  view(undefined, { assigned_modules: [
    { module_id: "sli.windows.ad-dc", enabled: false, config: { allow_event_ids: [4625] } },
    { module_id: "sli.workstations", enabled: true, config: { allow_event_ids: [4778] } },
  ] });
  expect(screen.queryByRole("button", { name: "Security" })).toBeNull();
  expect(screen.queryByRole("searchbox")).toBeNull();
  expect(screen.queryByText(/4625|4778/)).toBeNull();
});
