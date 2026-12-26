// @vitest-environment jsdom
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { api, type AgentCollectionHealth, type OperationsOverview, type SetupStatus } from "../../api/client";
import type { NotificationWorkspace } from "../../api/notification-types";
import { localeRuntime, setLocale, t } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";
import * as actions from "../operations-actions";
import { OperationsPage } from "./operations";
import { OverlayProvider } from "../../design-system";
import { AuditChecks, SystemStatusPage } from "./status";
import { statusAuditChecks, statusServices } from "./status-view";


function openRow(cell: HTMLElement) {
  fireEvent.click(cell.closest("tr")!);
  return within(screen.getByRole("dialog"));
}

const access = vi.hoisted(() => ({ pending: false, evaluated_at_utc: "2026-11-14T01:15:00Z", timeZone: "UTC", platform_owner: true, subject: { coarse_role: "admin" }, capabilities: ["operations.view"] }));
vi.mock("../App", () => ({ useTimeZone: () => ({ timeZone: access.timeZone }), useEffectiveAccess: () => access.pending ? undefined : access }));

const agent: AgentCollectionHealth["items"][number] = {
  id: "00000000-0000-4000-8000-000000000001", host_id: "00000000-0000-4000-8000-000000000002",
  name: "LAB-DC01", domains: ["example.test"], state: "current", connection: "online", last_seen: "2026-11-14T01:16:00Z",
  last_packet_at: "2026-11-14T01:15:00Z", href: "/app/agents", policy_revision: 1, applied_policy_revision: 1,
  modules: [{ module_id: "sli.windows.ad-dc", channels: [{ channel: "Security", state: "current",
    last_packet_at: "2026-11-14T01:15:00Z", last_import_at: "2026-11-14T01:15:10Z", import_lag_seconds: 0, budget_seconds: 900 }] }],
};
const health = (items: typeof agent[]): AgentCollectionHealth => ({ connected_domain_controllers: items.filter((item) => item.connection === "online").length, state: items.length ? "current" : "unknown", checked_at_utc: "2026-11-14T01:16:00Z", active_agents: items.length, current_agents: items.length, items });
const setup = (items: typeof agent[] = []): SetupStatus => ({ api_version: "v1", generated_at_utc: "2026-11-14T01:16:00Z", read_only: true,
  steps: [], sources: [], domains: [], domain_controllers: [], domain_controller_source: null, report_domain: null, collection: null, agent_collection: health(items) });
const operations = {
  api_version: "v1", read_only: true, generated_at_utc: "2026-11-14T01:16:00Z", collection: {}, collector_health: {}, postgres: {},
  workers: { status: "ok", items: [{ worker_name: "notification_delivery", label: "Internal label", state: "active", status: "running", started_at: "2026-11-13T12:00:00Z" }] },
  storage: { disk_pressure: { disk: { used_bytes: 2 * 1024 ** 3, free_bytes: 3 * 1024 ** 3 } } },
} satisfies OperationsOverview;
const notifications = (enabled = false): NotificationWorkspace => ({ channels: [{ kind: "telegram", enabled, state: "not_configured", secret_ref: "fixture-reference",
  tls_mode: "tls", revision: 1, updated_at: "2026-11-14T01:16:00Z", last_accepted_at: null, last_attempt_at: null, last_result_code: null, secret_status: null }],
  can_configure: true, subscriptions: [], counts: { total: 0, new_count: 0, accepted: 0, errors: 0, waiting: 0, other: 0 }, items: [], has_more: false, next_cursor: null, previous_login_at: null });
const clients: QueryClient[] = [];
const postgresVolume = { mount_point: "/srv/sli-db", used_bytes: 2 * 1024 ** 3, free_bytes: 3 * 1024 ** 3 };

const dcOne = { ...agent, name: "DC-01" };
const dcTwo = { ...agent, name: "DC-02", id: "00000000-0000-4000-8000-000000000003",
  host_id: "00000000-0000-4000-8000-000000000004" };
const ageCheck = "2026-11-14T01:16:00Z";
const recentSecurity = { agent_id: dcOne.id, policy_revision: 1, state: "observed" as const,
  last_received_at_utc: "2026-11-14T01:15:00Z", last_event_at_utc: "2026-11-14T01:14:00Z",
  pending_limit_reached: false, newer_pending_packets: 0 };
const delayedSecurity = { ...recentSecurity, state: "delayed" as const, last_event_at_utc: "2026-11-13T22:34:40Z" };
const detector = { worker_name: "semantic", label: "", state: "active", status: "running" };

const gpoFallback = { ...dcOne, id: "gpo-registration", agent_version: "1.1.0",
  modules: [{ module_id: "sli.gpo-snapshot", channels: [{ ...agent.modules[0].channels[0], channel: null }] }],
  delivery_fallback: { agent_id: "old-gpo", last_packet_at: "2026-11-14T00:00:00Z",
    since: "2026-11-14T00:30:00Z", can_restore: true } } satisfies typeof agent;

it.each(["ru", "en"] as const)("requests the only Security controller despite its GPO fallback (%s)", async locale => {
  setLocale(locale);
  vi.mocked(api.setupStatus).mockResolvedValue(setup([gpoFallback, dcOne]));
  vi.mocked(api.agentEventAge).mockResolvedValue({ state: "ok", checked_at_utc: ageCheck, items: [delayedSecurity] });
  renderPage();
  const delayed = await screen.findByText(t("systemStatus.eventAge.delayed"));
  expect(delayed.closest("tr")!.textContent).toContain(dcOne.name);
  expect(api.agentEventAge).toHaveBeenCalledTimes(1);
});

it.each(["ru", "en"] as const)("keeps Security separate from the GPO fallback in either order (%s)", async locale => {
  setLocale(locale);
  const events = { ...dcOne, server_id: 7 };
  const peer = { ...dcTwo, server_id: 8 };
  vi.mocked(api.operationsWorkers).mockResolvedValue({ workers: { items: [detector] } });
  vi.mocked(api.setupStatus).mockResolvedValueOnce(setup([gpoFallback, events, peer]))
    .mockResolvedValue(setup([peer, events, gpoFallback]));
  vi.mocked(api.agentEventAge).mockResolvedValue({ state: "ok", checked_at_utc: ageCheck, items: [
    { ...recentSecurity, agent_id: gpoFallback.id, last_event_at_utc: "2026-11-14T01:08:00Z" },
    { ...recentSecurity, agent_id: peer.id }, delayedSecurity,
  ] });
  renderPage();
  const fallback = t("agents.deliveryFallback", { name: dcOne.name, version: gpoFallback.agent_version,
    since: formatDateTime(gpoFallback.delivery_fallback.since, "UTC", { withYear: false }),
    until: formatDateTime(gpoFallback.delivery_fallback.last_packet_at, "UTC", { withYear: false }) });
  const check = () => {
    const row = screen.getByText(fallback).closest("tr")!;
    expect(row.textContent).toContain(t("systemStatus.eventAge.delayed"));
    expect(row.textContent).toContain("22:34");
    expect(row.textContent).not.toMatch(/01:08|01:14/);
    const other = screen.getByText(peer.name).closest("tr")!;
    expect(other.textContent).toContain("01:14");
    expect(other.textContent).not.toContain("22:34");
    expect(screen.getByText(t("systemStatus.service.detection")).closest("tr")!.textContent)
      .toContain(t("systemStatus.eventAge.inputsDelayed"));
  };
  await screen.findByText(t("systemStatus.eventAge.confirmed", { time: "01:14" }));
  check();
  await clients.at(-1)!.invalidateQueries({ queryKey: ["setup-status"] });
  await waitFor(() => expect(screen.getByText(peer.name).closest("tr")!.nextElementSibling).toBeTruthy());
  check();
  const drawer = openRow(screen.getByText(fallback));
  expect(drawer.getByText(t("systemStatus.eventAge.native"))).toBeTruthy();
  expect(screen.getByRole("dialog").textContent).not.toContain("01:08");
});

it.each(["revision", "two registrations", "duplicate ID"] as const)("does not borrow a Security fact with a stale or ambiguous %s", async kind => {
  const other = { ...dcOne, id: "other-ad-dc" };
  const events = kind === "revision" ? { ...dcOne, policy_revision: 2, applied_policy_revision: 2 } : dcOne;
  const items = kind === "revision" ? [events] : [events, kind === "duplicate ID" ? { ...other, id: events.id } : other];
  vi.mocked(api.operationsWorkers).mockResolvedValue({ workers: { items: [detector] } });
  vi.mocked(api.setupStatus).mockResolvedValue(setup([gpoFallback, ...items, dcTwo]));
  vi.mocked(api.agentEventAge).mockResolvedValue({ state: "ok", checked_at_utc: ageCheck, items: [
    delayedSecurity, { ...recentSecurity, agent_id: other.id }, { ...recentSecurity, agent_id: dcTwo.id },
    { ...delayedSecurity, agent_id: gpoFallback.id },
  ] });
  renderPage();
  await screen.findByText(t("systemStatus.eventAge.confirmed", { time: "01:14" }));
  const row = screen.getByText(dcOne.name).closest("tr")!;
  expect(row.textContent).toContain(t("systemStatus.eventAge.unconfirmed"));
  expect(row.textContent).not.toMatch(/22:34|01:14/);
  expect(screen.getByText(t("systemStatus.service.running"))).toBeTruthy();
});

it.each(["ru", "en"] as const)("reports confirmed Security times by controller and qualifies running detection (%s)", async locale => {
  setLocale(locale);
  vi.mocked(api.operationsWorkers).mockResolvedValue({ workers: { items: [detector, ...operations.workers.items] } });
  vi.mocked(api.setupStatus).mockResolvedValue(setup([dcOne, dcTwo]));
  vi.mocked(api.agentEventAge).mockResolvedValue({ state: "ok", checked_at_utc: ageCheck,
    items: [{ ...delayedSecurity, agent_id: dcTwo.id }, recentSecurity] });
  renderPage();
  const first = (await screen.findByText(dcOne.name)).closest("tr")!;
  const second = screen.getByText(dcTwo.name).closest("tr")!;
  const service = screen.getByText(t("systemStatus.service.detection")).closest("tr")!;
  await waitFor(() => expect(first.textContent).toContain(locale === "ru"
    ? "Security на DC-01 · последнее подтверждённое событие 01:14" : "Security on DC-01 · last confirmed event 01:14"));
  expect(first.textContent).not.toMatch(/22:34|с задержкой|arriving late/);
  const day = formatDateTime(delayedSecurity.last_event_at_utc, "UTC", { withTime: false });
  expect(second.textContent).toContain(locale === "ru"
    ? `Security на DC-02 · последнее подтверждённое событие ${day} 22:34 · события поступают с задержкой`
    : `Security on DC-02 · last confirmed event ${day} 22:34 · events are arriving late`);
  expect(second.textContent).not.toContain("01:14");
  expect(service.textContent).toContain(locale === "ru" ? "входные данные поступают с задержкой" : "input data is delayed");
  expect(within(service).queryByText(t("systemStatus.service.running"))).toBeNull();
  expect(screen.getByText(t("systemStatus.service.running"))).toBeTruthy();
  expect(api.agentEventAge).toHaveBeenCalledTimes(1);
  expect(document.body.textContent).not.toMatch(/прочитан до|read up to|история загружается|loading history/i);
});

it.each(["ru", "en"] as const)("reports a verified Security queue and its upper bound without inferring delay (%s)", async locale => {
  setLocale(locale);
  vi.mocked(api.operationsWorkers).mockResolvedValue({ workers: { items: [detector] } });
  vi.mocked(api.setupStatus).mockResolvedValue(setup([dcOne, dcTwo]));
  vi.mocked(api.agentEventAge).mockResolvedValue({ state: "ok", checked_at_utc: ageCheck,
    items: [{ ...recentSecurity, newer_pending_packets: 3 },
      { ...recentSecurity, agent_id: dcTwo.id, state: "not_assessed", pending_limit_reached: true,
        last_event_at_utc: null, last_received_at_utc: null, newer_pending_packets: null }] });
  renderPage();
  const first = (await screen.findByText(dcOne.name)).closest("tr")!;
  const second = screen.getByText(dcTwo.name).closest("tr")!;
  await waitFor(() => expect(first.textContent).toContain(locale === "ru"
    ? "3 новых пакета ждут импорта" : "3 newer packets await import"));
  expect(second.textContent).toContain(locale === "ru"
    ? "более 8 пакетов ждут импорта, время событий не оценено" : "more than 8 packets await import, event times not assessed");
  expect(second.textContent).not.toContain("01:14");
  expect(screen.getByText(t("systemStatus.service.running"))).toBeTruthy();
});

it.each(["ru", "en"] as const)("shows the Security observation separately from readiness (%s)", async (locale) => {
  setLocale(locale);
  vi.mocked(api.setupStatus).mockResolvedValue(setup([agent]));
  const received = "2026-11-14T01:15:00Z", native = "2026-11-13T22:34:40Z";
  vi.mocked(api.agentEventAge).mockResolvedValue({ state: "ok", checked_at_utc: "2026-11-14T01:16:00Z", items: [{
    agent_id: agent.id, policy_revision: agent.policy_revision, state: "delayed", pending_limit_reached: false, newer_pending_packets: 0,
    last_received_at_utc: received, last_event_at_utc: native,
  }] });
  renderPage();
  const warning = await screen.findByText(t("systemStatus.eventAge.delayed"));
  const row = within(warning.closest("tr")!);
  expect(row.getByText(t("systemStatus.source.receiving"))).toBeTruthy();
  const drawer = openRow(warning);
  expect(drawer.getByText(t("systemStatus.eventAge.delayedDetail"))).toBeTruthy();
  expect(drawer.getByText(t("systemStatus.eventAge.received"))).toBeTruthy();
  expect(drawer.getByText(t("systemStatus.eventAge.native"))).toBeTruthy();
  expect(drawer.getByText(formatDateTime(received, "UTC", { seconds: true }))).toBeTruthy();
  expect(drawer.getByText(formatDateTime(native, "UTC", { seconds: true }))).toBeTruthy();
});

it.each(["ru", "en"] as const)("labels the pending Security tail separately from imported times (%s)", async (locale) => {
  setLocale(locale);
  vi.mocked(api.setupStatus).mockResolvedValue(setup([agent]));
  vi.mocked(api.agentEventAge).mockResolvedValue({ state: "ok", checked_at_utc: "2026-11-14T01:16:00Z", items: [{
    agent_id: agent.id, policy_revision: agent.policy_revision, state: "delayed", pending_limit_reached: false, newer_pending_packets: 1,
    last_received_at_utc: "2026-11-14T01:14:00Z", last_event_at_utc: "2026-11-13T22:34:40Z",
  }] });
  renderPage();
  const warning = await screen.findByText(t("systemStatus.eventAge.delayedPending"));
  expect(screen.queryByText(t("systemStatus.eventAge.delayed"))).toBeNull();
  const drawer = openRow(warning);
  expect(drawer.getByText(t("systemStatus.eventAge.pending"))).toBeTruthy();
  expect(drawer.getByText("1")).toBeTruthy();
  expect(drawer.getByText(formatDateTime("2026-11-14T01:14:00Z", "UTC", { seconds: true }))).toBeTruthy();
});

it.each(["ru", "en"] as const)("distinguishes a long pending tail from a fresh event (%s)", async (locale) => {
  setLocale(locale);
  vi.mocked(api.setupStatus).mockResolvedValue(setup([agent]));
  vi.mocked(api.agentEventAge).mockResolvedValue({ state: "ok", checked_at_utc: "2026-11-14T01:16:00Z", items: [{
    agent_id: agent.id, policy_revision: agent.policy_revision, state: "not_assessed", pending_limit_reached: true,
    newer_pending_packets: null, last_received_at_utc: null, last_event_at_utc: null,
  }] });
  renderPage();
  const note = await screen.findByText(t("systemStatus.eventAge.pendingLimit"));
  expect(within(note.closest("tr")!).getByText(t("systemStatus.source.receiving"))).toBeTruthy();
  const drawer = openRow(note);
  expect(drawer.getByText(t("systemStatus.eventAge.pendingLimitDetail"))).toBeTruthy();
  expect(drawer.queryByText(t("systemStatus.eventAge.native"))).toBeNull();
  expect(screen.queryByText(t("systemStatus.eventAge.delayed"))).toBeNull();
});

it.each(["operations", "pending"] as const)("hides all setup entry points with %s access", async role => {
  access.platform_owner = false;
  access.pending = role === "pending";
  vi.mocked(api.setupStatus).mockResolvedValue(setup([dcOne]));
  vi.mocked(api.agentEventAge).mockResolvedValue({ state: "ok", checked_at_utc: ageCheck, items: [delayedSecurity] });
  vi.mocked(api.operationsWorkers).mockResolvedValue({ workers: { items: [detector] } });
  renderPage();
  await screen.findByText(/1\.0\.0/);
  if (!access.pending) expect(await screen.findByText(t("systemStatus.service.running"))).toBeTruthy();
  expect(api.setupStatus).not.toHaveBeenCalled();
  expect(api.agentEventAge).not.toHaveBeenCalled();
  expect(screen.queryByText(t("systemStatus.sources"))).toBeNull();
  expect(screen.queryByText(t("flagship.status.agents"))).toBeNull();
  expect(screen.queryByText(t("systemStatus.eventAge.title"))).toBeNull();
  expect(screen.queryByRole("button", { name: t("systemStatus.retry") })).toBeNull();
  expect(screen.queryByRole("button", { name: t("systemStatus.download") })).toBeNull();
  expect(document.body.textContent).not.toContain(dcOne.name);
});

it("drops cached Security details, source counts and pending exports on same-page permission loss", async () => {
  const download = vi.spyOn(actions, "downloadOperationsExport").mockReturnValue(ageCheck);
  let finish!: (data: OperationsOverview) => void;
  const pending = new Promise<OperationsOverview>(resolve => { finish = resolve; });
  vi.mocked(api.operations).mockReturnValue(pending);
  vi.mocked(api.operationsWorkers).mockResolvedValue({ workers: { items: [detector] } });
  vi.mocked(api.setupStatus).mockResolvedValue(setup([{ ...dcOne, dc_dropped_packets: 3 }]));
  vi.mocked(api.agentEventAge).mockResolvedValue({ state: "ok", checked_at_utc: ageCheck, items: [delayedSecurity] });
  const view = renderPage();
  const warning = await screen.findByText(t("systemStatus.eventAge.delayed"));
  fireEvent.click(screen.getByRole("button", { name: t("systemStatus.download") }));
  expect(api.operations).toHaveBeenCalledTimes(1);
  expect(openRow(warning).getByText(t("systemStatus.eventAge.native"))).toBeTruthy();
  access.platform_owner = false;
  view.refresh();
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(screen.queryByText(t("systemStatus.sources"))).toBeNull();
  expect(screen.queryByText(t("flagship.status.agents"))).toBeNull();
  expect(screen.queryByText(t("systemStatus.eventAge.native"))).toBeNull();
  expect(screen.queryByText(t("systemStatus.eventAge.delayed"))).toBeNull();
  expect(document.body.textContent).not.toContain(dcOne.name);
  expect(document.body.textContent).not.toContain("22:34");
  expect(screen.getByText(t("systemStatus.service.running"))).toBeTruthy();
  expect(screen.queryByRole("button", { name: t("systemStatus.download") })).toBeNull();
  finish({ ...operations, agent_collection: health([dcOne]) });
  await pending;
  await clients.at(-1)!.invalidateQueries({ queryKey: ["setup-status"] });
  await clients.at(-1)!.invalidateQueries({ queryKey: ["agent-event-age"] });
  expect(download).not.toHaveBeenCalled();
  expect(api.setupStatus).toHaveBeenCalledTimes(1);
  expect(api.agentEventAge).toHaveBeenCalledTimes(1);
});

it("ignores late setup and Security results and makes no dependent requests after permission loss", async () => {
  const agents = vi.spyOn(api, "agents").mockRejectedValue(new Error("unexpected"));
  const audit = vi.spyOn(api, "fileAuditStatus").mockRejectedValue(new Error("unexpected"));
  let finishSetup!: (data: SetupStatus) => void;
  let finishAge!: (data: Awaited<ReturnType<typeof api.agentEventAge>>) => void;
  const pendingSetup = new Promise<SetupStatus>(resolve => { finishSetup = resolve; });
  const pendingAge = new Promise<Awaited<ReturnType<typeof api.agentEventAge>>>(resolve => { finishAge = resolve; });
  vi.mocked(api.setupStatus).mockResolvedValueOnce(setup([dcOne])).mockReturnValue(pendingSetup);
  vi.mocked(api.agentEventAge).mockReturnValue(pendingAge);
  const view = renderPage();
  await waitFor(() => expect(api.agentEventAge).toHaveBeenCalledTimes(1));
  const refresh = clients.at(-1)!.invalidateQueries({ queryKey: ["setup-status"] });
  await waitFor(() => expect(api.setupStatus).toHaveBeenCalledTimes(2));
  access.platform_owner = false;
  access.pending = true;
  view.refresh();
  finishSetup(setup([dcOne, { ...dcTwo, name: "", file_audit_blocked: true }]));
  finishAge({ state: "ok", checked_at_utc: ageCheck, items: [delayedSecurity] });
  await Promise.all([refresh, pendingAge]);
  access.pending = false;
  view.refresh();
  expect(await screen.findByText(t("systemStatus.service.running"))).toBeTruthy();
  expect(document.body.textContent).not.toContain(dcOne.name);
  expect(document.body.textContent).not.toContain("22:34");
  expect(screen.queryByText(t("systemStatus.sources"))).toBeNull();
  expect(agents).not.toHaveBeenCalled();
  expect(audit).not.toHaveBeenCalled();
  expect(api.setupStatus).toHaveBeenCalledTimes(2);
  expect(api.agentEventAge).toHaveBeenCalledTimes(1);
});

it("shows no controller data when the real setup client receives a 403", async () => {
  vi.mocked(api.setupStatus).mockRestore();
  vi.mocked(fetch).mockImplementation(async path => String(path).includes("/setup/status")
    ? Response.json({ error: "forbidden", detail: dcOne.name }, { status: 403 }) : Response.json({}));
  renderPage();
  await screen.findByText(t("systemStatus.failed", { table: t("systemStatus.sources") }));
  expect(fetch).toHaveBeenCalledWith("/api/v1/setup/status", expect.anything());
  expect(screen.queryByRole("button", { name: t("systemStatus.retry") })).toBeNull();
  expect(api.agentEventAge).not.toHaveBeenCalled();
  expect(document.body.textContent).not.toContain(dcOne.name);
  expect(screen.getByText(t("systemStatus.service.running"))).toBeTruthy();
});

it("keeps a confirmed setup 403 closed after a cached result, late Security response, re-render and timer", async () => {
  vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
  try {
    vi.mocked(api.setupStatus).mockRestore();
    let calls = 0;
    vi.mocked(fetch).mockImplementation(async path => {
      if (!String(path).includes("/setup/status")) return Response.json({});
      return ++calls === 1 ? Response.json(setup([dcOne])) : Response.json({ error: "forbidden" }, { status: 403 });
    });
    let finish!: (data: Awaited<ReturnType<typeof api.agentEventAge>>) => void;
    const pending = new Promise<Awaited<ReturnType<typeof api.agentEventAge>>>(resolve => { finish = resolve; });
    vi.mocked(api.agentEventAge).mockReturnValue(pending);
    const view = renderPage();
    await screen.findByText(dcOne.name);
    expect(api.agentEventAge).toHaveBeenCalledTimes(1);
    const client = clients.at(-1)!;
    await client.invalidateQueries({ queryKey: ["setup-status"] });
    const failure = t("systemStatus.failed", { table: t("systemStatus.sources") });
    await screen.findByText(failure);
    finish({ state: "ok", checked_at_utc: ageCheck, items: [delayedSecurity] });
    await pending;
    view.refresh();
    await vi.advanceTimersByTimeAsync(30_001);
    await client.invalidateQueries({ queryKey: ["setup-status"] });
    expect(calls).toBe(2);
    expect(api.agentEventAge).toHaveBeenCalledTimes(1);
    expect(api.operationsWorkers).toHaveBeenCalledTimes(2);
    expect(screen.getByText(failure)).toBeTruthy();
    expect(screen.queryByRole("button", { name: t("systemStatus.retry") })).toBeNull();
    expect(document.body.textContent).not.toContain(dcOne.name);
    expect(document.body.textContent).not.toContain("22:34");
    expect(JSON.stringify(client.getQueriesData({ queryKey: ["setup-status"] }))).not.toContain(dcOne.name);
  } finally { vi.useRealTimers(); }
});

it("stops denied event-age refresh while polling authorized setup and services", async () => {
  vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
  try {
    vi.mocked(api.agentEventAge).mockRestore();
    let calls = 0;
    vi.mocked(fetch).mockImplementation(async path => {
      if (!String(path).includes("/setup/event-age")) return Response.json({});
      return ++calls === 1 ? Response.json({ state: "ok", checked_at_utc: ageCheck, items: [delayedSecurity] })
        : Response.json({ error: "forbidden" }, { status: 403 });
    });
    vi.mocked(api.setupStatus).mockResolvedValue(setup([dcOne]));
    vi.mocked(api.operationsWorkers).mockResolvedValue({ workers: { items: [detector] } });
    const view = renderPage();
    await screen.findByText(t("systemStatus.eventAge.delayed"));
    const client = clients.at(-1)!;
    await client.invalidateQueries({ queryKey: ["agent-event-age"] });
    await screen.findByText(t("systemStatus.service.running"));
    view.refresh();
    await vi.advanceTimersByTimeAsync(30_001);
    await client.invalidateQueries({ queryKey: ["agent-event-age"] });
    expect(calls).toBe(2);
    expect(api.setupStatus).toHaveBeenCalledTimes(2);
    expect(api.operationsWorkers).toHaveBeenCalledTimes(2);
    expect(screen.getByText(dcOne.name)).toBeTruthy();
    expect(document.body.textContent).not.toContain("22:34");
    expect(JSON.stringify(client.getQueriesData({ queryKey: ["agent-event-age"] }))).not.toContain("22:34");
  } finally { vi.useRealTimers(); }
});

it.each(["setup", "event-age"] as const)("keeps a %s 403 after navigating away with the same access decision", async resource => {
  vi.mocked(api.setupStatus).mockRestore();
  vi.mocked(api.agentEventAge).mockRestore();
  const calls = { setup: 0, "event-age": 0 };
  let finish!: (response: Response) => void;
  const pending = new Promise<Response>(resolve => { finish = resolve; });
  vi.mocked(fetch).mockImplementation(async path => {
    const key = String(path).includes("/setup/status") ? "setup" : String(path).includes("/setup/event-age") ? "event-age" : null;
    if (!key) return Response.json({});
    const call = ++calls[key];
    if (key === resource && call === 2) return pending;
    if (key === resource && call === 3) return Response.json({ error: "forbidden", detail: dcTwo.name }, { status: 403 });
    return key === "setup" ? Response.json(setup([dcOne]))
      : Response.json({ state: "ok", checked_at_utc: ageCheck, items: [delayedSecurity] });
  });
  const first = renderPage();
  await screen.findByText(t("systemStatus.eventAge.delayed"));
  const client = clients.at(-1)!;
  const queryKey = [resource === "setup" ? "setup-status" : "agent-event-age"];
  // A successful response to an older request arrives after a new authorization failure.
  const previous = client.invalidateQueries({ queryKey });
  await waitFor(() => expect(calls[resource]).toBe(2));
  await client.invalidateQueries({ queryKey });
  await waitFor(() => expect(document.body.textContent).not.toContain("22:34"));
  expect(calls[resource]).toBe(3);
  first.unmount();
  finish(resource === "setup" ? Response.json(setup([dcTwo]))
    : Response.json({ state: "ok", checked_at_utc: ageCheck, items: [delayedSecurity] }));
  await previous;
  await waitFor(() => {
    for (const prefix of ["setup-status", "agent-event-age"]) {
      expect(client.getQueriesData({ queryKey: [prefix] })).toHaveLength(0);
    }
  });

  vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
  try {
    const back = renderPage(client);
    await screen.findByText(t("systemStatus.service.running"));
    if (resource === "event-age") await screen.findByText(dcOne.name);
    await vi.advanceTimersByTimeAsync(30_001);
    await client.invalidateQueries({ queryKey });
    expect(calls[resource]).toBe(3);
    expect(document.body.textContent).not.toContain("22:34");
    expect(document.body.textContent).not.toContain(dcTwo.name);
    expect(screen.queryByRole("button", { name: t("systemStatus.retry") })).toBeNull();
    if (resource === "setup") {
      expect(screen.getByText(t("systemStatus.failed", { table: t("systemStatus.sources") }))).toBeTruthy();
      expect(document.body.textContent).not.toContain(dcOne.name);
      expect(calls["event-age"]).toBe(1);
    } else {
      expect(calls.setup).toBe(3);
      expect(screen.getByText(dcOne.name)).toBeTruthy();
    }
    back.unmount();
  } finally { vi.useRealTimers(); }

  const other = renderPage();
  await screen.findByText(t("systemStatus.eventAge.delayed"));
  expect(calls[resource]).toBe(4);
  other.unmount();
  access.evaluated_at_utc = ageCheck;
  renderPage(client);
  await screen.findByText(t("systemStatus.eventAge.delayed"));
  expect(calls[resource]).toBe(5);
});

it("hides a superseded setup 403 while a newer check is still pending after a File Audit action", async () => {
  vi.useFakeTimers({ toFake: ["setInterval", "clearInterval"] });
  try {
    vi.mocked(api.setupStatus).mockRestore();
    let deny!: (response: Response) => void;
    let finish!: (response: Response) => void;
    const older = new Promise<Response>(resolve => { deny = resolve; });
    const newer = new Promise<Response>(resolve => { finish = resolve; });
    let calls = 0;
    vi.mocked(fetch).mockImplementation(async path => {
      if (!String(path).includes("/setup/status")) return Response.json({});
      calls++;
      if (calls === 2) return older;
      if (calls === 3) return newer;
      return Response.json(setup([{ ...dcOne, file_audit_blocked: true }]));
    });
    vi.mocked(api.agentEventAge).mockResolvedValue({ state: "ok", checked_at_utc: ageCheck, items: [delayedSecurity] });
    vi.spyOn(api, "fileAuditStatus").mockResolvedValue({ can_accept_current: true, command: { command_id: "old" },
      folders: { files: "C:\\Files" }, scopes: { files: { state: "blocked", reason_code: "restore_conflict" } }, reported_at: ageCheck });
    const action = vi.spyOn(api, "agentAction").mockResolvedValue({});
    const view = renderPage();
    const client = clients.at(-1)!;
    await screen.findByText(t("systemStatus.eventAge.delayed"));
    const label = t("file-audit.resources.acceptCurrent");
    const button = await screen.findByRole("button", { name: label });
    await vi.advanceTimersByTimeAsync(30_001);
    expect(calls).toBe(2);
    fireEvent.click(button);
    fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: label }));
    await waitFor(() => expect(button.hasAttribute("disabled")).toBe(true));
    expect(action).toHaveBeenCalledTimes(1);
    expect(calls).toBe(3);
    expect(screen.getByRole("button", { name: t("systemStatus.download") })).toBeTruthy();
    await vi.advanceTimersByTimeAsync(0);
    deny(Response.json({ error: "forbidden", detail: dcTwo.name }, { status: 403 }));
    const failed = t("systemStatus.failed", { table: t("systemStatus.sources") });
    // Do not rerender, invalidate, or resolve the newer request to make the denial visible.
    await vi.advanceTimersByTimeAsync(0);
    expect(client.isFetching({ queryKey: ["setup-status"] })).toBe(1);
    expect(JSON.stringify(client.getQueriesData({ queryKey: ["setup-status"] }))).not.toContain(dcOne.name);
    expect.soft({
      previous: document.body.textContent?.includes(dcOne.name),
      security: document.body.textContent?.includes("22:34"),
      export: !!screen.queryByRole("button", { name: t("systemStatus.download") }),
    }).toEqual({ previous: false, security: false, export: false });
    finish(Response.json(setup([dcTwo])));
    await screen.findByText(failed);
    await waitFor(() => expect(client.isFetching({ queryKey: ["setup-status"] })).toBe(0));
    expect(JSON.stringify(client.getQueriesData({ queryKey: ["setup-status"] }))).not.toContain(dcTwo.name);
    expect(document.body.textContent).not.toContain(dcTwo.name);
    view.unmount();
    const back = renderPage(client);
    await screen.findByText(failed);
    expect(document.body.textContent).not.toContain(dcOne.name);
    expect(document.body.textContent).not.toContain(dcTwo.name);
    expect(calls).toBe(3);
    back.unmount();
  } finally { vi.useRealTimers(); }
});

it("accepts a fresh access decision after the previous setup request was denied", async () => {
  vi.mocked(api.setupStatus).mockRestore();
  let calls = 0;
  vi.mocked(fetch).mockImplementation(async path => {
    if (!String(path).includes("/setup/status")) return Response.json({});
    return ++calls === 1 ? Response.json({ error: "forbidden" }, { status: 403 }) : Response.json(setup([dcTwo]));
  });
  const view = renderPage();
  await screen.findByText(t("systemStatus.failed", { table: t("systemStatus.sources") }));
  view.refresh();
  expect(calls).toBe(1);
  access.evaluated_at_utc = ageCheck;
  view.refresh();
  expect(await screen.findByText(dcTwo.name)).toBeTruthy();
  expect(calls).toBe(2);
  expect(api.agentEventAge).toHaveBeenCalledTimes(1);
});

it("still retries a temporary setup 503 using the real client", async () => {
  vi.mocked(api.setupStatus).mockRestore();
  let calls = 0;
  vi.mocked(fetch).mockImplementation(async path => {
    if (!String(path).includes("/setup/status")) return Response.json({});
    return ++calls === 1 ? Response.json({ error: "busy" }, { status: 503 }) : Response.json(setup([dcOne]));
  });
  renderPage();
  fireEvent.click(await screen.findByRole("button", { name: t("systemStatus.retry") }));
  expect(await screen.findByText(dcOne.name)).toBeTruthy();
  expect(calls).toBe(2);
  expect(api.agentEventAge).toHaveBeenCalledTimes(1);
});

it.each(["ru", "en"] as const)("keeps a quiet Security source distinct from missing evidence (%s)", async locale => {
  setLocale(locale);
  vi.mocked(api.operationsWorkers).mockResolvedValue({ workers: { items: [detector] } });
  vi.mocked(api.setupStatus).mockResolvedValue(setup([dcOne, dcTwo]));
  vi.mocked(api.agentEventAge).mockResolvedValue({ state: "partial", checked_at_utc: ageCheck, items: [
    { ...recentSecurity, state: "not_assessed", newer_pending_packets: null, last_event_at_utc: null, last_received_at_utc: null },
    { ...delayedSecurity, agent_id: dcTwo.id, policy_revision: 2 },
  ] });
  renderPage();
  const quiet = await screen.findByText(locale === "ru" ? "агент на связи, время нового события не подтверждено"
    : "agent online, time of a new event unconfirmed");
  expect(quiet.closest("tr")!.textContent).toContain(dcOne.name);
  const other = screen.getByText(dcTwo.name).closest("tr")!;
  expect(other.textContent).toContain(t("systemStatus.eventAge.unconfirmed"));
  expect(document.body.textContent).not.toContain("22:34");
  expect(screen.getByText(t("systemStatus.service.running"))).toBeTruthy();
  expect(screen.queryByText(t("systemStatus.eventAge.inputsDelayed"), { exact: false })).toBeNull();
});

it.each(["ru", "en"] as const)("uses the local Security date and only the same agent's history assignment (%s)", async locale => {
  setLocale(locale);
  access.timeZone = "Etc/GMT+1";
  access.platform_owner = false;
  access.capabilities = ["access.manage", "operations.view"];
  vi.mocked(api.operationsWorkers).mockResolvedValue({ workers: { items: [detector], password_detection: {
    status: "ok", items: [{ rule_id: "qw.password-spray", state: "history_pending", observed_at: ageCheck }],
  } } });
  vi.mocked(api.setupStatus).mockResolvedValue(setup([
    { ...dcOne, modules: [...dcOne.modules, { module_id: "sli.windows.ad-dc-history", channels: [] }] }, dcTwo,
  ]));
  const older = "2026-11-14T00:58:00Z";
  vi.mocked(api.agentEventAge).mockResolvedValue({ state: "ok", checked_at_utc: ageCheck, items: [
    recentSecurity, { ...recentSecurity, agent_id: dcTwo.id, newer_pending_packets: 8, last_event_at_utc: older },
  ] });
  renderPage();
  const history = await screen.findByText(locale === "ru" ? "ход чтения истории не подтверждён" : "history reading progress unconfirmed");
  const own = history.closest("tr")!;
  expect(own.textContent).toContain(dcOne.name);
  expect(own.textContent).toContain("00:14");
  expect(own.textContent).not.toMatch(/жд[ёу]т импорта|awaits? import|%/);
  const other = screen.getByText(dcTwo.name).closest("tr")!;
  expect(other.textContent).toContain(formatDateTime(older, access.timeZone, { withTime: false }) + " 23:58");
  expect(other.textContent).toContain(locale === "ru" ? "8 новых пакетов ждут импорта" : "8 newer packets await import");
  expect(other.textContent).not.toContain(t("systemStatus.eventAge.history"));
  expect(screen.getByText(t("systemStatus.service.running"))).toBeTruthy();
  expect(screen.queryByText(t("systemStatus.eventAge.delayed"))).toBeNull();
});

it.each(["revision", "agent", "snapshot", "unavailable"] as const)("drops stale Security evidence on %s replacement", async kind => {
  vi.mocked(api.operationsWorkers).mockResolvedValue({ workers: { items: [detector] } });
  vi.mocked(api.setupStatus).mockResolvedValue(setup([dcOne]));
  vi.mocked(api.agentEventAge).mockResolvedValue({ state: "ok", checked_at_utc: ageCheck, items: [delayedSecurity] });
  renderPage();
  const warning = await screen.findByText(t("systemStatus.eventAge.delayed"));
  expect(openRow(warning).getByText(t("systemStatus.eventAge.native"))).toBeTruthy();
  const client = clients.at(-1)!;
  if (kind === "unavailable") {
    vi.mocked(api.agentEventAge).mockResolvedValue({ state: "unavailable", checked_at_utc: ageCheck, items: [delayedSecurity] });
    await client.invalidateQueries({ queryKey: ["agent-event-age"] });
  } else {
    const replacement = setup([kind === "revision" ? { ...dcOne, policy_revision: 2, applied_policy_revision: 2 }
      : kind === "agent" ? { ...dcOne, id: dcTwo.id } : dcOne]);
    if (kind === "snapshot") replacement.agent_collection!.checked_at_utc = "2026-11-14T01:32:00Z";
    vi.mocked(api.setupStatus).mockResolvedValue(replacement);
    await client.invalidateQueries({ queryKey: ["setup-status"] });
  }
  expect(await screen.findByText(t("systemStatus.eventAge.unconfirmed"))).toBeTruthy();
  expect(screen.queryByText(t("systemStatus.eventAge.native"))).toBeNull();
  expect(document.body.textContent).not.toContain("22:34");
  expect(screen.getByText(t("systemStatus.service.running"))).toBeTruthy();
});

it.each(["ru", "en"] as const)("keeps detection service errors ahead of delayed Security input (%s)", async locale => {
  setLocale(locale);
  vi.mocked(api.setupStatus).mockResolvedValue(setup([dcOne]));
  vi.mocked(api.agentEventAge).mockResolvedValue({ state: "ok", checked_at_utc: ageCheck, items: [delayedSecurity] });
  vi.mocked(api.operationsWorkers).mockResolvedValue({ workers: {
    items: [{ ...detector, state: "warning", status: "error" }], status_problems: [],
  } });
  renderPage();
  await screen.findByText(t("systemStatus.eventAge.delayed"));
  const row = within(screen.getByText(t("systemStatus.service.detection")).closest("tr")!);
  expect(row.getByText(t("systemStatus.service.processingError"))).toBeTruthy();
  expect(row.queryByText(t("systemStatus.service.running"))).toBeNull();
});

it("removes the manual setup retry when permission is lost", async () => {
  vi.mocked(api.setupStatus).mockRejectedValue(new Error("forbidden"));
  const view = renderPage();
  await screen.findByText(t("systemStatus.failed", { table: t("systemStatus.sources") }));
  const retry = screen.getByRole("button", { name: t("systemStatus.retry") });
  access.platform_owner = false;
  view.refresh();
  expect(retry.isConnected).toBe(false);
  expect(screen.queryByRole("button", { name: t("systemStatus.retry") })).toBeNull();
  fireEvent.click(retry);
  expect(api.setupStatus).toHaveBeenCalledTimes(1);
  expect(api.agentEventAge).not.toHaveBeenCalled();
});

it.each(["missing", "expired", "error", "different-agent"] as const)("keeps Security warning unconfirmed when data is %s", async (reason) => {
  vi.mocked(api.setupStatus).mockResolvedValue(setup([agent]));
  if (reason === "error") vi.mocked(api.agentEventAge).mockRejectedValue(new Error("private fixture"));
  else vi.mocked(api.agentEventAge).mockResolvedValue({ state: "partial", checked_at_utc: "2026-11-14T01:16:00Z", items: [{
    agent_id: reason === "different-agent" ? "other" : agent.id, policy_revision: agent.policy_revision,
    state: "delayed", pending_limit_reached: false, newer_pending_packets: 0,
    last_received_at_utc: reason === "expired" ? "2026-11-14T00:15:00Z" : "2026-11-14T01:15:00Z",
    last_event_at_utc: reason === "missing" ? null : "2026-11-13T22:34:40Z",
  }] });
  renderPage();
  const drawer = openRow(await screen.findByText(agent.name));
  expect(await drawer.findByText(t("systemStatus.eventAge.notAssessed"))).toBeTruthy();
  expect(screen.queryByText(t("systemStatus.eventAge.delayed"))).toBeNull();
  expect(document.body.textContent).not.toContain("private fixture");
});

it.each(["en", "ru"] as const)("shows the file audit recovery and confirms a blocked retry (%s)", async locale => {
  setLocale(locale);
  const observed = "2026-11-14T01:15:30Z";
  vi.mocked(api.setupStatus).mockResolvedValue(setup([{ ...agent, file_audit_blocked: true,
    file_audit_recovery: { object_id: "1:2:3", observed_at_utc: observed } }]));
  vi.spyOn(api, "fileAuditStatus").mockResolvedValue({ can_accept_current: true, command: { command_id: "old" },
    folders: { files: "C:\\Files" }, scopes: { files: { state: "blocked", reason_code: "restore_conflict" } }, reported_at: observed });
  const action = vi.spyOn(api, "agentAction").mockResolvedValue({});
  renderPage();
  const recovered = within((await screen.findByText(/1:2:3/)).closest("tr")!);
  expect(recovered.getByText(t("agents.auditManagement.restored"))).toBeTruthy();
  expect(recovered.getByText(formatDateTime(observed, "UTC", { seconds: true }))).toBeTruthy();
  const label = t("file-audit.resources.acceptCurrent");
  const button = await screen.findByRole("button", { name: label });
  fireEvent.click(button);
  const dialog = within(screen.getByRole("dialog"));
  expect(dialog.getByText("C:\\Files")).toBeTruthy();
  expect(dialog.getByText(t("file-audit.resources.confirmCurrent", { server: agent.name }))).toBeTruthy();
  fireEvent.click(dialog.getByRole("button", { name: t("agents.cancel") }));
  expect(action).not.toHaveBeenCalled();
  fireEvent.click(button);
  fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: label }));
  await waitFor(() => expect(action).toHaveBeenCalledWith("file-audit", {
    agent_id: agent.id, expected_revision: 1, command_id: "old", action: "accept_current", confirm: true,
  }));
});

it.each(["en", "ru"] as const)("shows one File Audit gap row with the agent, exact range and time (%s)", async (locale) => {
  setLocale(locale);
  const accepted_at = "2026-11-14T01:15:30Z";
  vi.mocked(api.setupStatus).mockResolvedValue(setup([{ ...agent, file_audit_sequence_gap: {
    from_sequence: "9007199254740992", to_sequence: "9007199254740993", accepted_at,
  } }]));
  renderPage();
  const table = within(await screen.findByRole("table", { name: t("agents.title") }));
  const message = locale === "en" ? "Skipped packets" : "Пропущены пакеты";
  const fact = `${message} 9007199254740992–9007199254740993 · ${formatDateTime(accepted_at, "UTC", { seconds: true })}`;
  const row = within(table.getByRole("row", { name: /9007199254740992/ }));
  expect(row.getByText("LAB-DC01")).toBeTruthy();
  expect(row.getByText(locale === "en" ? "File audit" : "Файловый аудит")).toBeTruthy();
  expect(table.getAllByText(fact)).toHaveLength(1);
});

it.each(["en", "ru"] as const)("names the server whose mass file change checks are not running (%s)", async (locale) => {
  setLocale(locale);
  const since = "2026-11-14T01:15:30Z";
  vi.mocked(api.setupStatus).mockResolvedValue(setup([{ ...agent, file_rules_blocked_since: since }]));
  renderPage();
  const message = locale === "en" ? "Mass file change checks are not running" : "Проверка массовых изменений файлов не работает";
  const row = within((await screen.findByText(message)).closest("tr")!);
  expect(row.getByText(agent.name)).toBeTruthy();
  expect(row.getByText(formatDateTime(since, "UTC", { seconds: true }))).toBeTruthy();
});

it.each(["en", "ru"] as const)("shows dropped DC packets once for the affected agent (%s)", async (locale) => {
  setLocale(locale);
  vi.mocked(api.setupStatus).mockResolvedValue(setup([{ ...agent, dc_dropped_packets: 17 },
    { ...agent, id: "other", name: "DC02", dc_dropped_packets: 0 }]));
  renderPage();
  const table = within(await screen.findByRole("table", { name: t("agents.title") }));
  const label = locale === "en" ? "DC log packets dropped in total" : "Всего отброшено пакетов журналов контроллера домена";
  const rows = table.getAllByRole("row", { name: new RegExp(label) });
  expect(rows).toHaveLength(1);
  expect(within(rows[0]).getByText("LAB-DC01")).toBeTruthy();
  expect(within(rows[0]).getByText(`${label} · 17`)).toBeTruthy();
});

it.each(["en", "ru"] as const)("shows a restore gap once as text in System status (%s)", async (locale) => {
  setLocale(locale);
  const data = setup([agent]);
  const name = "<b>LAB-DC01</b>";
  data.agent_collection!.restore_gaps = [{ agent_id: agent.id, name,
    captured_at: "2026-11-14T01:00:00Z", restored_at: "2026-11-14T01:15:00Z" }];
  vi.mocked(api.setupStatus).mockResolvedValue(data);
  renderPage();
  const table = within(await screen.findByRole("table", { name: t("agents.title") }));
  const row = within(table.getByRole("row", { name: /LAB-DC01.*01:00.*01:15/ }));
  expect(row.getByText(name)).toBeTruthy();
  expect(row.getByText(locale === "en" ? /server was restored from the Nov 14/ : /сервер восстановлен из копии от 14\.11/)).toBeTruthy();
  expect(table.getAllByText(name)).toHaveLength(1);
});

it("shows actual capacity for each configured place and the action only for a problem", async () => {
  setLocale("en");
  vi.mocked(api.storageOverview).mockResolvedValue({ storage: {
    places: [
      { place: "database", path: "/fixture/pgdata", free_bytes: 3 * 1024 ** 3, total_bytes: 5 * 1024 ** 3, forecast_days: 12 },
      { place: "inbox", path: "/fixture/inbox", free_bytes: 512 * 1024 ** 2, total_bytes: 12 * 1024 ** 3, forecast_days: 3 },
      { place: "backups", path: "/fixture/backups", free_bytes: 64 * 1024 ** 3, total_bytes: 80 * 1024 ** 3, forecast_days: null },
    ],
    status_problems: [{ row_key: "inbox", title: "disk_forecast", subject: "" },
      { row_key: "backup_run", title: "backup_failed", subject: "2026-12-19T03:00:00Z|backupRuns.missed" }],
  } });
  renderPage();
  const table = within(await screen.findByRole("table", { name: "Storage" }));
  const database = within(table.getByRole("row", { name: /Database/ }));
  expect(database.getByText("/fixture/pgdata")).toBeTruthy();
  expect(database.getByText("3 GB")).toBeTruthy();
  expect(database.getByText("5 GB")).toBeTruthy();
  expect(database.getByText("12 days")).toBeTruthy();
  const inbox = within(table.getByRole("row", { name: /Event intake/ }));
  expect(inbox.getByText("512 MB")).toBeTruthy();
  expect(inbox.getByText("What to do: Free up space or move the directory")).toBeTruthy();
  expect(table.getAllByText("What to do: Free up space or move the directory")).toHaveLength(1);
  const backups = within(table.getByRole("row", { name: /Backups/ }));
  expect(backups.getByText("—")).toBeTruthy();
  expect(screen.getByText(/Backup not created · .* · the scheduled run was missed/)).toBeTruthy();
});

it("keeps the capacity forecast in the Storage administration page", async () => {
  setLocale("ru");
  vi.spyOn(api, "bootstrap").mockResolvedValue({ effective_role: "admin" } as Awaited<ReturnType<typeof api.bootstrap>>);
  vi.spyOn(api, "storageRetention").mockResolvedValue({ "storage.event_retention_days": "14" });
  vi.spyOn(api, "plugins").mockResolvedValue({ items: [], can_manage: false });
  vi.mocked(api.storageOverview).mockResolvedValue({ storage: {
    places: [{ place: "database", path: "/srv/sli-db", sli_bytes: 12 * 1024 ** 3, total_bytes: 104 * 1024 ** 3,
      free_bytes: 81 * 1024 ** 3, forecast_days: 9.4 }],
  } });
  const client = new QueryClient();
  clients.push(client);
  render(<QueryClientProvider client={client}><OperationsPage/></QueryClientProvider>);
  const disk = within(await screen.findByRole("table", { name: t("operations.disk.title") }));
  expect(disk.getByText("12 ГБ")).toBeTruthy();
  expect(disk.getByText("≈ 9,4 дня")).toBeTruthy();
});

it.each(["en", "ru"] as const)("shows the failed GPO source and observation time once and clears it on recovery (%s)", async (locale) => {
  setLocale(locale);
  const observed = "2026-11-14T01:05:00Z";
  const failedModule = { module_id: "sli.gpo-snapshot", channels: [{ ...agent.modules[0].channels[0], channel: null,
    gpo_failed_sources: ["acl"], gpo_observed_at: observed }] };
  vi.mocked(api.setupStatus).mockResolvedValue(setup([{ ...agent, modules: [...agent.modules, failedModule] }]));
  renderPage();
  const message = t("systemStatus.gpoSourceFailure", { source: t("systemStatus.gpoSource.acl") });
  const row = (await screen.findByText(message)).closest("tr")!;
  expect(within(row).queryByText(t("systemStatus.gpoAction"))).toBeNull();
  expect(within(row).getByText(agent.name)).toBeTruthy();
  expect(within(row).getByText(formatDateTime(observed, "UTC", { withYear: false }))).toBeTruthy();
  expect(screen.getAllByText(message)).toHaveLength(1);
  fireEvent.keyDown(row, { key: "Enter" });
  expect(within(screen.getByRole("dialog")).getByText(t("systemStatus.gpoAction"))).toBeTruthy();
  vi.mocked(api.setupStatus).mockResolvedValue(setup([{ ...agent, modules: [...agent.modules, {
    ...failedModule, channels: [{ ...failedModule.channels[0], gpo_failed_sources: [],
      gpo_observed_at: "2026-11-14T01:10:00Z" }],
  }] }]));
  await clients[clients.length - 1].invalidateQueries({ queryKey: ["setup-status"] });
  await waitFor(() => expect(screen.queryByText(message)).toBeNull());
});

it.each(["en", "ru"] as const)("names the missing authorization in one line and clears it after recovery (%s)", async (locale) => {
  setLocale(locale);
  const worker = { worker_name: "post_collection", label: "Post-collection", state: "warning", status: "failed",
    details: { ad_dc_import_issue: "agent_ad_dc_storage_authorization_missing" } };
  vi.mocked(api.operationsWorkers).mockResolvedValue({ workers: { status: "ok", items: [worker] } });
  renderPage();
  const message = t("systemStatus.adDcImport.authorizationMissing");
  await screen.findByText(message);
  const line = screen.getAllByText(message);
  expect(line).toHaveLength(1);
  expect(line[0].tagName).toBe("TD");
  vi.mocked(api.operationsWorkers).mockResolvedValue({ workers: { status: "ok", items: [{ ...worker, state: "active", status: "idle", details: {} }] } });
  await clients[clients.length - 1].invalidateQueries({ queryKey: ["operations-workers"] });
  await waitFor(() => expect(screen.queryByText(message)).toBeNull());
});

it.each(["en", "ru"] as const)("shows an AD publication failure for its domain and clears it after recovery (%s)", async (locale) => {
  setLocale(locale);
  const observed = "2026-11-14T01:05:00Z";
  const worker = { worker_name: "post_collection", label: "Post-collection", state: "active", status: "idle",
    details: { ad_publication_failures: [{ domain: "example.test", stage: "directory_import", observed_at_utc: observed }] } };
  vi.mocked(api.operationsWorkers).mockResolvedValue({ workers: { status: "ok", items: [worker] } });
  renderPage();
  const message = t("systemStatus.adPublication.directoryImport");
  const line = await screen.findByText(message);
  const row = within(line.closest("tr")!);
  expect(row.getByText(`${t("systemStatus.service.ad")} · example.test`)).toBeTruthy();
  expect(row.getByText(formatDateTime(observed, "UTC", { withYear: false }))).toBeTruthy();
  expect(screen.getAllByText(message)).toHaveLength(1);
  vi.mocked(api.operationsWorkers).mockResolvedValue({ workers: { status: "ok", items: [{ ...worker, details: {} }] } });
  await clients[clients.length - 1].invalidateQueries({ queryKey: ["operations-workers"] });
  await waitFor(() => expect(screen.queryByText(message)).toBeNull());
});

it.each([
  ["en", "Server certificate change", "1 of 2 agents ready", "Waiting for LAB-WS01", "LAB-WS01 does not trust"],
  ["ru", "Смена сертификата сервера", "Готовы 1 из 2 агентов", "Ждём LAB-WS01", "LAB-WS01 не доверяет"],
] as const)("shows the certificate change only while action or a switch is pending (%s)", async (locale, label, ready, waiting, reinstall) => {
  setLocale(locale);
  for (const pending of [true, false]) {
    vi.mocked(api.operationsWorkers).mockResolvedValue({ workers: { ...operations.workers,
      server_trust_rollover: { pending, ready_agents: 1, total_agents: 2, waiting_agents: ["LAB-WS01"] },
    } });
    const page = renderPage();
    const row = within((await screen.findByText(label)).closest("tr")!);
    expect(row.getByText(pending ? ready : new RegExp(reinstall))).toBeTruthy();
    if (pending) expect(row.getByText(new RegExp(waiting))).toBeTruthy();
    page.unmount();
  }
  vi.mocked(api.operationsWorkers).mockResolvedValue({ workers: operations.workers });
  renderPage();
  await screen.findByText(t("systemStatus.service.notifications"));
  expect(screen.queryByText(label)).toBeNull();
});

it.each([1000, 1366, 1600])("counts online agents independently of source scope at %i px", async width => {
  vi.stubGlobal("innerWidth", width);
  const workstation = { ...agent, id: "ws", name: "WS", host_id: "ws", modules: [
    { ...agent.modules[0], module_id: "sli.workstations" },
  ] };
  vi.mocked(api.setupStatus).mockResolvedValue({ ...setup([agent, workstation]), ad_snapshot_issues: [
    { domain: "example.test", observed_at_utc: agent.last_seen!, sections: ["computers_v6", "exact_last_logon"] },
  ] });
  renderPage();
  const tile = await screen.findByText(t("flagship.status.agents"));
  await waitFor(() => expect(tile.parentElement?.textContent).toContain("2 / 2"));
  const sources = within(screen.getByRole("table", { name: t("systemStatus.sources") }));
  expect(sources.queryByText("WS")).toBeNull();
  const state = sources.getByText(/Неполные сведения AD/);
  expect(state.textContent).toContain(t("systemStatus.adSection.lastLogon"));
  const details = within(state.closest("tr")!).getByRole("button");
  const style = document.createElement("style");
  style.textContent = readFileSync(resolve(import.meta.dirname, "status.css"), "utf8");
  document.head.append(style);
  try {
    expect(getComputedStyle(details).whiteSpace).toBe("nowrap");
    expect(getComputedStyle(state.closest("td")!).whiteSpace).toBe("normal");
  } finally { style.remove(); }
  fireEvent.click(details);
  expect(within(screen.getByRole("dialog")).getByText(state.textContent!)).toBeTruthy();
});

it.each([6, 10, 12])("uses the %i hour snapshot period even when DC events are fresh", async period => {
  const last = "2026-11-13T15:16:00Z";
  const modules = ["sli.ad-snapshot", "sli.gpo-snapshot"].map(module_id => ({ module_id,
    channels: [{ ...agent.modules[0].channels[0], channel: null, last_packet_at: last, snapshot_period_seconds: period * 3600 }] }));
  vi.mocked(api.setupStatus).mockResolvedValue(setup([{ ...agent, modules: [...agent.modules, ...modules] }]));
  renderPage();
  const sources = within(await screen.findByRole("table", { name: t("systemStatus.sources") }));
  for (const module of [t("systemStatus.directory"), t("systemStatus.collect.gpo")]) {
    const label = t("systemStatus.snapshotAge", { module, age: t("systemStatus.gap.hours", { hours: 10, minutes: 0 }) });
    expect(Boolean(sources.queryByText(label))).toBe(period < 10);
  }
});

it.each(["en", "ru"] as const)("shows the server certificate expiry in one services row (%s)", async (locale) => {
  setLocale(locale);
  const expiry = "2027-11-20T08:00:00Z";
  const checked = "2026-12-04T08:00:00Z";
  vi.mocked(api.operationsWorkers).mockResolvedValue({ generated_at_utc: checked,
    workers: { status: "ok", items: [], server_certificate_expires_at_utc: expiry } });
  renderPage();
  const name = t("systemStatus.serverCertificate");
  const row = (await screen.findByText(name)).closest("tr")!;
  const label = t("systemStatus.serverCertificateExpiry", {
    date: formatDateTime(expiry, "UTC", { withTime: false }), days: 351,
  });
  expect(within(row).getByText(label)).toBeTruthy();
  expect(screen.getByText(t("flagship.status.cert")).parentElement?.textContent).toContain(label);
  expect(within(row).getByText(formatDateTime(checked, "UTC", { withYear: false }))).toBeTruthy();
  expect(screen.getAllByText(name)).toHaveLength(1);
});

it.each(["en", "ru"] as const)("shows one row for an expiring event import authorization (%s)", async (locale) => {
  setLocale(locale);
  const expiry = "2027-01-01T08:00:00Z";
  vi.mocked(api.operationsWorkers).mockResolvedValue({ workers: { status: "ok", items: [],
    event_import_authorization_expiry: { expires_at_utc: expiry, expired: false } } });
  renderPage();
  const name = t("systemStatus.eventImportAuthorization");
  const row = (await screen.findByText(name)).closest("tr")!;
  expect(within(row).getByText(t("systemStatus.eventImportAuthorizationExpires", {
    date: formatDateTime(expiry, "UTC"),
  }))).toBeTruthy();
  expect(screen.getAllByText(name)).toHaveLength(1);
});

it.each(["en", "ru"] as const)("shows recent event lag in the attack detection details (%s)", async (locale) => {
  setLocale(locale);
  const semantic = { worker_name: "semantic", label: "", state: "active", status: "running" };
  vi.mocked(api.operationsWorkers).mockResolvedValue({ workers: { items: [semantic],
    semantic_outbox_lag: { status: "ok", live_age_seconds: 301, backfill_age_seconds: 7200 },
  } });
  renderPage();
  const message = t("systemStatus.liveEventLag", { minutes: 5, seconds: 1 });
  const row = await screen.findByText(t("systemStatus.service.detection"));
  expect(within(row.closest("tr")!).getByText(t("systemStatus.service.running"))).toBeTruthy();
  expect(openRow(row).getByText(message)).toBeTruthy();

  vi.mocked(api.operationsWorkers).mockResolvedValue({ workers: { items: [semantic],
    semantic_outbox_lag: { status: "ok", live_age_seconds: 300, backfill_age_seconds: 7200 },
  } });
  await clients[clients.length - 1].invalidateQueries({ queryKey: ["operations-workers"] });
  await waitFor(() => expect(screen.queryByText(message)).toBeNull());
});

it.each(["ru", "en"] as const)("shows the retained packet refusal in the source row in %s", async (locale) => {
  setLocale(locale);
  const data = setup([{ ...agent, modules: [{ module_id: "sli.windows.ad-dc", channels: [{ ...agent.modules[0].channels[0],
    import_failure_reason: "short_event_attestation_failed", import_failure_at: "2026-11-14T01:16:00Z" }] }] }]);
  vi.mocked(api.setupStatus).mockResolvedValue(data);
  renderPage();
  const fact = await screen.findByText(locale === "ru" ? /^Пакет событий LAB-DC01 отклонён: происхождение не подтверждено/ : /^Event packet from LAB-DC01 rejected: origin could not be verified/);
  expect(fact.closest("tr")).toBeTruthy();
  expect(fact.textContent).toContain(formatDateTime("2026-11-14T01:16:00Z", "UTC", { withYear: false }));
  expect(fact.closest(".sli-ds-state--banner, details")).toBeNull();
  expect(document.body.textContent).not.toContain("short_event_attestation_failed");
});

it.each(["ru", "en"] as const)("resolves names by agent ID and lists each logged gap once (%s)", async (locale) => {
  setLocale(locale);
  const from_utc = "2026-11-14T01:16:00Z";
  const to_utc = "2026-11-14T02:40:00Z";
  const gap = { module_id: "sli.windows.ad-dc", from_utc, to_utc };
  vi.mocked(api.setupStatus).mockResolvedValue(setup([{ ...agent, name: "", data_gaps: [
    gap, { ...gap, module_id: "sli.windows.ad-dc-history" }, { ...gap, to_utc: "2026-11-14T01:20:59Z" },
  ] }]));
  const lookup = vi.spyOn(api, "agents").mockResolvedValue({ items: [{ id: agent.id, host_id: agent.host_id,
    host_name: "dc.example.test", status: "active", last_seen: null, policy_revision: 1, applied_policy_revision: 1,
    assigned_modules: [], certificates: [], rights_probe: {} }] });
  renderPage();
  const table = within(await screen.findByRole("table", { name: t("systemStatus.sources") }));
  const name = await table.findByRole("cell", { name: "dc.example.test" });
  expect(lookup).toHaveBeenCalledWith(agent.id);
  expect(table.getAllByRole("row")).toHaveLength(2);
  const detail = openRow(name);
  expect(detail.getByText(t("systemStatus.gap.summary", {
    type: t("systemStatus.dataGap.events"), duration: t("systemStatus.gap.hours", { hours: 1, minutes: 24 }),
  }))).toBeTruthy();
  const interval = within(detail.getByRole("list"));
  expect(interval.getByText(formatDateTime(to_utc, "UTC"))).toBeTruthy();
  expect(interval.getByText(formatDateTime(from_utc, "UTC"))).toBeTruthy();
  expect(screen.queryByText(agent.id)).toBeNull();
});

it("shows a single-record collection gap under its computer and channel", async () => {
  const observation = "2026-11-14T01:16:00Z";
  const name = "workstation.example.test";
  vi.mocked(api.setupStatus).mockResolvedValue(setup([{ ...agent, name, data_gaps: [
    { module_id: "sli.workstations", channel: "Security", from_utc: observation, to_utc: observation },
  ] }]));

  renderPage();
  const table = within(await screen.findByRole("table", { name: t("systemStatus.sources") }));
  const detail = openRow(await table.findByRole("cell", { name }));
  const gaps = within(detail.getByRole("list"));
  expect(gaps.getByText("Security")).toBeTruthy();
  expect(gaps.getByText(formatDateTime(observation, "UTC", { seconds: true }))).toBeTruthy();
});

function renderPage(reuse?: QueryClient) {
  const client = reuse ?? new QueryClient({ defaultOptions: { queries: { retry: false, gcTime: 0 } } });
  if (!reuse) clients.push(client);
  const content = () => <QueryClientProvider client={client}><OverlayProvider><SystemStatusPage/></OverlayProvider></QueryClientProvider>;
  const view = render(content());
  return { ...view, refresh: () => view.rerender(content()) };
}

it.each(["ru", "en"] as const)("names incomplete AD sections once beside the affected domain (%s)", async locale => {
  setLocale(locale);
  vi.mocked(api.setupStatus).mockResolvedValue({ ...setup([agent]), ad_snapshot_issues: [
    { domain: "alpha.example.test", observed_at_utc: "2026-12-15T06:01:00Z", sections: ["group_graph", "password_expiry"] },
  ] });
  renderPage();
  const domain = await screen.findByText("alpha.example.test");
  const sections = [t("systemStatus.adSection.groups"), t("systemStatus.adSection.expiry")].join(", ");
  expect(within(domain.closest("tr")!).getByText(t("systemStatus.adIncomplete", { sections }))).toBeTruthy();
});

it("shows the missing GPO facts without a partial badge and keeps the recovered gap", async () => {
  setLocale("ru");
  const lastPacket = "2026-12-02T21:04:00Z";
  const observation = "2026-12-02T18:00:00Z";
  const from_utc = "2026-11-28T04:10:00Z";
  const to_utc = "2026-11-28T07:27:00Z";
  const name = "FIXTURE-DC01";
  const [events] = agent.modules;
  vi.mocked(api.setupStatus).mockResolvedValue(setup([{ ...agent, name, last_seen: lastPacket, last_packet_at: lastPacket,
    modules: [
      { ...events, channels: [{ ...events.channels[0], last_packet_at: lastPacket, last_import_at: lastPacket }] },
      { module_id: "sli.gpo-snapshot", channels: [{ ...events.channels[0], channel: null, last_packet_at: observation,
        last_import_at: observation, gpo_failed_sources: ["acl"], gpo_observed_at: observation }] },
    ], data_gaps: [{ module_id: "sli.heartbeat", from_utc, to_utc }],
  }]));
  renderPage();

  const table = within(await screen.findByRole("table", { name: t("systemStatus.sources") }));
  const host = await table.findByRole("cell", { name });
  const row = within(host.closest("tr")!);
  expect(screen.getAllByText(name)).toHaveLength(1);
  expect(row.queryByText("Данные поступают частично")).toBeNull();
  expect(row.getByText(t("systemStatus.gpoSourceFailure", { source: t("systemStatus.gpoSource.acl") }))).toBeTruthy();
  expect(row.getByText(formatDateTime(lastPacket, "UTC", { withYear: false }))).toBeTruthy();
  expect(row.getByText(formatDateTime(observation, "UTC", { withYear: false }))).toBeTruthy();
  expect(row.queryByText(t("systemStatus.source.receiving"))).toBeNull();
  expect(row.queryByText(t("systemStatus.gpoAction"))).toBeNull();
  expect(screen.queryByText(formatDateTime(to_utc, "UTC"))).toBeNull();
  fireEvent.click(row.getByRole("button", { name: `Подробнее о компьютере ${name}` }));
  const drawer = within(screen.getByRole("dialog"));
  expect(drawer.getByText(t("systemStatus.gpoAction"))).toBeTruthy();
  expect(drawer.getByText(formatDateTime(lastPacket, "UTC"))).toBeTruthy();
  expect(drawer.getByText(formatDateTime(observation, "UTC"))).toBeTruthy();
  expect(drawer.getByText("Связь восстановлена")).toBeTruthy();
  expect(drawer.getByText(formatDateTime(from_utc, "UTC"))).toBeTruthy();
  expect(drawer.getByText(formatDateTime(to_utc, "UTC"))).toBeTruthy();
});

it("joins source registrations by stable identity without merging equal host names in other domains", async () => {
  setLocale("en");
  const failed = { ...agent.modules[0].channels[0], channel: null, gpo_failed_sources: ["acl"],
    gpo_observed_at: "2026-11-14T01:05:00Z" };
  const gpo = { ...agent, id: "gpo-registration", host_id: agent.host_id,
    modules: [{ module_id: "sli.gpo-snapshot", channels: [failed] }] };
  const events = { ...agent, server_id: 7 };
  const otherDomain = { ...gpo, id: "other-domain", domains: ["other.test"], server_id: 7 };
  const otherHost = { ...agent, id: "other-host", host_id: "other-host", server_id: 8, name: "OTHER-DC" };
  const onlyAgent = { ...agent, id: "registration-only", host_id: "", name: "REGISTERED-ONLY", modules: [],
    domains: [], connection: "unknown", last_packet_at: null } satisfies typeof agent;
  vi.mocked(api.setupStatus).mockResolvedValue(setup([events, gpo, otherDomain, otherHost, onlyAgent]));
  renderPage();
  const table = within(await screen.findByRole("table", { name: t("systemStatus.sources") }));
  expect(table.getAllByRole("row")).toHaveLength(5);
  const first = within(table.getByText("example.test").closest("tr")!);
  const second = within(table.getByText("other.test").closest("tr")!);
  expect(first.getByText(/Access control lists|списки прав доступа/i)).toBeTruthy();
  expect(second.getByText(/Access control lists|списки прав доступа/i)).toBeTruthy();
  expect(table.getByText(t("systemStatus.source.waiting", { name: "REGISTERED-ONLY" }))).toBeTruthy();

  const unconfirmed = { ...gpo, id: "new-gpo-registration",
    modules: [{ module_id: "sli.gpo-snapshot", channels: [{ ...failed, gpo_failed_sources: [],
      gpo_observed_at: undefined, last_import_at: "2026-11-14T01:16:00Z" }] }] };
  const newPacket = "2026-11-14T01:19:00Z";
  const updatedEvents = { ...events, modules: [{ ...events.modules[0], channels: [{
    ...events.modules[0].channels[0], last_packet_at: newPacket,
  }] }] };
  vi.mocked(api.setupStatus).mockResolvedValue(setup([updatedEvents, gpo, unconfirmed, otherDomain, otherHost, onlyAgent]));
  await clients[clients.length - 1].invalidateQueries({ queryKey: ["setup-status"] });
  await waitFor(() => expect(first.getByText(formatDateTime(newPacket, "UTC", { withYear: false }))).toBeTruthy());
  expect(first.getByText(/Access control lists|списки прав доступа/i)).toBeTruthy();

  const recovered = { ...unconfirmed, modules: [{ ...unconfirmed.modules[0], channels: [{
    ...unconfirmed.modules[0].channels[0], gpo_observed_at: "2026-11-14T01:15:30Z",
  }] }] };
  vi.mocked(api.setupStatus).mockResolvedValue(setup([updatedEvents, gpo, recovered, otherDomain, otherHost, onlyAgent]));
  await clients[clients.length - 1].invalidateQueries({ queryKey: ["setup-status"] });
  await waitFor(() => expect(first.queryByText(/Access control lists|списки прав доступа/i)).toBeNull());
  expect(first.getByText(t("systemStatus.source.receiving"))).toBeTruthy();
  expect(second.getByText(/Access control lists|списки прав доступа/i)).toBeTruthy();
});

it("keeps separately registered hosts distinct when a host ID maps to multiple servers", async () => {
  setLocale("en");
  vi.mocked(api.setupStatus).mockResolvedValue(setup([
    { ...agent, id: "registered-one", server_id: 1, name: "SERVER-ONE" },
    { ...agent, id: "registered-two", server_id: 2, name: "SERVER-TWO" },
    { ...agent, id: "unresolved-one", name: "UNRESOLVED-ONE" },
    { ...agent, id: "unresolved-two", name: "UNRESOLVED-TWO" },
  ]));
  renderPage();
  const table = within(await screen.findByRole("table", { name: t("systemStatus.sources") }));
  expect(table.getAllByRole("row")).toHaveLength(5);
  expect(table.getByText("UNRESOLVED-ONE")).toBeTruthy();
  expect(table.getByText("UNRESOLVED-TWO")).toBeTruthy();
});

it.each([["ru", "Консоль сервера"], ["en", "Server console"]] as const)("opens the administrator's Cockpit terminal in a new tab (%s)", async (locale, label) => {
  setLocale(locale);
  const url = "https://sli.example.test:9090/system/terminal";
  vi.mocked(api.diagnostics).mockResolvedValue({ status: "ok", web_console: { available: true, url } });
  renderPage();
  const link = await screen.findByRole("link", { name: label });
  expect(link.getAttribute("href")).toBe(url);
  expect(link.getAttribute("target")).toBe("_blank");
  expect(link.getAttribute("rel")).toContain("noopener");
});

it.each([["admin", false], ["operator", true], ["viewer", true]] as const)("hides the Cockpit terminal for %s when availability is %s", async (role, available) => {
  access.subject.coarse_role = role;
  access.platform_owner = role === "admin";
  vi.mocked(api.diagnostics).mockResolvedValue({ status: "ok", release_metadata: { project_version: "1.0.0" },
    web_console: { available, url: available ? "https://sli.example.test:9090/system/terminal" : null } });
  renderPage();
  await screen.findByText(/1\.0\.0/);
  expect(screen.queryByRole("link", { name: t("systemStatus.serverConsole") })).toBeNull();
});

it.each(["ru", "en"] as const)("names the computer and action without exposing the Security record ID (%s)", async (locale) => {
  setLocale(locale);
  const event = { server: "dc.example.test", time_created_utc: "2026-11-14T01:16:42Z", record_id: "9007199254740993" };
  vi.mocked(api.securityLogFull).mockResolvedValue({ items: [event] });
  renderPage();
  const message = t("systemStatus.securityLogFull");
  const cell = await screen.findByText(message);
  const row = within(cell.closest("tr")!);
  expect(row.getByText(event.server)).toBeTruthy();
  expect(row.getByText(formatDateTime(event.time_created_utc, "UTC", { seconds: true }))).toBeTruthy();
  expect(openRow(cell).getByText(t("systemStatus.securityLogAction"))).toBeTruthy();
  expect(screen.queryByText(event.record_id)).toBeNull();
  vi.mocked(api.securityLogFull).mockResolvedValue({ items: [] });
  await clients[clients.length - 1].invalidateQueries({ queryKey: ["operations-security-log-full"] });
  await waitFor(() => expect(screen.queryByText(message)).toBeNull());
});

it.each(["ru", "en"] as const)("shows an unresolved password detection domain with the agent and action in %s", async (locale) => {
  setLocale(locale);
  vi.mocked(api.setupStatus).mockResolvedValue(setup([{ ...agent, password_domain_required: true }]));
  renderPage();
  const line = await screen.findByText(t("systemStatus.passwordDomainRequired", { name: agent.name }));
  expect(line.textContent).toContain("LAB-DC01");
  expect(line.closest(".sli-ds-state--banner, details")).toBeNull();
  expect(openRow(line).getByRole("link", { name: t("systemStatus.setPasswordDomain") }).getAttribute("href"))
    .toBe(`/app/agents?agent_id=${agent.id}&configure=password-domain`);
  vi.mocked(api.setupStatus).mockResolvedValue(setup([agent]));
  await clients[clients.length - 1].invalidateQueries({ queryKey: ["setup-status"] });
  await waitFor(() => expect(screen.queryByRole("link", { name: t("systemStatus.setPasswordDomain") })).toBeNull());
});

beforeEach(() => {
  vi.spyOn(globalThis, "fetch").mockImplementation(async () => Response.json({}));
  access.subject.coarse_role = "admin";
  access.platform_owner = true;
  access.pending = false;
  access.evaluated_at_utc = "2026-11-14T01:15:00Z";
  access.capabilities = ["operations.view"];
  access.timeZone = "UTC";
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  vi.spyOn(api, "setupStatus").mockResolvedValue(setup());
  vi.spyOn(api, "agentEventAge").mockResolvedValue({ state: "ok", checked_at_utc: "2026-11-14T01:16:00Z", items: [] });
  vi.spyOn(api, "plugins").mockResolvedValue({ items: [], can_manage: false });
  vi.spyOn(api, "operations").mockResolvedValue(operations);
  vi.spyOn(api, "operationsWorkers").mockResolvedValue({ workers: operations.workers });
  vi.spyOn(api, "storageOverview").mockResolvedValue({ storage: {
    ...operations.storage, postgres_volume: postgresVolume, places: [
      { place: "database", path: "/fixture/pgdata", free_bytes: 3072, total_bytes: 5120, forecast_days: null },
      { place: "inbox", path: "/fixture/inbox", free_bytes: 2048, total_bytes: 5120, forecast_days: null },
    ],
  } });
  vi.spyOn(api, "diagnostics").mockResolvedValue({ status: "ok", release_metadata: { project_version: "1.0.0", generated_at_utc: "2026-11-01T01:00:00Z" } });
  vi.spyOn(api, "securityLogFull").mockResolvedValue({ items: [] });
  vi.spyOn(api, "notificationWorkspace").mockResolvedValue(notifications());
  vi.spyOn(api, "telegramSetup").mockResolvedValue({ secret_set: true, chat_bound: true });
  vi.spyOn(api, "smtpSetupStatus").mockRejectedValue(new Error("not requested"));
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); clients.splice(0).forEach((client) => client.clear()); vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined); setLocale("ru"); vi.restoreAllMocks(); });

it.each([
  ["en", "Nov 21, 2026"],
  ["ru", "21.11.2026"],
] as const)("shows the installed version and date without build hashes in %s", async (locale, date) => {
  setLocale(locale);
  const release_tag = "beta1-0123456789ab";
  const git_commit = "0123456789abcdef0123456789abcdef01234567";
  vi.mocked(api.diagnostics).mockResolvedValue({ status: "ok", release_metadata: {
    project_version: "2026.10.16", release_tag, git_commit, installed_at_utc: "2026-11-21T01:02:03Z",
  } });
  renderPage();
  expect(await screen.findByText(t("systemStatus.version", { version: "beta1", date }))).toBeTruthy();
  expect(document.body.textContent).not.toContain(git_commit.slice(0, 8));
});

it("names the missing installed version", async () => {
  setLocale("en");
  vi.mocked(api.diagnostics).mockResolvedValue({ status: "ok" });
  renderPage();
  expect(await screen.findByText(t("systemStatus.versionUnavailable"))).toBeTruthy();
});

it.each(["ru", "en"] as const)("keeps one source and shows duplicate, identity conflict and old-version actions as table rows (%s)", async (locale) => {
  setLocale(locale);
  const data = setup([{ ...agent, duplicate_agents: 2, identity_conflict: true }]);
  data.agent_collection!.replaced_agents = [{ ...agent, id: "old-agent", agent_version: "1.0.0", replacement_version: "1.1.0" }];
  vi.mocked(api.setupStatus).mockResolvedValue(data);
  renderPage();
  expect(await screen.findByText(locale === "ru" ? "Заменён версией 1.1.0" : "Replaced by version 1.1.0")).toBeTruthy();
  expect(screen.getByText(t("agents.identityConflict"))).toBeTruthy();
  expect(openRow(screen.getByText(t("agents.twoAgents", { name: "LAB-DC01" }))).getByText(t("agents.removeExtra"))).toBeTruthy();
  const sources = screen.getByRole("table", { name: t("systemStatus.sources") });
  expect(within(sources).getAllByRole("row")).toHaveLength(2);
});

it.each(["ru", "en"] as const)("shows erroneously revoked agents with the registration action (%s)", async (locale) => {
  setLocale(locale);
  const data = setup([agent]);
  data.agent_collection!.replaced_agents = [{ id: "revoked-agent", name: "dc.example.test", certificate_reissue_required: true }];
  vi.mocked(api.setupStatus).mockResolvedValue(data);
  renderPage();
  const fact = await screen.findByText(t("agents.certificateReissueRequired", { name: "dc.example.test" }));
  expect(openRow(fact).getByRole("link", { name: t("agents.registerAgain") }).getAttribute("href")).toBe("/app/agents?register=1");
  expect(screen.queryByRole("button", { name: t("agents.removeOld") })).toBeNull();
});

it.each(["ru", "en"] as const)("names checks blocked by missing DC auditing in %s", async (locale) => {
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined); setLocale(locale);
  vi.mocked(api.setupStatus).mockResolvedValue(setup([{ ...agent, windows_audit: {
    policy_revision: 1, reported_at: "2026-11-15T01:19:00Z", management_state: "disabled", command_line_enabled: null,
    families: { domain_controller: { state: "missing", non_security_channels: [], required: [{
      subcategory: "logon", guid: "0cce9215-69ae-11d9-bed3-505054503030", success: true, failure: true,
      actual_success: true, actual_failure: false, detections: [1, 2, 3], domain_changes: false,
    }] } },
  } }]));
  renderPage();
  const checks = await screen.findByRole("table", { name: locale === "ru" ? "Неработающие проверки" : "Checks not running" });
  expect(checks.textContent).toContain("LAB-DC01");
  fireEvent.click(within(checks).getByRole("button"));
  expect(screen.getByRole("link", { name: t("systemStatus.auditOpen") })).toBeTruthy();
  expect(screen.getByRole("table", { name: t("systemStatus.sources") }).textContent).toContain(locale === "ru" ? "Аудит Windows выключен" : "Windows auditing is off");
});

it("links one source row with the reported audit cause, time and corrective action to its agent", async () => {
  const source = structuredClone(agent);
  source.windows_audit = { policy_revision: 1, checked_at: "2026-11-14T01:16:00Z", reported_at: "2026-11-14T01:17:00Z",
    management_state: "blocked", command_line_enabled: null, families: { domain_controller: {
      state: "managed_by_gpo", non_security_channels: [], required: [{ guid: "fixture", subcategory: "logon", success: false,
        failure: true, actual_success: true, actual_failure: false, state: "managed_by_gpo" }],
    } } };
  vi.mocked(api.setupStatus).mockResolvedValue(setup([source]));
  renderPage();
  const fact = await screen.findByText("Аудит выключен политикой домена · 14.11, 01:16");
  const table = screen.getByRole("table", { name: "Источники" });
  const row = within(table).getAllByRole("row")[1];
  expect(within(row).getByText(fact.textContent!)).toBe(fact);
  const details = openRow(fact);
  expect(details.getByText("Включите аудит в политике домена")).toBeTruthy();
  expect(details.getByRole("link", { name: t("systemStatus.openAgent") }).getAttribute("href")).toBe(`/app/agents?agent_id=${source.id}`);
});

it("does not show a failure while a successful response is still pending", async () => {
  let resolve!: (value: OperationsOverview) => void;
  vi.mocked(api.operationsWorkers).mockReturnValue(new Promise((done) => { resolve = done; }));
  renderPage();
  await screen.findByText(t("systemStatus.noSources"));
  expect(screen.queryByText(/Не удалось загрузить.*Службы сервера/)).toBeNull();
  expect(screen.queryByText(/Не удалось загрузить.*Диск/)).toBeNull();
  resolve(operations);
  expect(await screen.findByText(t("systemStatus.service.running"))).toBeTruthy();
});

it("shows first-run actions before any agent has connected", async () => {
  renderPage();
  const steps = within(await screen.findByRole("table", { name: t("systemStatus.firstRun") }));
  expect(steps.getByText(t("systemStatus.step.waiting"))).toBeTruthy();
  expect(openRow(steps.getByText(t("systemStatus.step.agent"))).getByRole("link", { name: t("systemStatus.connect") })
    .getAttribute("href")).toBe("/app/agents");
  fireEvent.keyDown(document, { key: "Escape" });
  expect(openRow(steps.getByText(t("systemStatus.step.notifications"))).getByRole("link", { name: t("systemStatus.configure") })
    .getAttribute("href")).toBe("/app/notifications");
});

it("keeps table skeletons visible until slow sources and services finish", async () => {
  let resolveSetup!: (value: SetupStatus) => void;
  let resolveWorkers!: (value: Pick<OperationsOverview, "workers">) => void;
  vi.mocked(api.setupStatus).mockImplementation(() => new Promise((resolve) => { resolveSetup = resolve; }));
  vi.mocked(api.operationsWorkers).mockImplementation(() => new Promise((resolve) => { resolveWorkers = resolve; }));
  renderPage();
  await screen.findByRole("table", { name: t("operations.page.title") });
  expect(screen.getAllByRole("status").filter((element) => element.getAttribute("aria-busy") === "true")).toHaveLength(2);
  expect(screen.queryByText(/Не удалось загрузить раздел/)).toBeNull();
  resolveSetup(setup([agent])); resolveWorkers({ workers: operations.workers });
  expect(await screen.findByRole("table", { name: "Источники" })).toBeTruthy();
  expect(await screen.findByText(t("systemStatus.service.running"))).toBeTruthy();
  expect(screen.queryAllByRole("status").filter((element) => element.getAttribute("aria-busy") === "true")).toHaveLength(0);
});

it("shows the actual launch time of a disabled service", async () => {
  vi.mocked(api.operationsWorkers).mockResolvedValue({ workers: { items: [
    ...operations.workers.items,
    { worker_name: "semantic", label: "", state: "disabled", status: "stopped", started_at: "2026-11-12T09:30:00Z" },
  ] } });
  renderPage();
  const table = await screen.findByRole("table", { name: "Службы сервера" });
  expect(table.textContent).not.toContain("13.11, 12:00");
  const disabled = within(table).getByText(t("systemStatus.service.disabled"));
  expect(table.textContent).not.toContain(t("systemStatus.service.failed"));
  expect(openRow(disabled).getByText("12.11, 09:30")).toBeTruthy();
});

it("hides onboarding when an agent has sent data and a channel is configured", async () => {
  vi.mocked(api.setupStatus).mockResolvedValue(setup([agent]));
  vi.mocked(api.notificationWorkspace).mockResolvedValue(notifications(true));
  renderPage();
  await waitFor(() => expect(api.telegramSetup).toHaveBeenCalledWith("status"));
  await waitFor(() => expect(screen.queryByRole("table", { name: "Первый запуск" })).toBeNull());
  expect(await screen.findByText(t("systemStatus.source.receiving"))).toBeTruthy();
  expect(screen.getByRole("table", { name: t("operations.page.title") })).toBeTruthy();
});

it("counts a connected controller before its first import and without a legacy target", async () => {
  const waiting = structuredClone(agent);
  waiting.state = "waiting";
  waiting.last_packet_at = null;
  waiting.modules[0].channels[0] = { ...waiting.modules[0].channels[0], state: "waiting", last_packet_at: null, last_import_at: null };
  vi.mocked(api.setupStatus).mockResolvedValue(setup([waiting]));
  renderPage();
  expect(await screen.findByText(t("setup.controllers.currentCount", { count: 1 }))).toBeTruthy();
  expect(screen.queryByText(t("systemStatus.step.agent"))).toBeNull();
  expect(await screen.findByText(t("systemStatus.step.waiting"))).toBeTruthy();
});

it("does not call an enabled channel configured without a saved token and chat", async () => {
  vi.mocked(api.setupStatus).mockResolvedValue(setup([agent]));
  vi.mocked(api.notificationWorkspace).mockResolvedValue(notifications(true));
  vi.mocked(api.telegramSetup).mockResolvedValue({ secret_set: false, chat_bound: false });
  renderPage();
  expect(await screen.findByRole("table", { name: "Первый запуск" })).toBeTruthy();
  const table = within(await screen.findByRole("table", { name: t("systemStatus.firstRun") }));
  expect(table.getByText(t("systemStatus.step.notifications"))).toBeTruthy();
  expect(within(table.getByText(t("systemStatus.firstData")).closest("tr")!).getByText(t("systemStatus.done"))).toBeTruthy();
});

it("shows a silent source with its name, last packet time and action", async () => {
  const silent = structuredClone(agent);
  silent.state = "error";
  silent.last_packet_at = "2026-11-08T01:16:00Z";
  silent.modules[0].channels[0] = { ...silent.modules[0].channels[0], state: "error", failure_reason: "packet_stale", last_packet_at: "2026-11-08T01:16:00Z" };
  vi.mocked(api.setupStatus).mockResolvedValue(setup([silent]));
  renderPage();
  const table = within(await screen.findByRole("table", { name: t("systemStatus.sources") }));
  const fact = table.getByText("LAB-DC01 не присылает данные с 08.11, 01:16");
  expect(openRow(fact).getByText("Проверьте службу SLIAgentNet")).toBeTruthy();
  expect(screen.queryByText(t("setup.controllers.currentCount", { count: 1 }))).toBeNull();
});

it("does not call the agent silent when another channel has received data", async () => {
  const mixed = structuredClone(agent);
  mixed.state = "error";
  mixed.modules[0].channels.push({ ...mixed.modules[0].channels[0], channel: "System",
    state: "error", failure_reason: "packet_stale", last_packet_at: "2026-11-14T00:15:00Z" });
  vi.mocked(api.setupStatus).mockResolvedValue(setup([mixed]));
  renderPage();
  const row = (await screen.findByText(t("systemStatus.source.receiving", { name: agent.name }))).closest("tr")!;
  expect(openRow(row).getByText("14.11, 01:15")).toBeTruthy();
  expect(screen.queryByText(/не присылает данные с/)).toBeNull();
});

it("keeps the source receiving and the controller step checked during a normal import wait", async () => {
  const data = setup([agent]);
  data.agent_collection!.items = [structuredClone(agent)];
  data.agent_collection!.items[0].modules[0].channels[0].last_packet_at = "2026-11-14T01:14:40Z";
  vi.mocked(api.setupStatus).mockResolvedValue(data);
  renderPage();
  expect(await screen.findByText(t("setup.controllers.currentCount", { count: 1 }))).toBeTruthy();

  const pending = structuredClone(data);
  const channel = pending.agent_collection!.items[0].modules[0].channels[0];
  channel.last_packet_at = "2026-11-14T01:15:40Z";
  channel.import_lag_seconds = 20;
  vi.mocked(api.setupStatus).mockResolvedValue(pending);
  await clients.at(-1)!.invalidateQueries({ queryKey: ["setup-status"] });

  const row = (await screen.findByText(t("systemStatus.source.receiving", { name: agent.name }))).closest("tr")!;
  const details = openRow(row);
  expect(details.getByText(formatDateTime(channel.last_packet_at, "UTC", { withYear: false }))).toBeTruthy();
  expect(details.queryByText(t("systemStatus.action.agent"))).toBeNull();
  expect(screen.getByText(t("setup.controllers.currentCount", { count: 1 }))).toBeTruthy();
});

it("shows receiving without a service action when the server reports lagging", async () => {
  const lagging = structuredClone(agent);
  lagging.state = "lagging";
  lagging.modules[0].channels[0].state = "lagging";
  lagging.modules[0].channels[0].import_lag_seconds = 20;
  vi.mocked(api.setupStatus).mockResolvedValue(setup([lagging]));
  renderPage();

  const row = (await screen.findByText(t("systemStatus.source.receiving", { name: agent.name }))).closest("tr")!;
  expect(openRow(row).queryByText(t("systemStatus.action.agent"))).toBeNull();
});

it("keeps the service result and Storage table visible when sources fail", async () => {
  vi.mocked(api.setupStatus).mockRejectedValue(new Error("fixture failure"));
  renderPage();
  expect(await screen.findByText(t("systemStatus.service.running"))).toBeTruthy();
  expect(await screen.findByRole("table", { name: t("operations.page.title") })).toBeTruthy();
  expect(screen.getByText(/Не удалось загрузить.*Источники/)).toBeTruthy();
  expect(screen.queryByRole("table", { name: "Источники" })).toBeNull();
});

it("shows source data while the server request is still pending, then handles its failure", async () => {
  let reject: (error: Error) => void = () => undefined;
  vi.mocked(api.operationsWorkers).mockImplementation(() => new Promise((_resolve, fail) => { reject = fail; }));
  vi.mocked(api.setupStatus).mockResolvedValue(setup([agent]));
  renderPage();
  expect(await screen.findByText(t("systemStatus.source.receiving"))).toBeTruthy();
  reject(new Error("fixture failure"));
  expect(await screen.findByText(/Не удалось загрузить.*Службы сервера/)).toBeTruthy();
  expect(screen.getByRole("table", { name: "Источники" })).toBeTruthy();
  expect(screen.getByRole("table", { name: t("operations.page.title") })).toBeTruthy();
  expect(api.operations).not.toHaveBeenCalled();
});

it("excludes archived domains and hidden modules and services", async () => {
  const data = setup([agent, { ...agent, id: "archived-agent", name: "archived-host", domains: ["archive.example.test"] },
    { ...agent, id: "hidden-agent", name: "hidden-host", modules: [{ module_id: "sli.workstations", channels: [] }] }]);
  data.domains = [{ fqdn: "archive.example.test", netbios_name: null, is_archived: true, server_count: 1 }];
  vi.mocked(api.setupStatus).mockResolvedValue(data);
  vi.mocked(api.operationsWorkers).mockResolvedValue({ workers: { items: [...operations.workers.items,
    { worker_name: "radius_accounting", label: "Hidden service", state: "active" }] } });
  renderPage();
  expect(await screen.findByText(t("systemStatus.source.receiving"))).toBeTruthy();
  expect(screen.queryByText(/archived-host|hidden-host|Hidden service/)).toBeNull();
});

it.each(["ru", "en"] as const)("checks the repository and confirms only the displayed candidate in %s", async locale => {
  setLocale(locale);
  const next = { installed: "beta1-a", candidate: "2-1~deb13", available: "beta1-b", notes: ["USB"] };
  vi.mocked(fetch).mockResolvedValueOnce(Response.json({ installed: "beta1-a", checked: "2026-12-19T01:02:03Z" }))
    .mockResolvedValueOnce(Response.json({ pending: true })).mockImplementation(async () => Response.json(next));
  renderPage();
  fireEvent.click(await screen.findByRole("button", { name: t("systemUpdate.check") }));
  await screen.findByRole("button", { name: t("systemUpdate.apply") });
  expect(fetch).toHaveBeenCalledWith("/api/v1/operations/system-update", expect.objectContaining({ method: "POST", body: '{"expected":null}' }));
  fireEvent.click(screen.getByText(t("systemUpdate.news", { count: 1 })));
  const dialog = within(screen.getByRole("dialog"));
  expect(dialog.getByText("USB")).toBeTruthy();
  expect(dialog.getByText("beta1-a → beta1-b")).toBeTruthy();
  fireEvent.click(dialog.getByRole("button", { name: t("systemUpdate.apply") }));
  await waitFor(() => expect(fetch).toHaveBeenCalledWith("/api/v1/operations/system-update",
    expect.objectContaining({ method: "POST", body: '{"expected":"2-1~deb13"}' })));
});

it("hides missing notes and cancels without installing", async () => {
  vi.mocked(fetch).mockImplementation(async () => Response.json({ installed: "beta1-a", candidate: "2-1~deb13", available: "beta1-b" }));
  renderPage();
  fireEvent.click(await screen.findByRole("button", { name: t("systemUpdate.apply") }));
  expect(screen.queryByText(t("systemUpdate.news", { count: 0 }))).toBeNull();
  fireEvent.click(screen.getByText(t("agents.cancel")));
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(fetch).not.toHaveBeenCalledWith(expect.anything(), expect.objectContaining({ method: "POST" }));
});

const progress = { installed: "beta1-a", requested: "beta1-b", running: true, step: "database",
  steps: { download: "2026-12-19T01:02:03Z", database: "2026-12-19T01:03:04Z" } };

it("retains the last step during restart and shows completion on reconnect", async () => {
  vi.mocked(fetch).mockResolvedValueOnce(Response.json(progress)).mockRejectedValueOnce(new Error("offline"))
    .mockImplementation(async () => Response.json({ ...progress, running: false, installed: "beta1-b", result: "success", duration: 252 }));
  renderPage();
  const step = await screen.findByText(t("systemUpdate.database"));
  expect(step.closest("li")?.getAttribute("aria-current")).toBe("step");
  expect(screen.queryByRole("button", { name: t("systemUpdate.apply") })).toBeNull();
  await clients.at(-1)!.invalidateQueries({ queryKey: ["system-update"] });
  await screen.findByText(t("systemUpdate.reconnect"));
  expect(step.isConnected).toBe(true);
  await clients.at(-1)!.invalidateQueries({ queryKey: ["system-update"] });
  expect(await screen.findByText(t("systemUpdate.done", { version: "beta1-b",
    duration: t("systemUpdate.duration", { minutes: 4, seconds: "12" }) }))).toBeTruthy();
});

it("opens the failed step log and distinguishes a console update from an administrator", async () => {
  const row = { previous: "beta1-a", target: "beta1-b", result: "rollback", step: "database", duration: 100 };
  vi.mocked(fetch).mockImplementation(async () => Response.json({ ...progress, running: false, result: "rollback",
    reason: "space", log: [{ event: "recovering", at: "2026-12-19T01:03:05Z" },
      { event: "rollback", at: "2026-12-19T01:04:05Z" }], history: [{ ...row, who: "admin", when: "2026-12-19T01:02:03Z" },
      { ...row, who: null, when: "2026-12-18T01:02:03Z", result: "success" }] }));
  renderPage();
  const log = await screen.findByRole("button", { name: t("systemUpdate.log") });
  expect(screen.getByRole("alert").textContent).toContain(t("systemUpdate.restored", { version: "beta1-a" }));
  fireEvent.click(log);
  expect(screen.getByRole("dialog").textContent).toContain(t("systemUpdate.space"));
  expect(screen.getByRole("dialog").textContent).toContain(t("systemUpdate.recovering"));
  fireEvent.click(within(screen.getByRole("dialog")).getByText(t("drawer.close")));
  fireEvent.click(screen.getByText(t("systemUpdate.history", { count: 2 })));
  expect(screen.getByText(t("systemUpdate.console"))).toBeTruthy();
  expect(screen.getByText("admin")).toBeTruthy();
});

it("shows only the installed version to non-admins", async () => {
  access.platform_owner = false;
  access.subject.coarse_role = "viewer";
  renderPage();
  await screen.findByText(/1\.0\.0/);
  expect(fetch).not.toHaveBeenCalled();
  expect(screen.queryByText(t("systemUpdate.check"))).toBeNull();
  expect(screen.queryByText(t("systemUpdate.apply"))).toBeNull();
});

it("downloads the existing diagnostics export", async () => {
  const download = vi.spyOn(actions, "downloadOperationsExport").mockReturnValue("2026-11-14T01:16:00Z");
  renderPage();
  await screen.findByText(t("systemStatus.service.running"));
  fireEvent.click(screen.getByRole("button", { name: "Скачать диагностику" }));
  await waitFor(() => expect(download).toHaveBeenCalledWith(operations));
});

it("shows lost connection for an agent that connected before and has an enabled channel without a first packet past its deadline", async () => {
  const lost = structuredClone(agent);
  lost.state = "error"; lost.connection = "offline"; lost.last_seen = "2026-11-13T20:00:00Z"; lost.last_packet_at = null;
  lost.modules[0].channels[0] = { channel: "Security", state: "error", failure_reason: "packet_missing", last_packet_at: null, last_import_at: null, import_lag_seconds: null, budget_seconds: 900 };
  vi.mocked(api.setupStatus).mockResolvedValue(setup([lost]));
  renderPage();
  const fact = await screen.findByText("Агент на LAB-DC01 не выходит на связь с 13.11, 20:00");
  expect(openRow(fact).getByText("Проверьте службу SLIAgentNet")).toBeTruthy();
  expect(screen.queryByText("LAB-DC01 ещё не присылал данные")).toBeNull();
});

it("shows lost connection instead of a waiting neighbour channel when another channel has data", async () => {
  const lost = structuredClone(agent);
  lost.connection = "offline"; lost.last_seen = "2026-11-13T20:00:00Z";
  lost.modules[0].channels.push({ channel: "Directory Service", state: "waiting", last_packet_at: null, last_import_at: null, import_lag_seconds: null, budget_seconds: 900 });
  vi.mocked(api.setupStatus).mockResolvedValue(setup([lost]));
  renderPage();
  expect(await screen.findByText("Агент на LAB-DC01 не выходит на связь с 13.11, 20:00")).toBeTruthy();
});

it("explains that a new agent has never connected while it is within its deadline", async () => {
  const fresh = structuredClone(agent);
  fresh.state = "waiting"; fresh.connection = "never_seen"; fresh.last_seen = null; fresh.last_packet_at = null;
  fresh.modules[0].channels[0] = { channel: "Security", state: "waiting", last_packet_at: null, last_import_at: null, import_lag_seconds: null, budget_seconds: 900 };
  vi.mocked(api.setupStatus).mockResolvedValue(setup([fresh]));
  renderPage();
  expect(await screen.findByText("Агент на LAB-DC01 ещё не выходил на связь")).toBeTruthy();
});

const directory = { channel: "Directory Service", state: "error" as const, failure_reason: "packet_missing" as const, last_packet_at: null,
  last_import_at: null, import_lag_seconds: null, budget_seconds: 900, issue_since_utc: "2026-11-14T00:30:00Z" };

it("names a silent expected channel and its own deadline while another channel is fresh", async () => {
  const partial = structuredClone(agent);
  partial.state = "error"; partial.modules[0].channels.push(directory);
  vi.mocked(api.setupStatus).mockResolvedValue(setup([partial]));
  renderPage();
  const fact = await screen.findByText("LAB-DC01 не присылает данные из канала Directory Service с 14.11, 00:30");
  expect(openRow(fact).getByText("Проверьте службу SLIAgentNet")).toBeTruthy();
  expect(fact.textContent).not.toContain("01:15");
});

it("gives no warning for an intentionally disabled channel", async () => {
  vi.mocked(api.setupStatus).mockResolvedValue(setup([agent]));
  renderPage();
  expect(await screen.findByText(t("systemStatus.source.receiving"))).toBeTruthy();
  expect(screen.queryByText(/Directory Service/)).toBeNull();
});

it("keeps lost connection above a silent expected channel", async () => {
  const lost = structuredClone(agent);
  lost.state = "error"; lost.connection = "offline"; lost.last_seen = "2026-11-13T20:00:00Z"; lost.modules[0].channels.push(directory);
  vi.mocked(api.setupStatus).mockResolvedValue(setup([lost]));
  renderPage();
  expect(await screen.findByText("Агент на LAB-DC01 не выходит на связь с 13.11, 20:00")).toBeTruthy();
  expect(screen.queryByText(/Directory Service/)).toBeNull();
});

it.each(["ru", "en"] as const)("confirms restoring the previously delivering agent (%s)", async (locale) => {
  setLocale(locale);
  vi.mocked(api.setupStatus).mockResolvedValue(setup([{ ...agent, agent_version: "1.1.0", delivery_fallback: {
    agent_id: "old-agent", last_packet_at: "2026-11-14T00:00:00Z", since: "2026-11-14T00:30:00Z", can_restore: true,
  } }]));
  const action = vi.spyOn(api, "agentAction").mockResolvedValue({});
  renderPage();
  const fact = await screen.findByText(t("agents.deliveryFallback", { name: "LAB-DC01", version: "1.1.0",
    since: formatDateTime("2026-11-14T00:30:00Z", "UTC", { withYear: false }),
    until: formatDateTime("2026-11-14T00:00:00Z", "UTC", { withYear: false }) }));
  const label = t("agents.restoreOld");
  fireEvent.click(openRow(fact).getByRole("button", { name: label }));
  expect(action).not.toHaveBeenCalled();
  const dialog = screen.getByRole("dialog");
  expect(dialog.textContent).toContain("LAB-DC01");
  fireEvent.click(within(dialog).getByRole("button", { name: label }));
  await waitFor(() => expect(action).toHaveBeenCalledWith("restore", { agent_id: "old-agent", current_agent_id: agent.id }));
});

it("does not offer restoration for a revoked old agent", async () => {
  vi.mocked(api.setupStatus).mockResolvedValue(setup([{ ...agent, delivery_fallback: {
    agent_id: "old-agent", last_packet_at: "2026-11-14T00:00:00Z", since: null, can_restore: false,
  } }]));
  renderPage();
  const fact = await screen.findByText(/новый агент/);
  expect(openRow(fact).queryByRole("button", { name: t("agents.restoreOld") })).toBeNull();
});

it("cancels restoration without changing agents and keeps a failed restoration in the dialog", async () => {
  vi.mocked(api.setupStatus).mockResolvedValue(setup([{ ...agent, delivery_fallback: {
    agent_id: "old-agent", last_packet_at: "2026-11-14T00:00:00Z", since: null, can_restore: true,
  } }]));
  const action = vi.spyOn(api, "agentAction").mockRejectedValue(new Error("agent_restore_conflict"));
  renderPage();
  fireEvent.click(openRow(await screen.findByText(/новый агент/)).getByRole("button", { name: t("agents.restoreOld") }));
  fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: t("agents.cancel") }));
  expect(action).not.toHaveBeenCalled();
  fireEvent.click(screen.getByRole("button", { name: t("agents.restoreOld") }));
  fireEvent.click(within(screen.getByRole("dialog")).getByRole("button", { name: t("agents.restoreOld") }));
  expect(await screen.findByRole("alert")).toHaveProperty("textContent", t("agents.restoreError"));
  expect(screen.getByRole("dialog")).toBeTruthy();
});

it.each(["ru", "en"] as const)("shows running file-backed services and hides retired roles (%s)", async (locale) => {
  setLocale(locale);
  vi.mocked(api.operationsWorkers).mockResolvedValue({ workers: { items: [
    ...["notification_delivery", "core_job_executor_light"].map((worker_name) => ({ worker_name, label: "", state: "active", status: "running",
      observation_source: "native_process_heartbeat", started_at: "2026-11-13T12:00:00Z" })),
    ...["collection", "agent_import", "gpo_snapshot", "password_producer", "password_risk", "smtp_delivery", "telegram_delivery"].map((worker_name) =>
      ({ worker_name, label: "", state: "stale", status: "stopped" })),
  ] } });
  renderPage();
  const services = within(await screen.findByRole("table", { name: t("systemStatus.services") }));
  expect(services.getAllByText(t("systemStatus.service.running"))).toHaveLength(2);
  expect(services.getAllByRole("row")).toHaveLength(3);
  vi.mocked(api.operationsWorkers).mockResolvedValue({ workers: { items: [
    { worker_name: "notification_delivery", label: "", state: "active", status: "running" },
    { worker_name: "core_job_executor_light", label: "", state: "stale", status: "failed" },
  ] } });
  await clients[clients.length - 1].invalidateQueries({ queryKey: ["operations-workers"] });
  const issues = await screen.findByRole("table", { name: t("systemStatus.services") });
  expect(within(issues).getByText(t("systemStatus.service.light"))).toBeTruthy();
  expect(within(issues).getByText(t("systemStatus.service.failed"))).toBeTruthy();
  expect(within(issues).getByText(t("systemStatus.service.notifications"))).toBeTruthy();
});

it.each(["en", "ru"] as const)("distinguishes detection warnings from a stopped service (%s)", locale => {
  setLocale(locale);
  const worker = { worker_name: "semantic", label: "", status: "running", state: "active" };
  const issues = [{ row_key: "semantic", title: "worker_failed" as const, subject: "systemStatus.service.detection" }];
  for (const [state, status, key] of [
    ["warning", "partial", "systemStatus.service.partial"],
    ["warning", "error", "systemStatus.service.processingError"],
    ["warning", "warning", "systemStatus.service.attention"],
    ["blocked", "blocked", "systemStatus.service.blocked"],
    ["stale", "running", "systemStatus.service.stale"],
    ["warning", "failed", "systemStatus.service.failed"],
    ["warning", "stopped", "systemStatus.service.failed"],
  ] as const) {
    const row = { ...worker, state, status };
    expect(statusServices([row], "UTC", issues)[0].state).toBe(t(key));
    expect(statusServices([row], "UTC")[0].state).toBe(t(key));
    expect(t(key)).not.toBe(t("systemStatus.service.running"));
  }
  expect(statusServices([worker], "UTC", [])[0].state).toBe(t("systemStatus.service.running"));
  expect(statusServices([worker], "UTC", issues)[0].state).toBe(t("systemStatus.service.attention"));
  expect(statusServices([{ ...worker, state: "not_registered" }], "UTC", [])[0].state).toBe(t("systemStatus.service.check"));
  const staleError = statusServices([{ ...worker, state: "stale", status: "error" }], "UTC", issues)[0].state;
  expect(staleError).toContain(t("systemStatus.service.stale"));
  expect(staleError).toContain(t("systemStatus.service.processingError"));
});

it.each(["ru", "en"] as const)("retains the detection warning alongside individual rule failures (%s)", async locale => {
  setLocale(locale);
  vi.mocked(api.operationsWorkers).mockResolvedValue({ workers: {
    items: [{ worker_name: "semantic", label: "", state: "warning", status: "partial" }],
    status_problems: [{ row_key: "semantic", title: "worker_failed", subject: "systemStatus.service.detection" }],
    password_detection: { status: "ok", items: [
      { rule_id: "qw.password-spray", state: "stalled", observed_at: "2026-11-22T21:17:38Z" },
    ] },
  } });
  renderPage();
  const service = await screen.findByText(t("systemStatus.service.detection"));
  const row = within(service.closest("tr")!);
  expect(row.getByText(t("systemStatus.service.partial"))).toBeTruthy();
  expect(row.getByText(t("security.problems.presentation.qw.password-spray.title") + " · " + t("systemStatus.passwordDetection.stalled"))).toBeTruthy();
  expect(row.queryByText(t("systemStatus.service.failed"))).toBeNull();
  const details = openRow(service);
  expect(details.getByText(t("systemStatus.service.partial"))).toBeTruthy();
  expect(details.getByText(t("security.problems.presentation.qw.password-spray.title"))).toBeTruthy();
  expect(details.getByText(t("systemStatus.passwordDetection.stalled"), { exact: false })).toBeTruthy();
});

it.each(["en", "ru"] as const)("shows stopped password detectors in the attack detection row (%s)", async (locale) => {
  setLocale(locale);
  const observed = "2026-11-22T21:17:38Z";
  const workers: NonNullable<OperationsOverview["workers"]> = {
    status: "ok",
    items: [{ worker_name: "semantic", label: "semantic", state: "active", status: "running", started_at: observed }],
    password_detection: { status: "ok", items: [
      { rule_id: "qw.password-brute-force", state: "failed", observed_at: observed },
      { rule_id: "qw.password-spray", state: "stalled", observed_at: observed },
    ] },
  };
  vi.mocked(api.operationsWorkers).mockResolvedValue({ workers });
  renderPage();
  const table = within(await screen.findByRole("table", { name: t("systemStatus.services") }));
  const row = within(table.getByText(t("systemStatus.service.detection")).closest("tr")!);
  expect(row.queryByText(t("systemStatus.service.running"))).toBeNull();
  expect(row.getByText(t("security.problems.presentation.qw.password-brute-force.title") + " · " + t("systemStatus.passwordDetection.failed"))).toBeTruthy();
  expect(row.getByText(t("security.problems.presentation.qw.password-spray.title") + " · " + t("systemStatus.passwordDetection.stalled"))).toBeTruthy();
  expect(row.getAllByText(formatDateTime(observed, "UTC", { withYear: false, seconds: true }))).toHaveLength(2);
  expect(screen.getAllByRole("table").filter(table => table.textContent?.includes(t("systemStatus.passwordDetection.stalled")))).toHaveLength(1);

  vi.mocked(api.operationsWorkers).mockResolvedValue({ workers: { ...workers, password_detection: { status: "ok", items: [
    { rule_id: "qw.password-brute-force", state: "behind", observed_at: observed },
    { rule_id: "qw.password-spray", state: "history_pending", observed_at: observed },
  ] } } });
  await clients[clients.length - 1].invalidateQueries({ queryKey: ["operations-workers"] });
  expect(await row.findByText(t("systemStatus.service.running"))).toBeTruthy();
  expect(row.queryByText(new RegExp(t("systemStatus.passwordDetection.failed")))).toBeNull();
});

it("gates operations queries by canViewOperations and surfaces visible action links with unified dates", async () => {
  setLocale("ru");
  access.platform_owner = false;
  access.subject.coarse_role = "viewer";
  access.capabilities = ["access.manage"];
  renderPage();

  const firstRun = within(await screen.findByRole("table", { name: t("systemStatus.firstRun") }));
  expect(firstRun.getByRole("link", { name: t("systemStatus.connect") }).getAttribute("href")).toBe("/app/agents");
  expect(firstRun.getByRole("link", { name: t("systemStatus.configure") }).getAttribute("href")).toBe("/app/notifications");
  expect(firstRun.queryByText(t("systemStatus.unchecked"))).toBeNull();
  expect(firstRun.getAllByText("—").length).toBeGreaterThan(0);

  // Clicking visible action link does not open the drawer.
  const configureLink = firstRun.getByRole("link", { name: t("systemStatus.configure") });
  configureLink.addEventListener("click", (event) => event.preventDefault(), { once: true });
  fireEvent.click(configureLink);
  expect(screen.queryByRole("dialog")).toBeNull();

  // Operations endpoints were not called and no skeleton or failure banner rendered.
  expect(api.operationsWorkers).not.toHaveBeenCalled();
  expect(api.storageOverview).not.toHaveBeenCalled();
  expect(api.securityLogFull).not.toHaveBeenCalled();
  expect(screen.queryByRole("table", { name: t("systemStatus.services") })).toBeNull();
  expect(screen.queryByRole("table", { name: t("operations.page.title") })).toBeNull();
  expect(screen.queryByText(/Не удалось загрузить раздел/)).toBeNull();
});

it("shows unified compact dates and visible actions in first-run, agents and audit-checks tables", async () => {
  setLocale("ru");
  vi.mocked(api.setupStatus).mockResolvedValue(setup([{ ...agent,
    password_domain_required: true,
    windows_audit: {
      policy_revision: 1, reported_at: "2026-11-15T01:19:00Z", management_state: "disabled", command_line_enabled: null,
      families: { domain_controller: { state: "missing", non_security_channels: [], required: [{
        subcategory: "logon", guid: "0cce9215-69ae-11d9-bed3-505054503030", success: true, failure: true,
        actual_success: true, actual_failure: false, detections: [1], domain_changes: false,
      }] } },
    },
  }]));
  renderPage();

  const expectedDate = formatDateTime("2026-11-14T01:16:00Z", "UTC", { withYear: false });
  const firstRun = within(await screen.findByRole("table", { name: t("systemStatus.firstRun") }));
  expect(firstRun.getAllByText(expectedDate).length).toBeGreaterThan(0);
  expect(firstRun.queryByText(formatDateTime("2026-11-14T01:16:00Z", "UTC"))).toBeNull();

  const agentsTable = within(screen.getByRole("table", { name: t("agents.title") }));
  expect(agentsTable.getByRole("link", { name: t("systemStatus.setPasswordDomain") }).getAttribute("href"))
    .toBe(`/app/agents?agent_id=${agent.id}&configure=password-domain`);
  expect(agentsTable.getByText(expectedDate)).toBeTruthy();

  const checksTable = within(screen.getByRole("table", { name: t("systemStatus.auditChecks") }));
  fireEvent.click(checksTable.getByRole("button"));
  expect(screen.getByRole("link", { name: t("systemStatus.auditOpen") }).getAttribute("href"))
    .toBe(`/app/agents?agent_id=${agent.id}&configure=audit`);
  expect(checksTable.getByText(expectedDate)).toBeTruthy();
});

it.each(["en", "ru"] as const)("renders DC detection names without unresolved parameters (%s)", async (locale) => {
  setLocale(locale);
  const rules = [
    "l1-dc-scheduled-task-created", "l1-dc-service-installed", "l1-audit-policy-changed",
    "l1-eventlog-cleared", "l1-privileged-group-member-added",
    ...[
      "dc-adws-client", "dc-dpapi-backup-key", "dc-dsrm-password", "dc-log-cleared", "dc-task-updated",
      "dc-security-log-full", "dc-eventlog-error", "dc-audit-loss", "dc-audit-recovery", "dc-audit-fail-disabled",
      "dc-right-assigned", "dc-right-removed", "dc-forest-entry-added", "dc-forest-entry-removed",
      "dc-forest-entry-changed", "dc-sacl-changed", "dc-user-audit-changed", "dc-time-changed",
      "password-brute-force", "password-spray", "password-success", "disabled-account-logon", "account-decoy",
      "account-watch", "kerberoasting", "asrep-roasting", "logon-fanout", "privileged-group-addition",
      "security-log-cleared", "audit-disabled", "ransom-precursor", "agent-tamper", "agent-silenced",
    ].map(name => "qw." + name),
  ];
  vi.mocked(api.setupStatus).mockResolvedValue(setup([{ ...agent,
    dc_detection_gaps: [
      ...rules.map(rule => ({ rule, missing: [{ event_id: 5156, name: "filtering_platform_connection" }] })),
      { rule: "qw.dcsync", missing: [{ event_id: 4662, name: "directory_changes" }] },
      { rule: "qw.new-account-admin", missing: [{ event_id: 4720, name: "accounts" }] },
    ],
  }]));
  renderPage();
  const table = within(await screen.findByRole("table", { name: t("systemStatus.auditChecks") }));
  fireEvent.click(table.getByText(agent.name));
  const drawer = within(screen.getByRole("list"));
  expect(drawer.getByText(locale === "en" ? /New ADWS clients/ : /Новые клиенты ADWS/)).toBeTruthy();
  expect(drawer.getByText(t("security.problems.presentation.dcsync_title"))).toBeTruthy();
  expect(drawer.getByText(t("security.problems.presentation.new_admin_title"))).toBeTruthy();
  expect(drawer.queryByText(/4662|4720|5156|\{/)).toBeNull();
});

function auditFixture(): typeof agent {
  const required = ["security_state_change", "system_integrity", "process_creation", "process_termination",
    "detailed_directory_service_replication", "other_policy_change"].map(subcategory => ({
    subcategory, state: "managed_by_gpo" as const, success: true, guid: "test",
    failure: ["system_integrity", "detailed_directory_service_replication", "other_policy_change"].includes(subcategory),
    actual_success: false, actual_failure: false,
  }));
  const gap = (rule: string, ...names: string[]) => ({ rule,
    partial: ["dc-printnightmare", "qw.agent-tamper", "qw.agent-silenced"].includes(rule), missing: names.map(name =>
    ({ name, event_id: name.startsWith("process_") ? 4688 : 1, cause: required.some(row => row.subcategory === name) ? "managed_by_gpo" : "missing" })) });
  return { ...agent, windows_audit: { policy_revision: 1, reported_at: "2026-12-22T00:20:00Z", management_state: "blocked",
    command_line_enabled: false, families: { domain_controller: { state: "missing", required, non_security_channels: [] } } },
    dc_detection_gaps: [
      gap("dc-adws-client", "adws_connections"), gap("dc-dpapi-backup-key", "dpapi_backup_key_sacl"),
      gap("dc-printnightmare", "Microsoft-Windows-PrintService/Admin"), gap("dcsync", "replication_rights_sacl"),
      gap("dc-audit-loss", "system_integrity"), gap("dc-audit-recovery", "system_integrity"),
      gap("dc-time-changed", "security_state_change"),
      ...["qw.ransom-precursor", "qw.agent-tamper", "qw.agent-silenced"].map(rule =>
        gap(rule, "process_creation", "process_command_line", "powershell_script_block")),
    ], audit_plan_issues: required.map(row => ({ group: "processes", name: row.subcategory, state: row.state })) };
}

it.each(["en", "ru"] as const)("shows seven stopped detections and both sets of settings below the table (%s)", async locale => {
  setLocale(locale);
  const source = auditFixture();
  const [check] = statusAuditChecks(health([source]), []);
  expect(check.detections).toHaveLength(7);
  expect(new Set(check.detections).size).toBe(7);
  expect(check.detections.join(" ")).not.toMatch(/process_termination|завершения процессов|Process Termination/);
  expect(check.policy).toHaveLength(6);
  expect(check.agent).toHaveLength(6);
  expect(new Set([...check.policy, ...check.agent].map(row => row.name)).size).toBe(12);
  for (const row of source.windows_audit!.families.domain_controller!.required) {
    expect(check.policy.find(item => item.key === row.subcategory)).toMatchObject({ success: row.success, failure: row.failure });
  }
  expect(check.policy.find(row => row.key === "process_termination")?.detections).toEqual([]);
  vi.mocked(api.setupStatus).mockResolvedValue(setup([source]));
  renderPage();
  const table = await screen.findByRole("table", { name: t("systemStatus.auditChecks") });
  expect(within(table).getAllByRole("row")).toHaveLength(2);
  expect(table.textContent).toContain(locale === "ru"
    ? "Не работают 7 обнаружений: 6 настроек аудита не включены в групповой политике, 6 записей аудита не включены в SLI"
    : "7 detections are not running: 6 audit settings are not enabled in Group Policy, 6 audit entries are not enabled in SLI");
  const toggle = within(table).getByRole("button", { name: locale === "ru" ? "Что включить" : "What to enable" });
  fireEvent.click(toggle);
  expect(document.activeElement).toBe(toggle);
  expect(toggle.getAttribute("aria-expanded")).toBe("true");
  const panel = screen.getByRole("complementary", { name: agent.name });
  expect(panel.parentElement?.id).toBe(toggle.getAttribute("aria-controls"));
  expect(panel.closest("section")).toBe(table.closest("section"));
  expect(table.compareDocumentPosition(panel) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy();
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(panel.textContent).toContain(locale === "ru" ? "Система → Аудит изменения состояния безопасности" : "System → Audit Security State Change");
  expect(within(panel).getAllByRole("listitem")).toHaveLength(7);
  for (const id of ["dc-printnightmare", "agent-tamper", "agent-silenced"] as const) {
    const title = t(`security.problems.presentation.t109.${id}.title`);
    const setting = id === "dc-printnightmare" ? "Microsoft-Windows-PrintService/Admin" : "process_command_line";
    const row = within(panel).getByText(check.agent.find(item => item.key === setting)!.name).closest("tr")!;
    expect(row.textContent).toContain(title);
    expect(within(panel).getAllByRole("listitem").some(item => item.textContent?.includes(title))).toBe(false);
  }
  const link = within(panel).getByRole("link", { name: t("systemStatus.audit.enable", { name: agent.name }) });
  expect(new URL((link as HTMLAnchorElement).href).searchParams.get("enable")?.split(",").sort()).toEqual([
    "audit_adws_connections", "audit_dpapi_backup_key_sacl", "audit_event_channels", "audit_powershell_script_block", "audit_process_command_line", "audit_replication_rights_sacl"]);
  fireEvent.click(toggle);
  expect(toggle.getAttribute("aria-expanded")).toBe("false");
  fireEvent.click(within(table).getByText(agent.name));
  expect(toggle.getAttribute("aria-expanded")).toBe("true");
  fireEvent.keyDown(toggle, { key: "Escape" });
  expect(screen.queryByRole("complementary", { name: agent.name })).toBeNull();
});

it.each(["en", "ru"] as const)("shows only settings when every gap is partial (%s)", async locale => {
  setLocale(locale);
  const source = auditFixture();
  source.dc_detection_gaps = source.dc_detection_gaps!.filter(gap => gap.partial);
  vi.mocked(api.setupStatus).mockResolvedValue(setup([source]));
  renderPage();
  const table = within(await screen.findByRole("table", { name: t("systemStatus.auditChecks") }));
  const row = table.getByRole("row", { name: /LAB-DC01/ });
  expect(row.textContent).toContain(locale === "ru"
    ? "6 настроек аудита не включены в групповой политике, 3 записи аудита не включены в SLI"
    : "6 audit settings are not enabled in Group Policy, 3 audit entries are not enabled in SLI");
  expect(row.textContent).not.toMatch(/Не работают|not running/);
  fireEvent.click(table.getByRole("button", { name: t("systemStatus.audit.toggle") }));
  const panel = within(screen.getByRole("complementary", { name: agent.name }));
  expect(panel.queryByRole("list")).toBeNull();
  expect(panel.getByText(t("agents.auditPlan.process_command_line"))).toBeTruthy();
});

it("switches computers and leaves a single policy step unnumbered", async () => {
  const source = auditFixture();
  source.dc_detection_gaps = [];
  vi.mocked(api.setupStatus).mockResolvedValue(setup([source, { ...source, id: "other", host_id: "other", name: "DC2" }]));
  renderPage();
  const table = within(await screen.findByRole("table", { name: t("systemStatus.auditChecks") }));
  expect(table.getAllByRole("row")).toHaveLength(3);
  fireEvent.click(table.getByText(agent.name));
  expect(screen.getByRole("complementary", { name: agent.name })).toBeTruthy();
  fireEvent.click(table.getByText("DC2"));
  expect(screen.queryByRole("complementary", { name: agent.name })).toBeNull();
  const panel = within(screen.getByRole("complementary", { name: "DC2" }));
  expect(panel.getByRole("heading", { name: t("systemStatus.audit.gpo") })).toBeTruthy();
  expect(panel.queryByText(t("systemStatus.audit.sli"))).toBeNull();
  expect(panel.queryByRole("list")).toBeNull();
});

it("shows the settings without an enable action for a read-only viewer", async () => {
  const checks = statusAuditChecks(health([auditFixture()]), []);
  render(<AuditChecks checks={checks} checked="01:16" canManage={false}/>);
  fireEvent.click(await screen.findByRole("button", { name: t("systemStatus.audit.toggle") }));
  const panel = screen.getByRole("complementary", { name: agent.name });
  expect(panel.textContent).toContain(t("agents.auditPlan.adws_connections"));
  expect(panel.querySelector("a[href*='enable=']")).toBeNull();
});

it("omits checks when nothing is missing", async () => {
  vi.mocked(api.setupStatus).mockResolvedValue(setup([agent]));
  renderPage();
  await screen.findByText(agent.name);
  expect(screen.queryByText(t("systemStatus.auditChecks"))).toBeNull();
});

it("shows reported policy names, legacy detections and other causes", async () => {
  const legacy = { guid: "synthetic-private-id", policy_name: "Private domain GPO", subcategory: "logon", state: "managed_by_gpo" as const,
    success: false, failure: true, actual_success: false, actual_failure: false, detections: [1] };
  vi.mocked(api.setupStatus).mockResolvedValue(setup([{ ...agent,
    windows_audit: { policy_revision: 1, reported_at: "2026-11-15T01:19:00Z", management_state: "blocked", command_line_enabled: null,
      families: { domain_controller: { state: "missing", required: [legacy], non_security_channels: [] } } },
    audit_plan_issues: [{ group: "dns", name: "DNS Server", state: "unavailable" }],
  }]));
  renderPage();
  const table = within(await screen.findByRole("table", { name: t("systemStatus.auditChecks") }));
  fireEvent.click(table.getByText(agent.name));
  const panel = screen.getByRole("complementary", { name: agent.name });
  expect(panel.textContent).toContain("Private domain GPO");
  expect(panel.textContent).toContain(t("reports.gpo.audit.failure"));
  expect(panel.textContent).toContain(t("agents.auditPlan.unavailable"));
  expect(panel.textContent).toContain("DNS Server");
  expect(within(panel).getAllByRole("listitem")).toHaveLength(1);
  expect(panel.textContent).not.toContain("synthetic-private-id");
});

it.each(["en", "ru"] as const)("shows current SMTP refusal in service and summary until mail recovers (%s)", async locale => {
  setLocale(locale);
  const data = notifications(true);
  data.can_configure = false;
  const mail = { ...data.channels[0], kind: "smtp" as const, state: "configured", smtp_failure_code: "smtp_auth_failed",
    smtp_failure_at: "2026-11-14T01:00:00Z", last_result_code: "subscription_changed" };
  data.channels = [mail, { ...data.channels[0], last_accepted_at: "2026-11-14T02:30:00Z" }];
  vi.mocked(api.notificationWorkspace).mockResolvedValue(data);
  const view = renderPage();
  const reason = t("reports.v2.notifications.deliveries.columns.result_code.labels.smtp_auth_failed");
  const row = (await screen.findByText(t("systemStatus.service.notifications"))).closest("tr")!;
  await waitFor(() => expect(row.textContent).toContain(reason));
  expect(screen.getByText("0 / 1")).toBeTruthy();
  expect(api.smtpSetupStatus).not.toHaveBeenCalled();
  view.unmount();
  mail.last_accepted_at = "2026-11-14T03:00:00Z";
  renderPage();
  expect(await screen.findByText("1 / 1")).toBeTruthy();
  expect(screen.getByText(t("systemStatus.service.notifications")).closest("tr")!.textContent).toContain(t("systemStatus.service.running"));
});

it.each([
  ["scope_dispose", "async_disposal_required", "systemStatus.weekly.failed"],
  ["schedule", "binding_file_unavailable", "systemStatus.weekly.botFile"],
  ["schedule", "invalid_configuration", "systemStatus.weekly.settings"],
  ["delivery", "telegram_unavailable", "systemStatus.weekly.telegram"],
] as const)("shows an administrator-facing cause for %s/%s", async (step, reason, key) => {
  vi.mocked(api.operationsWorkers).mockResolvedValueOnce({ workers: { ...operations.workers,
    weekly_telegram_failure: { step, reason, occurred_at_utc: "2026-11-14T12:00:00Z" } } });
  renderPage();
  const row = (await screen.findByText(t("systemStatus.weekly"))).closest("tr")!;
  expect(within(row).getByText(t(key))).toBeTruthy();
});

it.each(["en", "ru"] as const)("shows a weekly helper failure as an SLI error (%s)", async locale => {
  setLocale(locale);
  vi.mocked(api.operationsWorkers).mockResolvedValueOnce({ workers: { ...operations.workers,
    weekly_telegram_failure: { step: "delivery", reason: "helper_unavailable", occurred_at_utc: "2026-11-14T12:00:00Z" } } });
  renderPage();
  const row = (await screen.findByText(t("systemStatus.weekly"))).closest("tr")!;
  expect(within(row).getByText(t("systemStatus.weekly.failed"))).toBeTruthy();
  expect(row.textContent).not.toContain(t("systemStatus.weekly.database"));
});

it.each(["en", "ru"] as const)("shows a weekly failure once alongside SMTP until weekly recovery (%s)", async locale => {
  setLocale(locale);
  const data = notifications(true);
  data.channels[0] = { ...data.channels[0], kind: "smtp", state: "configured",
    smtp_failure_code: "smtp_auth_failed", smtp_failure_at: "2026-11-14T01:00:00Z" };
  vi.mocked(api.notificationWorkspace).mockResolvedValue(data);
  const occurred = "2026-11-14T01:15:42Z";
  vi.mocked(api.operationsWorkers).mockResolvedValueOnce({ workers: { ...operations.workers,
    weekly_telegram_failure: { step: "work_check", reason: "connection_failed", occurred_at_utc: occurred } } });
  const view = renderPage();
  const name = t("systemStatus.weekly");
  const row = (await screen.findByText(name)).closest("tr")!;
  expect(row.textContent).toContain(t("systemStatus.weekly.database"));
  expect(row.textContent).toContain(formatDateTime(occurred, "UTC", { seconds: true }));
  expect(screen.getAllByText(name)).toHaveLength(1);
  const smtp = t("reports.v2.notifications.deliveries.columns.result_code.labels.smtp_auth_failed");
  await waitFor(() => expect(screen.getByText(t("systemStatus.service.notifications")).closest("tr")!.textContent).toContain(smtp));
  expect(screen.getByText("0 / 2")).toBeTruthy();
  view.unmount();
  renderPage();
  expect(await screen.findByText("0 / 1")).toBeTruthy();
  expect(screen.queryByText(name)).toBeNull();
});

it("keeps the delivery service unconfirmed when the workspace is inaccessible", async () => {
  vi.mocked(api.notificationWorkspace).mockRejectedValue(new Error("denied"));
  renderPage();
  const row = (await screen.findByText(t("systemStatus.service.notifications"))).closest("tr")!;
  expect(row.textContent).toContain(t("systemStatus.service.check"));
  expect(api.smtpSetupStatus).not.toHaveBeenCalled();
});

it("preserves a worker failure over an SMTP refusal", async () => {
  const data = notifications(true);
  data.channels[0] = { ...data.channels[0], kind: "smtp", state: "configured",
    smtp_failure_code: "smtp_rejected", smtp_failure_at: "2026-11-14T01:00:00Z" };
  vi.mocked(api.notificationWorkspace).mockResolvedValue(data);
  vi.mocked(api.operationsWorkers).mockResolvedValue({ workers: { ...operations.workers,
    items: [{ ...operations.workers.items[0], state: "failed", status: "failed" }] } });
  renderPage();
  const row = (await screen.findByText(t("systemStatus.service.notifications"))).closest("tr")!;
  expect(row.textContent).toContain(t("systemStatus.service.failed"));
});
