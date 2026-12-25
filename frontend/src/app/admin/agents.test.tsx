// @vitest-environment jsdom
import { readFileSync } from "node:fs";
import { resolve } from "node:path";
// @vitest-environment-options {"url":"https://sli.example.test:8443/app/agents"}
import { chooseOption } from "../../../tests/select-option";
import { QueryClient, QueryClientProvider } from "@tanstack/react-query";
import { createMemoryHistory, createRootRoute, createRoute, createRouter, RouterProvider } from "@tanstack/react-router";
import { createContext, useContext } from "react";
import { act, cleanup, fireEvent, render, screen, waitFor, within } from "@testing-library/react";
import userEvent from "@testing-library/user-event";
import { afterEach, beforeEach, expect, it, vi } from "vitest";
import { ApiResponseError, type AgentCollectionHealth, type AgentItem } from "../../api/client";
import { localeRuntime, setLocale, t } from "../../i18n";
import { formatDateTime } from "../../shared/date-time";

const state = vi.hoisted(() => ({ list: vi.fn(), action: vi.fn(), token: vi.fn(), accessRevision: "first", owner: false, capabilities: [] as string[], deploymentDirectory: vi.fn(), deploymentTemplates: vi.fn(), deploymentTokens: vi.fn(), deploymentIssue: vi.fn(), deploymentWaves: vi.fn(),
  configurePackage: vi.fn(), consoleSettings: vi.fn(), consoleTokens: vi.fn(), revokeConsoleToken: vi.fn(), setupStatus: vi.fn(), policyHistory: vi.fn(),
  dcAuditPlan: vi.fn(), dcAuditApply: vi.fn(), workstationAuditPlan: vi.fn(), firewallAuditPlan: vi.fn(), firewallAuditApply: vi.fn(),
  defenderPlan: vi.fn(), defenderApply: vi.fn(), appControlPlan: vi.fn(), appControlApply: vi.fn(),
  workstationSysmonPlan: vi.fn(), workstationSysmonApply: vi.fn(), workstationSigmaPlan: vi.fn(), workstationSigmaApply: vi.fn(),
  npsAuditPlan: vi.fn(), agentDcGaps: vi.fn(), agentDcGapHistory: vi.fn(), agentEventAge: vi.fn(), timeZone: "UTC" }));
const AccessRevision = createContext("first");
vi.mock("../App", () => ({ useEffectiveAccess: () => ({ platform_owner: state.owner, capabilities: state.capabilities, subject: { type: "session", id: 1, username: "fixture-owner" }, evaluated_at_utc: useContext(AccessRevision) }), useTimeZone: () => ({ timeZone: state.timeZone }) }));
vi.mock("../../api/client", async (original) => ({ ...await original<typeof import("../../api/client")>(), api: {
  agentDeploymentDirectory: (body: { domain_id?: number }) => state.deploymentDirectory(body),
  agentTemplates: () => state.deploymentTemplates(), agentGroupTokens: () => state.deploymentTokens(),
  createAgentGroupToken: (body: unknown) => state.deploymentIssue(body), agentUpdateWaves: () => state.deploymentWaves(),
  agents: (id?: string, after?: string) => state.list(id, after), agentAction: (kind: string, body: unknown) => state.action(kind, body), createAgentToken: (body: unknown) => state.token(body),
  agentPolicyHistory: (id: string, before: string) => state.policyHistory(id, before),
  previewAgentAuditPlan: (body: unknown) => state.dcAuditPlan(body),
  applyAgentAuditPlan: (body: unknown) => state.dcAuditApply(body),
  previewFirewallAuditPlan: (body: unknown) => state.firewallAuditPlan(body),
  applyFirewallAuditPlan: (body: unknown) => state.firewallAuditApply(body),
  previewWorkstationAuditPlan: (body: unknown) => state.workstationAuditPlan(body), npsAuditPlan: (body: unknown) => state.npsAuditPlan(body),
  previewDefender: (body: unknown) => state.defenderPlan(body), applyDefender: (body: unknown) => state.defenderApply(body),
  previewAppControl: (body: unknown) => state.appControlPlan(body), applyAppControl: (body: unknown) => state.appControlApply(body),
  previewWorkstationSysmon: (body: unknown) => state.workstationSysmonPlan(body), applyWorkstationSysmon: (body: unknown) => state.workstationSysmonApply(body),
  previewWorkstationSigma: (body: unknown) => state.workstationSigmaPlan(body), applyWorkstationSigma: (body: unknown) => state.workstationSigmaApply(body),
  setupStatus: () => state.setupStatus(),
  agentEventAge: (id?: string) => state.agentEventAge(id),
  agentDcGaps: state.agentDcGaps,
  agentDcGapHistory: state.agentDcGapHistory,
  agentInstallPackage: () => state.consoleSettings(),
  configureAgentInstallPackage: (settings: unknown) => state.configurePackage(settings), agentConsoleTokens: () => state.consoleTokens(),
  revokeAgentInstallPackage: (id: string) => state.revokeConsoleToken(id),
  revokeAgentConsoleToken: (id: string) => state.revokeConsoleToken(id),
} }));
import { AgentsPage } from "./agents";

const agent: AgentItem = {
  id: "00000000-0000-4000-8000-000000000001", host_id: "00000000-0000-4000-8000-000000000002",
  host_name: "fixture-host", status: "active", last_seen: null, policy_revision: 2, applied_policy_revision: 1,
  assigned_modules: [{ module_id: "sli.workstations", enabled: true, config: { policy_revision: "2" } }],
  certificates: [{ serial: "a1", not_after: "2030-01-01T00:00:00Z", revoked_at: null }], rights_probe: {},
};
const packageInfo = {
  server_url: "https://agents.example.test:8443/",
  package_url: "/api/v1/admin/agent-install-package/download?revision=fixture",
  sha256: "a".repeat(64),
};
function mount() {
  const client = new QueryClient({ defaultOptions: { queries: { retry: false }, mutations: { retry: false } } });
  const root = createRootRoute();
  const list = createRoute({ getParentRoute: () => root, path: "/agents", component: AgentsPage });
  const card = createRoute({ getParentRoute: () => list, path: "$agentId" });
  const router = createRouter({ routeTree: root.addChildren([list.addChildren([card])]), basepath: "/app",
    history: createMemoryHistory({ initialEntries: [window.location.pathname + window.location.search + window.location.hash] }) });
  const ui = () => <AccessRevision.Provider value={state.accessRevision}>
    <QueryClientProvider client={client}><RouterProvider router={router}/></QueryClientProvider>
  </AccessRevision.Provider>;
  const view = render(ui());
  return { client, router, ...view, refresh: () => view.rerender(ui()) };
}
beforeEach(() => {
  vi.clearAllMocks();
  vi.spyOn(localeRuntime, "reload").mockImplementation(() => undefined);
  vi.spyOn(window, "scrollTo").mockImplementation(() => {});
  state.owner = true; state.capabilities = []; state.accessRevision = "first"; state.timeZone = "UTC";
  setLocale("ru"); window.history.replaceState(null, "", "/app/agents");
  state.list.mockResolvedValue({ items: [agent] }); state.action.mockResolvedValue({});
  state.setupStatus.mockResolvedValue({});
  state.agentEventAge.mockResolvedValue({ state: "ok", items: [] });
  state.agentDcGapHistory.mockResolvedValue({
    days: 7, from_utc: "2026-12-07T10:00:00Z", to_utc: "2026-12-14T10:00:00Z",
    supported: true, has_more: false, next_cursor: null, items: [],
  });
  state.workstationAuditPlan.mockResolvedValue({ blocking_reason: "agent_check_pending", groups: [], active_groups: [] });
  state.firewallAuditPlan.mockImplementation(async ({ agent_id, expected_revision }) => ({
    agent_id, expected_revision, blocking_reason: "agent_upgrade", current_groups: [], active_settings: [], checks: [],
  }));
  state.defenderPlan.mockResolvedValue({ state: "hidden" });
  state.appControlPlan.mockResolvedValue({ state: "hidden" });
  state.workstationSysmonPlan.mockResolvedValue({ state: "hidden" });
  state.workstationSigmaPlan.mockResolvedValue({ state: "hidden" });
  state.npsAuditPlan.mockResolvedValue({ availability: "hidden", can_enable: false, can_restore: false });
  state.deploymentDirectory.mockResolvedValue({ domains: [] }); state.deploymentTemplates.mockResolvedValue({ items: [] });
  state.deploymentTokens.mockResolvedValue({ items: [] }); state.deploymentWaves.mockResolvedValue({ items: [] });
  state.consoleTokens.mockResolvedValue({ items: [] });
  state.consoleSettings.mockResolvedValue(packageInfo);
  state.configurePackage.mockImplementation(async (settings) => ({ ...packageInfo, ...settings }));
});
afterEach(() => { cleanup(); vi.unstubAllGlobals(); vi.useRealTimers(); setLocale("ru"); vi.restoreAllMocks(); });
async function openCard(name = agent.host_name!) {
  fireEvent.click((await screen.findByText(name)).closest("tr")!);
  return screen.findByRole("dialog", { name });
}


const emptyGapPage = (days: 7 | 30 = 7) => ({
  days,
  from_utc: days === 7 ? "2026-12-07T10:00:00Z" : "2026-11-14T10:00:00Z",
  to_utc: "2026-12-14T10:00:00Z",
  supported: true,
  has_more: false,
  next_cursor: null,
  items: [],
});
const gapAgent: AgentItem = {
  ...agent,
  host_name: "dc1.example.test",
  machine_role: "domain_controller",
  windows_product_type: "LanmanNT",
  agent_version: "26.0.859",
  last_seen: "2026-12-26T05:46:00Z",
  checked_at_utc: "2026-12-26T05:46:30Z",
  last_packet_at: "2026-12-26T05:45:00Z",
  applied_policy_revision: agent.policy_revision,
  assigned_modules: [{ module_id: "sli.windows.ad-dc", enabled: true, config: {} }],
};

it.each(["ru", "en"] as const)("renders DC status facts in order and loads 7d and 30d collection gaps without details (%s)", async (locale) => {
  setLocale(locale);
  state.owner = false;
  state.capabilities = ["access.manage"];
  const dcWithDetails: AgentItem = {
    ...gapAgent,
    update: { status: "updating", version: "26.0.900", reason: null },
    rights_probe: { pending: { request_id: "00000000-0000-4000-8000-000000000301", requested_at: "2026-12-26T05:40:00Z" } },
    assigned_modules: [
      { module_id: "sli.windows.ad-dc", enabled: true, config: {} },
      { module_id: "sli.ad-snapshot", enabled: true, config: {}, error_code: "agent_module_unsupported" },
    ],
  };
  state.list.mockResolvedValue({ items: [dcWithDetails] });
  const native = "2026-12-14T02:34:40Z";
  state.agentEventAge.mockResolvedValue({
    state: "ok", checked_at_utc: "2026-12-14T05:17:00Z", items: [{
      agent_id: dcWithDetails.id, policy_revision: dcWithDetails.policy_revision,
      state: "delayed", pending_limit_reached: false, newer_pending_packets: 1,
      last_received_at_utc: "2026-12-14T05:16:00Z", last_event_at_utc: native,
    }],
  });
  state.agentDcGapHistory.mockImplementation(async (_id: string, days: 7 | 30) => days === 7 ? emptyGapPage(7) : {
    ...emptyGapPage(30),
    items: [
      {
        packet_id: "00000000-0000-4000-8000-000000000101",
        observed_at_utc: "2026-12-06T03:15:20Z",
        received_at_utc: "2026-12-06T03:20:00Z",
        channel: "Microsoft-Windows-PowerShell/Operational",
        read_error: false, channel_reset: false, bookmark_recovered: true, transport_gap: false, oversized_records: 0,
      },
      {
        packet_id: "00000000-0000-4000-8000-000000000102",
        observed_at_utc: null,
        received_at_utc: "2026-12-05T11:05:10Z",
        channel: "Microsoft-Windows-PowerShell/Operational",
        read_error: true, channel_reset: false, bookmark_recovered: false, transport_gap: true, oversized_records: 2,
      },
      {
        packet_id: "00000000-0000-4000-8000-000000000103",
        observed_at_utc: null,
        received_at_utc: "2026-12-04T09:00:00Z",
        channel: null,
        read_error: false, channel_reset: false, bookmark_recovered: false, transport_gap: false, oversized_records: 0,
      },
    ],
  });
  mount();
  const dialog = await openCard("dc1.example.test");
  const drawer = within(dialog);

  // DC card facts in exact order, without separate lastData/lastPacket/old eventAge diagnostics.
  const terms = [...dialog.querySelectorAll("dt")].map((node) => node.textContent);
  expect(terms.slice(0, 6)).toEqual([
    t("agents.connection"),
    t("agents.version"),
    t("agents.lastSecurityEvent"),
    t("agents.updateState"),
    t("agents.moduleAdSnapshot"),
    t("agents.computerRole"),
  ]);
  expect(drawer.queryByText(t("agents.lastData"))).toBeNull();
  expect(drawer.queryByText(t("systemStatus.lastData"))).toBeNull();
  expect(drawer.queryByText(t("systemStatus.eventAge.delayedDetail"))).toBeNull();
  expect(drawer.queryByText(t("systemStatus.eventAge.native"))).toBeNull();

  // Combined connection + time and minute-precision last Security event.
  const connectionValue = drawer.getByText(t("agents.connection")).nextElementSibling?.textContent;
  expect(connectionValue).toBe(`${t("agents.online")} · ${formatDateTime(dcWithDetails.last_seen, "UTC", { withYear: false })}`);
  expect(drawer.getByText(t("agents.version")).nextElementSibling?.textContent).toBe("26.0.859");
  await waitFor(() => expect(drawer.getByText(t("agents.lastSecurityEvent")).nextElementSibling?.textContent)
    .toBe(formatDateTime(native, "UTC", { withYear: false })));
  expect(drawer.getByText(t("agents.probe")).nextElementSibling?.textContent).toBe(t("agents.probePending"));
  expect(drawer.getByRole("button", { name: t("agents.technicalDetails") })).toBeTruthy();

  // Gap history loads immediately without <details>, 7d selected first, empty row shown.
  expect(dialog.querySelectorAll("details")).toHaveLength(0);
  const btn7 = drawer.getByRole("button", { name: t("agents.dcGaps.period.7d") });
  const btn30 = drawer.getByRole("button", { name: t("agents.dcGaps.period.30d") });
  expect(btn7.getAttribute("aria-pressed")).toBe("true");
  expect(btn30.getAttribute("aria-pressed")).toBe("false");
  expect(await drawer.findByText(t("agents.dcGaps.empty"))).toBeTruthy();
  expect(state.agentDcGapHistory).toHaveBeenCalledWith(dcWithDetails.id, 7, { to: null, cursor: null }, expect.any(AbortSignal));

  // Switch to 30 days: shows 8-day-old gaps, two separate rows for same channel, combined flags on one row, Events always "—".
  fireEvent.click(btn30);
  expect(btn30.getAttribute("aria-pressed")).toBe("true");
  const gapsTable = await drawer.findByRole("table", { name: t("agents.dcGaps.title") });
  expect(within(gapsTable).getAllByRole("columnheader").map((header) => header.textContent)).toEqual([
    t("agents.dcGaps.col.time"),
    t("agents.dcGaps.col.channel"),
    t("agents.dcGaps.col.events"),
    t("agents.dcGaps.col.reason"),
  ]);
  await waitFor(() => expect(within(gapsTable).getAllByRole("row")).toHaveLength(4));
  const bodyRows = within(gapsTable).getAllByRole("row").slice(1);
  // Row 1 uses observed_at_utc over received_at_utc.
  expect(within(bodyRows[0]).getAllByRole("cell").map((cell) => cell.textContent)).toEqual([
    formatDateTime("2026-12-06T03:15:20Z", "UTC", { withYear: false }),
    "Microsoft-Windows-PowerShell/Operational",
    "—",
    t("agents.dcGaps.reason.recovered"),
  ]);
  // Row 2 falls back to received_at_utc and keeps multiple flags in one row with Events "—".
  expect(within(bodyRows[1]).getAllByRole("cell").map((cell) => cell.textContent)).toEqual([
    formatDateTime("2026-12-05T11:05:10Z", "UTC", { withYear: false }),
    "Microsoft-Windows-PowerShell/Operational",
    "—",
    [t("agents.dcGaps.reason.oversized"), t("agents.dcGaps.reason.readError"), t("agents.dcGaps.reason.transport")].join(", "),
  ]);
  // Row 3 has no validated flags and unknown channel → "—".
  expect(within(bodyRows[2]).getAllByRole("cell").map((cell) => cell.textContent)).toEqual([
    formatDateTime("2026-12-04T09:00:00Z", "UTC", { withYear: false }),
    "—",
    "—",
    "—",
  ]);
});

it("formats last Security event in the selected timezone across midnight and shows dash for invalid or unassessed samples", async () => {
  state.timeZone = "Asia/Tokyo";
  state.list.mockResolvedValue({ items: [gapAgent] });
  const crossing = "2026-12-14T20:34:40Z";
  state.agentEventAge.mockResolvedValueOnce({
    state: "ok", checked_at_utc: "2026-12-14T20:40:00Z", items: [{
      agent_id: gapAgent.id, policy_revision: gapAgent.policy_revision,
      state: "observed", pending_limit_reached: false, newer_pending_packets: 0,
      last_received_at_utc: "2026-12-14T20:36:00Z", last_event_at_utc: crossing,
    }],
  });
  mount();
  const drawer = within(await openCard("dc1.example.test"));
  await waitFor(() => expect(drawer.getByText(t("agents.lastSecurityEvent")).nextElementSibling?.textContent)
    .toBe(formatDateTime(crossing, "Asia/Tokyo", { withYear: false })));
  expect(drawer.getByText(t("agents.lastSecurityEvent")).nextElementSibling?.textContent).toContain("15.12");

  // Pending overflow, old policy revision, foreign agent, invalid timestamp, and unavailable state all produce "—".
  const invalidCases = [
    { state: "ok", checked_at_utc: "2026-12-14T05:17:00Z", items: [{
      agent_id: gapAgent.id, policy_revision: gapAgent.policy_revision,
      state: "not_assessed", pending_limit_reached: true, newer_pending_packets: 9,
      last_received_at_utc: "2026-12-14T05:16:00Z", last_event_at_utc: "2026-12-14T02:34:40Z",
    }] },
    { state: "ok", checked_at_utc: "2026-12-14T05:17:00Z", items: [{
      agent_id: gapAgent.id, policy_revision: 1,
      state: "delayed", pending_limit_reached: false, newer_pending_packets: 0,
      last_received_at_utc: "2026-12-14T05:16:00Z", last_event_at_utc: "2026-12-14T02:34:40Z",
    }] },
    { state: "ok", checked_at_utc: "2026-12-14T05:17:00Z", items: [{
      agent_id: "00000000-0000-4000-8000-000000000099", policy_revision: gapAgent.policy_revision,
      state: "observed", pending_limit_reached: false, newer_pending_packets: 0,
      last_received_at_utc: "2026-12-14T05:16:00Z", last_event_at_utc: "2026-12-14T02:34:40Z",
    }] },
    { state: "ok", checked_at_utc: "2026-12-14T05:17:00Z", items: [{
      agent_id: gapAgent.id, policy_revision: gapAgent.policy_revision,
      state: "observed", pending_limit_reached: false, newer_pending_packets: 0,
      last_received_at_utc: "2026-12-14T05:16:00Z", last_event_at_utc: "not-a-timestamp",
    }] },
    { state: "unavailable", items: [] },
  ];
  for (const response of invalidCases) {
    cleanup();
    state.timeZone = "UTC";
    state.agentEventAge.mockResolvedValueOnce(response);
    mount();
    const card = within(await openCard("dc1.example.test"));
    await waitFor(() => expect(state.agentEventAge).toHaveBeenCalled());
    expect(card.getByText(t("agents.lastSecurityEvent")).nextElementSibling?.textContent).toBe("—");
  }
});

it("retries gap history, appends older gaps, and cancels on period, agent, and access changes", async () => {
  const dc2: AgentItem = {
    ...gapAgent,
    id: "00000000-0000-4000-8000-000000000009",
    host_id: "00000000-0000-4000-8000-000000000010",
    host_name: "dc2.example.test",
  };
  state.list.mockResolvedValue({ items: [gapAgent, dc2] });
  // Retry returns the first gaps. Loading more keeps the existing rows.
  state.agentDcGapHistory.mockReset()
    .mockRejectedValueOnce(new Error("network"))
    .mockResolvedValueOnce({
      ...emptyGapPage(7),
      has_more: true,
      next_cursor: "2026-12-14T09:00:00Z|00000000-0000-4000-8000-000000000201",
      items: [{
        packet_id: "00000000-0000-4000-8000-000000000201",
        observed_at_utc: "2026-12-14T08:59:00Z",
        received_at_utc: "2026-12-14T09:00:00Z",
        channel: "System",
        read_error: true, channel_reset: false, bookmark_recovered: false, transport_gap: false, oversized_records: 0,
      }],
    })
    .mockResolvedValueOnce({
      ...emptyGapPage(7),
      has_more: false,
      next_cursor: null,
      items: [{
        packet_id: "00000000-0000-4000-8000-000000000202",
        observed_at_utc: "2026-12-13T08:00:00Z",
        received_at_utc: "2026-12-13T08:01:00Z",
        channel: "Security",
        read_error: false, channel_reset: true, bookmark_recovered: false, transport_gap: false, oversized_records: 0,
      }],
    })
    // 2) Switching to 30d starts pending request; switching back to 7d aborts it.
    .mockImplementationOnce(() => new Promise(() => {}))
    .mockResolvedValueOnce(emptyGapPage(7));

  const view = mount();
  const drawer = within(await openCard("dc1.example.test"));
  expect(await drawer.findByText(t("agents.dcGaps.loadError"))).toBeTruthy();
  fireEvent.click(drawer.getByRole("button", { name: t("state.retry") }));
  expect(await drawer.findByText(t("agents.dcGaps.reason.readError"))).toBeTruthy();
  expect(drawer.queryByText(t("agents.dcGaps.empty"))).toBeNull();
  fireEvent.click(drawer.getByRole("button", { name: t("table.loadMore") }));
  expect(await drawer.findByText(t("agents.dcGaps.reason.reset"))).toBeTruthy();
  expect(drawer.getByText(t("agents.dcGaps.reason.readError"))).toBeTruthy();
  expect(drawer.queryByRole("button", { name: t("table.loadMore") })).toBeNull();
  expect(state.agentDcGapHistory).toHaveBeenNthCalledWith(
    3,
    gapAgent.id,
    7,
    { to: "2026-12-14T10:00:00Z", cursor: "2026-12-14T09:00:00Z|00000000-0000-4000-8000-000000000201" },
    expect.any(AbortSignal),
  );

  // Period switch aborts pending 30d request.
  fireEvent.click(drawer.getByRole("button", { name: t("agents.dcGaps.period.30d") }));
  await waitFor(() => expect(state.agentDcGapHistory).toHaveBeenCalledTimes(4));
  const periodSignal = state.agentDcGapHistory.mock.calls[3][3] as AbortSignal;
  fireEvent.click(drawer.getByRole("button", { name: t("agents.dcGaps.period.7d") }));
  await waitFor(() => expect(periodSignal.aborted).toBe(true));

  // Agent switch: slow response from dc1 must never appear on dc2, and access revocation aborts dc2 request.
  let resolveDc1!: (value: unknown) => void;
  state.agentDcGapHistory
    .mockImplementationOnce(() => new Promise((resolve) => { resolveDc1 = resolve; }))
    .mockImplementationOnce(() => new Promise(() => {}));
  fireEvent.click(drawer.getByRole("button", { name: t("agents.dcGaps.period.30d") }));
  await waitFor(() => expect(state.agentDcGapHistory).toHaveBeenCalledTimes(6));
  const dc1Signal = state.agentDcGapHistory.mock.calls[5][3] as AbortSignal;
  // Switch to dc2.
  fireEvent.click((await screen.findByText("dc2.example.test")).closest("tr")!);
  const drawer2 = within(await screen.findByRole("dialog", { name: "dc2.example.test" }));
  await waitFor(() => expect(dc1Signal.aborted).toBe(true));
  await waitFor(() => expect(state.agentDcGapHistory).toHaveBeenCalledTimes(7));
  // Even if dc1's promise settles late, its item is never shown in dc2's card.
  await act(async () => {
    resolveDc1({
      ...emptyGapPage(30),
      items: [{
        packet_id: "00000000-0000-4000-8000-000000000299",
        observed_at_utc: "2026-12-10T01:00:00Z",
        received_at_utc: "2026-12-10T01:01:00Z",
        channel: "DNS Server",
        read_error: true, channel_reset: false, bookmark_recovered: false, transport_gap: false, oversized_records: 0,
      }],
    });
  });
  expect(drawer2.queryByText("DNS Server")).toBeNull();
  const dc2Signal = state.agentDcGapHistory.mock.calls[6][3] as AbortSignal;
  state.owner = false;
  state.accessRevision = "revoked";
  view.refresh();
  await waitFor(() => expect(dc2Signal.aborted).toBe(true));
  expect(screen.queryByText(t("agents.dcGaps.title"))).toBeNull();
});

it("omits DC history for a workstation", async () => {
  mount();
  const drawer = within(await openCard());
  expect(drawer.queryByText(t("agents.dcGaps.title"))).toBeNull();
  expect(state.agentDcGapHistory).not.toHaveBeenCalled();
});

it("skips an explicitly disabled Security channel", async () => {
  state.list.mockResolvedValue({ items: [{ ...agent, applied_policy_revision: agent.policy_revision,
    assigned_modules: [{ module_id: "sli.windows.ad-dc", enabled: true, config: { channels: { Security: false } } }] }] });
  mount();
  const drawer = within(await openCard());
  expect(state.agentEventAge).not.toHaveBeenCalled();
  expect(drawer.getByText(t("agents.lastSecurityEvent")).nextElementSibling?.textContent).toBe("—");
});

it.each([
  ["domain_controller", "LanmanNT", true, true, true],
  ["domain_controller", "LanmanNT", false, true, false],
  ["domain_controller", "LanmanNT", true, false, false],
  ["domain_controller", "ServerNT", true, true, false],
  ["file_server", "ServerNT", false, true, true],
  ["workstation", "WinNT", false, true, false],
] as const)("CA source on %s/%s with DC module %s and Security access %s", async (role, product, dc, security, visible) => {
  state.owner = false;
  state.capabilities = ["access.manage", "events.view", "field.technical", ...(security ? ["field.security"] : [])];
  state.list.mockResolvedValue({ items: [{ ...agent, machine_role: role, windows_product_type: product,
    assigned_modules: dc ? [{ module_id: "sli.windows.ad-dc", enabled: true, config: {} }] : [] }] });
  window.history.replaceState(null, "", `/app/agents?agent_id=${agent.id}&configure=audit`);
  mount();
  const drawer = within(await screen.findByRole("dialog", { name: agent.host_name! }));
  expect(drawer.getByRole("tab", { name: t("agents.windowsAudit"), selected: true })).toBeTruthy();
  expect(Boolean(drawer.queryByText(t("agents.ca.title")))).toBe(visible);
});

it("opens an authorized agent directly on Windows audit and supplies its server channel options", async () => {
  state.owner = false; state.capabilities = ["access.manage"];
  const dc = { ...agent, machine_role: "domain_controller", audit_plan_ready: true,
    windows_audit: { policy_revision: 2, reported_at: "2026-12-20T10:00:00Z", management_state: "disabled",
      command_line_enabled: null, families: {}, dc_audit_support: "v1" },
    assigned_modules: [{ module_id: "sli.windows.ad-dc", enabled: true, config: {} }] };
  state.list.mockResolvedValue({ items: [dc], audit_plan_options: [{ group: "dns", managed_event_channels: ["DNS Server"] }] });
  state.dcAuditPlan.mockResolvedValue({ requires_agent_update: false, can_apply: true, awaiting_current_report: false,
    plan_sha256: "a".repeat(64), collection: { allow_event_ids_before: [], allow_event_ids_after: [4016, 5504], channels: [] },
    windows: { requested: true } });
  state.dcAuditApply.mockResolvedValue({ policy_revision: 3 });
  window.history.replaceState(null, "", `/app/agents?agent_id=${agent.id}&configure=audit`);
  mount();
  const drawer = within(await screen.findByRole("dialog", { name: agent.host_name! }));
  expect(drawer.getByRole("tab", { name: t("agents.windowsAudit"), selected: true })).toBeTruthy();
  await waitFor(() => expect(state.firewallAuditPlan).toHaveBeenCalledWith({ agent_id: agent.id, expected_revision: 2, action: "inspect", groups: [] }));
  expect(drawer.queryByRole("heading", { name: t("agents.firewallAudit.title") })).toBeNull();
  expect(state.dcAuditPlan).not.toHaveBeenCalled();
  await userEvent.click(drawer.getByRole("switch", { name: t("agents.auditTable.row.dns.title") }));
  await waitFor(() => expect(state.dcAuditPlan).toHaveBeenCalledWith({
    agent_id: agent.id, expected_revision: 2, groups: ["dns"], windows: { audit_event_channels: true },
  }));
});

it("hides the firewall audit block on a DC without active firewall settings and shows it when restore_required is set", async () => {
  const dc = { ...agent, machine_role: "domain_controller", audit_plan_ready: true,
    windows_audit: { policy_revision: 2, reported_at: "2026-12-20T10:00:00Z", management_state: "disabled",
      command_line_enabled: null, families: {}, dc_audit_support: "v1" },
    assigned_modules: [{ module_id: "sli.windows.ad-dc", enabled: true, config: {} }] };
  state.list.mockResolvedValue({ items: [dc], audit_plan_options: [{ group: "dns", managed_event_channels: ["DNS Server"] }] });
  let resolveInspect!: (value: unknown) => void;
  state.firewallAuditPlan.mockImplementationOnce(() => new Promise(resolve => { resolveInspect = resolve; }));
  window.history.replaceState(null, "", `/app/agents?agent_id=${agent.id}&configure=audit`);
  mount();
  const drawer = within(await screen.findByRole("dialog", { name: agent.host_name! }));
  await waitFor(() => expect(state.firewallAuditPlan).toHaveBeenCalledTimes(1));
  expect(drawer.queryByRole("heading", { name: t("agents.firewallAudit.title") })).toBeNull();
  await act(async () => {
    resolveInspect({
      agent_id: agent.id, expected_revision: 2, blocking_reason: null, workstation: false,
      current_groups: [], active_settings: [], checks: [], restore_required: false, older_collection_suspended: false,
    });
  });
  expect(drawer.queryByRole("heading", { name: t("agents.firewallAudit.title") })).toBeNull();

  cleanup();
  state.firewallAuditPlan.mockResolvedValueOnce({
    agent_id: agent.id, expected_revision: 2, blocking_reason: null, workstation: false,
    current_groups: [], active_settings: [], checks: [], restore_required: true, older_collection_suspended: false,
  });
  mount();
  const drawerRestore = within(await screen.findByRole("dialog", { name: agent.host_name! }));
  expect(await drawerRestore.findByRole("heading", { name: t("agents.firewallAudit.title") })).toBeTruthy();
});

it.each(["ru", "en"] as const)("repairs the legacy controller role only by a deliberate action in Windows audit (%s)", async (locale) => {
  state.owner = false; state.capabilities = ["access.manage"];
  setLocale(locale);
  const dc = { ...agent, machine_role: null, windows_product_type: "LanmanNT", server_id: 23,
    dc_role_confirmation: "available", audit_plan_ready: true, windows_audit: { dc_audit_support: "v1" },
    assigned_modules: [{ module_id: "sli.windows.ad-dc", enabled: true, config: {} }] };
  state.list.mockResolvedValue({ items: [dc], audit_plan_options: [{ group: "smb_server_audit", managed_event_channels: [] }] });
  window.history.replaceState(null, "", `/app/agents?agent_id=${agent.id}&configure=audit`);
  mount();
  const drawer = within(await screen.findByRole("dialog", { name: agent.host_name! }));
  expect(drawer.getByRole("switch", { name: t("agents.auditTable.row.shares_smb.title") })).toHaveProperty("disabled", true);
  expect(state.action).not.toHaveBeenCalled();
  expect(state.firewallAuditPlan).not.toHaveBeenCalled();
  state.list.mockResolvedValue({ items: [{ ...dc, machine_role: "domain_controller", dc_role_confirmation: "pending",
    policy_audit: [{ id: 1, actor: "session:1", action: "module_assign", occurred_at: "2026-12-14T11:00:00Z",
      details: { kind: "dc_role_confirmation", machine_role: "domain_controller", revision: 2 } }] }] });
  await userEvent.click(drawer.getByRole("button", { name: t("agents.auditPlan.confirmRole") }));
  expect(state.action).toHaveBeenCalledExactlyOnceWith("role", {
    agent_id: agent.id, expected_revision: 2, expected_server_id: 23, confirm_dc_role: true,
  });
  await waitFor(() => expect(drawer.queryByRole("button", { name: t("agents.auditPlan.confirmRole") })).toBeNull());
  expect(state.dcAuditPlan).not.toHaveBeenCalled();
  await userEvent.click(drawer.getByRole("tab", { name: t("agents.audit") }));
  expect(drawer.getByText(t("agents.auditPlan.roleHistory"), { exact: false })).toBeTruthy();
});

it("previews certificate mapping for a DC without requesting Windows changes", async () => {
  const dc = { ...agent, machine_role: "domain_controller", audit_plan_ready: true, windows_audit: { dc_audit_support: "v1" },
    assigned_modules: [{ module_id: "sli.windows.ad-dc", enabled: true, config: {} }] };
  state.list.mockResolvedValue({ items: [dc], audit_plan_options: [{ group: "kerberos_certificates", managed_event_channels: [] }] });
  state.dcAuditPlan.mockResolvedValue({ requires_agent_update: true, can_apply: false, awaiting_current_report: false,
    plan_sha256: "a".repeat(64), collection: { allow_event_ids_before: [104], allow_event_ids_after: [39, 40, 41, 104],
      channels: [{ name: "System", before: true, after: true, event_ids_before: [104], event_ids_after: [39, 40, 41, 104] }] },
    windows: { requested: false } });
  window.history.replaceState(null, "", `/app/agents?agent_id=${agent.id}&configure=audit`);
  mount();
  const drawer = within(await screen.findByRole("dialog", { name: agent.host_name! }));
  await userEvent.click(drawer.getByRole("switch", { name: t("agents.auditTable.row.kerberos_certs.title") }));
  await waitFor(() => expect(state.dcAuditPlan).toHaveBeenCalledWith({
    agent_id: agent.id, expected_revision: 2, groups: ["kerberos_certificates"], windows: null,
  }));
  expect(state.dcAuditApply).not.toHaveBeenCalled();
  expect(await drawer.findByText(t("agents.auditTable.enableFailed"))).toBeTruthy();
  expect(drawer.getByText(t("agents.auditPlan.upgrade"))).toBeTruthy();
  expect(drawer.getAllByRole("button", { name: t("agents.auditTable.retry") }).length).toBeGreaterThanOrEqual(1);
});

it("does not load the agent inventory or audit detail for a role without access.manage", async () => {
  state.owner = false; state.capabilities = ["operations.view"];
  window.history.replaceState(null, "", `/app/agents?agent_id=${agent.id}&configure=audit`);
  mount();
  await screen.findByRole("heading", { name: t("agents.title") });
  expect(screen.queryByRole("dialog")).toBeNull();
  expect(screen.queryByRole("tab", { name: t("agents.windowsAudit") })).toBeNull();
  expect(state.firewallAuditPlan).not.toHaveBeenCalled();
  expect(state.list).not.toHaveBeenCalled();
});

it("keeps an explicitly assigned workstation from opening a stale DC plan", async () => {
  const workstation = { ...agent, machine_role: "workstation", assigned_modules: [...agent.assigned_modules,
    { module_id: "sli.windows.ad-dc", enabled: true, config: {} }] };
  state.list.mockResolvedValue({ items: [workstation] });
  window.history.replaceState(null, "", `/app/agents?agent_id=${agent.id}&configure=audit`);
  mount();
  const drawer = within(await screen.findByRole("dialog", { name: agent.host_name! }));
  expect(drawer.getByRole("region", { name: t("agents.windowsAudit") })).toBeTruthy();
  await waitFor(() => expect(state.workstationAuditPlan).toHaveBeenCalled());
  expect(state.dcAuditPlan).not.toHaveBeenCalled();
  expect(drawer.queryByRole("button", { name: t("agents.auditPlan.preview") })).toBeNull();
  expect(drawer.queryByText(t("agents.auditWhat"))).toBeNull();
  expect(drawer.queryByRole("heading", { name: t("agents.firewallAudit.title") })).toBeNull();
  expect(drawer.getByRole("region", { name: t("agents.windowsAudit") }).querySelectorAll("details")).toHaveLength(0);
});

it.each(["workstation", "nps"] as const)("routes the %s action to its audit profile without changing legacy policy", async (role) => {
  const workstation = role === "workstation";
  const selected = workstation ? { ...agent, machine_role: "workstation", rights_probe: { workstation_audit_client_v1: true } }
    : { ...agent, machine_role: "file_server", assigned_modules: [{ module_id: "sli.vpn-nps", enabled: false, config: {} }] };
  state.list.mockResolvedValue({ items: [selected] });
  const user = userEvent.setup();
  mount();
  const drawer = within(await openCard());
  await user.click(drawer.getByRole("button", { name: t("agents.actionsFor", { host: agent.host_name! }) }));
  expect(screen.queryByRole("menuitem", { name: t("agents.auditEnable") })).toBeNull();
  await user.click(await screen.findByRole("menuitem", { name: t("agents.windowsAudit") }));
  if (workstation) {
    expect(await drawer.findByRole("region", { name: t("agents.windowsAudit") })).toBeTruthy();
    await waitFor(() => expect(state.workstationAuditPlan).toHaveBeenCalled());
  } else {
    expect(await drawer.findByRole("heading", { name: t("agents.npsAudit.title") })).toBeTruthy();
  }
  expect(drawer.getByRole("tab", { name: t("agents.windowsAudit"), selected: true })).toBeTruthy();
  expect(state.action).not.toHaveBeenCalled();
  if (workstation) expect(state.firewallAuditPlan).toHaveBeenCalledWith({ agent_id: agent.id, expected_revision: 2, action: "inspect", groups: [] });
  else expect(state.firewallAuditPlan).not.toHaveBeenCalled();
  expect(workstation ? state.npsAuditPlan : state.workstationAuditPlan).not.toHaveBeenCalled();
});
function alternativeRegistration() {
  fireEvent.click(screen.getByRole("button", { name: t("agents.registrationSettings") }));
}
async function manual() {
  await screen.findByRole("button", { name: t("agents.registrationSettings") });
  alternativeRegistration();
  fireEvent.click(await screen.findByRole("tab", { name: t("agents.manualEnrollment") }));
  fireEvent.change(screen.getByLabelText(t("agents.host")), { target: { value: agent.host_id } });
  fireEvent.change(screen.getByLabelText(t("agents.fingerprint")), { target: { value: "a".repeat(64) } });
}

it.each([
  ["file_server", "ServerNT", true, true],
  ["file_server", "ServerNT", false, false],
  ["file_server", null, true, false],
  ["domain_controller", "LanmanNT", true, false],
  ["workstation", "WinNT", true, false],
] as const)("limits CA checks to confirmed standalone server cards (%s, %s, owner %s)", async (role, product, owner, visible) => {
  state.owner = owner;
  state.capabilities = ["access.manage"];
  state.list.mockResolvedValue({ items: [{ ...agent, machine_role: role, windows_product_type: product, assigned_modules: [] }] });
  mount();
  const card = within(await openCard());
  fireEvent.click(card.getByRole("tab", { name: t("agents.windowsAudit") }));
  expect(Boolean(card.queryByText(t("agents.ca.title")))).toBe(visible);
  expect(state.action).not.toHaveBeenCalled();
});

it("links file-server agents to Resources for audit management", async () => {
  state.list.mockResolvedValue({ items: [{ ...agent, machine_role: "file_server" }] });
  mount();
  const card = within(await openCard());
  expect(card.getByRole("link", { name: t("file-audit.screen.overview") }).getAttribute("href")).toContain("file-audit.overview");
  expect(state.action).not.toHaveBeenCalled();
});

it("denies before loading inventory without owner or access.manage", () => {
  state.owner = false; mount(); expect(state.list).not.toHaveBeenCalled();
  expect(screen.queryByRole("button", { name: t("agents.addComputer") })).toBeNull();
});

it.each(["2026-11-20T00:00:00Z", null])("shows packet arrival as the last data in the list and card (%s)", async (last_packet_at) => {
  const last_seen = "2026-11-21T12:00:00Z";
  state.list.mockResolvedValue({ items: [{ ...agent, last_seen, last_packet_at, workstation_foreign_machine_count: last_packet_at ? 7 : null }] });
  mount();
  const header = await screen.findByRole("columnheader", { name: t("systemStatus.lastData") });
  const row = (await screen.findByText("fixture-host")).closest("tr")!;
  expect(within(row).getAllByRole("cell")[(header as HTMLTableCellElement).cellIndex].textContent)
    .toBe(formatDateTime(last_packet_at, "UTC", { withYear: false }));

  const dialog = within(await openCard());
  expect(dialog.getByText(t("systemStatus.lastData")).nextElementSibling?.textContent).toBe(formatDateTime(last_packet_at, "UTC"));
  expect(dialog.queryByText(t("agents.foreignMachineCount", { count: 7 })) !== null).toBe(Boolean(last_packet_at));
  expect(dialog.getByText(t("agents.lastData")).nextElementSibling?.textContent).toBe(formatDateTime(last_seen, "UTC"));
});

it("links a connected workstation with no assigned collection to its plugin", async () => {
  const now = new Date().toISOString();
  state.list.mockResolvedValue({ items: [{ ...agent, machine_role: "workstation",
    last_seen: now, checked_at_utc: now, assigned_modules: [] }] });
  mount();
  const row = within((await screen.findByText("fixture-host")).closest("tr")!);
  expect(row.getByRole("cell", { name: "Рабочая станция" })).toBeTruthy();
  expect(row.getByRole("cell", { name: "На связи · сбор не назначен" })).toBeTruthy();
  expect(row.getByRole("link", { name: "Включить сбор" }).getAttribute("href")).toBe("/app/admin/plugins/sli.workstations");
  expect(row.queryByText(t("systemStatus.action.agent"))).toBeNull();
});

it("links a connected computer with unknown role and no collection to /app/plugins", async () => {
  const now = new Date().toISOString();
  state.list.mockResolvedValue({ items: [{ ...agent, machine_role: null,
    last_seen: now, checked_at_utc: now, assigned_modules: [] }] });
  mount();
  const row = within((await screen.findByText("fixture-host")).closest("tr")!);
  expect(row.getByRole("link", { name: "Включить сбор" }).getAttribute("href")).toBe("/app/plugins");
});

it("shows no connection when the only agent contact is in the future", async () => {
  const now = Date.now();
  const future = new Date(now + 60_000).toISOString();
  state.list.mockResolvedValue({ items: [{ ...agent, last_seen: future, checked_at_utc: new Date(now).toISOString() }] });
  mount();
  const row = within((await screen.findByText("fixture-host")).closest("tr")!);
  expect(row.getByRole("cell", { name: t("agents.notConnected") })).toBeTruthy();
});

it.each([
  ["updating", null, "Обновляется до 26.0.185"],
  ["updated", null, "Обновлён"],
  ["failed", "agent_update_verification_failed", "Не удалось: проверка MSI не пройдена"],
] as const)("shows the running version and %s in the agent row", async (status, reason, label) => {
  const version = status === "updated" ? "26.0.185" : "26.0.136";
  state.list.mockResolvedValue({ items: [{ ...agent, agent_version: version,
    update: { status, version: "26.0.185", reason } }] });
  mount();
  const row = (await screen.findByText("fixture-host")).closest("tr")!;
  expect(within(row).getByRole("cell", { name: version })).toBeTruthy();
  expect(within(row).getByRole("cell", { name: label })).toBeTruthy();
});

it.each([
  ["en", "Agent certificate was revoked. Register the agent again."],
  ["ru", "Сертификат агента отозван. Зарегистрируйте агент заново."],
] as const)("shows the certificate rejection in the action cell for the matched agent (%s)", async (locale, message) => {
  setLocale(locale);
  const other = { ...agent, id: "00000000-0000-4000-8000-000000000003", host_id: "00000000-0000-4000-8000-000000000004",
    host_name: "other-fixture" };
  state.list.mockResolvedValue({ items: [{ ...agent, last_seen: new Date().toISOString(), certificate_rejection_reason: "revoked" }, other] });
  mount();
  const row = (await screen.findByText("fixture-host")).closest("tr")!;
  expect(within(row).getByRole("cell", { name: message })).toBeTruthy();
  const otherRow = (await screen.findByText("other-fixture")).closest("tr")!;
  expect(within(otherRow).getByRole("cell", { name: t("systemStatus.action.agent") })).toBeTruthy();
});

it.each([
  [5, "Нет доступа к журналу Security", "Проверьте права службы SLIAgentNet"],
  [1502, "Журнал Security переполнен", "Увеличьте размер журнала Windows"],
])("shows the reported journal failure with its time and action (%s)", async (winerror, reason, action) => {
  const now = Date.now();
  const time = new Date(now - 1000).toISOString();
  state.list.mockResolvedValue({ items: [{ ...agent, last_seen: time, checked_at_utc: new Date(now).toISOString(), applied_policy_revision: 2,
    eventlog_diagnostics: { reported_at: time, items: [{ channel: "Security", observed_at_utc: time, policy_revision: 2,
      error: { exception_class: "EventLogException", winerror } }] },
  }] });
  mount();
  const observation = `${reason} · ${formatDateTime(time, "UTC", { withYear: false })}`;
  const row = (await screen.findByText(observation)).closest("tr")!;
  expect(within(row).getByText(action)).toBeTruthy();
  expect(within(await openCard()).getByText(`${observation}. ${action}`)).toBeTruthy();
});

it("does not use journal errors reported before the current collection settings", async () => {
  const time = new Date(Date.now() - 1000).toISOString();
  state.list.mockResolvedValue({ items: [{ ...agent, last_seen: time,
    eventlog_diagnostics: { reported_at: time, items: [{ channel: "Security", observed_at_utc: time, policy_revision: 1,
      error: { exception_class: "EventLogException", winerror: 5 } }] },
  }] });
  mount();
  const table = await screen.findByRole("table", { name: t("agents.title") });
  expect(within(table).queryByText(/Нет доступа к журналу Security/)).toBeNull();
});

it("names the unsupported assignment in the agent's status card", async () => {
  state.list.mockResolvedValue({ items: [{ ...agent, assigned_modules: [
    { module_id: "sli.windows.ad-dc", enabled: true, config: {} },
    { module_id: "sli.windows.ad-dc-history", enabled: true, config: {}, error_code: "agent_module_unsupported" },
  ] }] });
  mount();
  const card = within(await openCard());
  expect(card.getByText(t("agents.moduleDcHistory"))).toBeTruthy();
  expect(card.getByText(t("agents.moduleUnsupported"))).toBeTruthy();
});

it("shows an unacknowledged collection change while the agent is still in contact", async () => {
  const contact = new Date(Date.now() - 1000).toISOString();
  const pending = { ...agent, last_seen: contact,
    collection_policy: { state: "active", interval_seconds: 61, batch_size: 32, rate_limit_per_minute: 120, spool_max_bytes: 67108864 },
    applied_policy_revision: 1, policy_revision: 2 } satisfies AgentItem;
  const observation: AgentCollectionHealth["items"][number] = {
    id: agent.id, host_id: agent.host_id, name: agent.host_name!, domains: [], href: "/app/agents",
    state: "error", connection: "online", last_seen: contact, last_packet_at: null,
    policy_revision: 2, applied_policy_revision: 1,
    modules: [{ module_id: "sli.workstations", channels: [{ state: "error", failure_reason: "packet_missing",
      channel: null, last_packet_at: null, last_import_at: null, import_lag_seconds: null, budget_seconds: 300 }] }],
  };
  state.setupStatus.mockResolvedValue({ agent_collection: { state: "error", items: [observation] } });
  state.list.mockResolvedValue({ items: [pending] });
  const { client } = mount();
  const row = (await screen.findByText("fixture-host")).closest("tr")!;
  const applying = "Применяется";
  expect(within(row).getAllByText(applying)).toHaveLength(2);
  expect(await screen.findByRole("button", { name: "Молчат 0" })).toBeTruthy();
  expect(within(row).queryByText(t("systemStatus.action.agent"))).toBeNull();
  const card = within(await openCard());
  expect(card.getByText(applying)).toBeTruthy();
  fireEvent.click(card.getByRole("button", { name: t("drawer.close") }));
  const lastSeen = new Date(Date.now() - 301_000).toISOString();
  state.setupStatus.mockResolvedValue({ agent_collection: { state: "error", items: [{ ...observation, last_seen: lastSeen, connection: "offline" }] } });
  state.list.mockResolvedValue({ items: [{ ...pending, last_seen: lastSeen }] });
  await act(async () => { await Promise.all([client.invalidateQueries({ queryKey: ["setup-status"] }),
    client.invalidateQueries({ queryKey: ["admin-agents"] })]); });
  await waitFor(() => {
    const currentRow = screen.getByText("fixture-host").closest("tr")!;
    expect(within(currentRow).getByText(t("systemStatus.action.agent"))).toBeTruthy();
    expect(within(currentRow).queryByText(applying)).toBeNull();
  });
});

it.each(["ru", "en"] as const)("shows the replaced version and confirms removal of the named computer (%s)", async (locale) => {
  setLocale(locale);
  const old = { ...agent, id: "00000000-0000-4000-8000-000000000003", status: "replaced", agent_version: "1.0.0", replacement_version: "1.1.0", server_id: 7 };
  state.list.mockResolvedValue({ items: [{ ...agent, server_id: 7, agent_version: "1.1.0" }, old] });
  mount();
  expect(await screen.findByText(locale === "ru" ? "Заменён версией 1.1.0" : "Replaced by version 1.1.0")).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: t("agents.removeOld") }));
  const dialog = screen.getByRole("dialog"); expect(within(dialog).getByRole("heading").textContent).toContain("fixture-host");
  expect(state.action).not.toHaveBeenCalled();
  fireEvent.click(within(dialog).getByRole("button", { name: t("agents.removeOld") }));
  await waitFor(() => expect(state.action).toHaveBeenCalledWith("remove", expect.objectContaining({ agent_ids: [old.id] })));
});

it.each(["ru", "en"] as const)("offers registration instead of removal for an erroneously revoked agent (%s)", async (locale) => {
  setLocale(locale);
  state.list.mockResolvedValue({ items: [agent, { ...agent, id: "00000000-0000-4000-8000-000000000003",
    status: "replaced", certificate_reissue_required: true }] });
  mount();
  expect(await screen.findByText(t("agents.certificateReissueRequired", { name: "fixture-host" }))).toBeTruthy();
  expect(screen.getByRole("link", { name: t("agents.registerAgain") }).getAttribute("href")).toBe("/app/agents?register=1");
  expect(screen.queryByRole("button", { name: t("agents.removeOld") })).toBeNull();
  expect(state.action).not.toHaveBeenCalled();
});

it("opens the ready download from the registration link without creating a command", async () => {
  window.history.replaceState(null, "", "/app/agents?register=1");
  state.list.mockResolvedValue({ items: [] });
  const download = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
  mount();
  const panel = within(await screen.findByRole("dialog", { name: t("agents.addComputer") }));
  await panel.findByText(packageInfo.server_url);
  expect(panel.getByText("aaaaaaaaaaaa…aaaaaaaaaaaa")).toBeTruthy();
  expect(within(panel.getByRole("list")).getAllByRole("listitem").map(item => item.textContent)).toEqual([
    t("agents.console.step.download"), t("agents.console.step.run"), t("agents.console.step.list"),
  ]);
  fireEvent.click(panel.getByRole("button", { name: t("agents.console.download") }));
  expect(download).toHaveBeenCalledOnce();
  expect(download.mock.contexts[0]).toHaveProperty("href", new URL(packageInfo.package_url, window.location.origin).href);
  expect(state.configurePackage).not.toHaveBeenCalled();
  expect(panel.queryByRole("textbox")).toBeNull();
  expect(panel.queryByRole("checkbox")).toBeNull();
  expect(state.deploymentDirectory).not.toHaveBeenCalled();
});

it("shows the reissue fact without an owner action to a reader", async () => {
  state.owner = false; state.capabilities = ["access.manage"];
  state.list.mockResolvedValue({ items: [agent, { ...agent, id: "00000000-0000-4000-8000-000000000003",
    status: "replaced", agent_version: "0.2.2", certificate_reissue_required: true }] });
  mount();
  await screen.findByText(t("agents.certificateReissueRequired", { name: "fixture-host" }));
  const table = screen.getByRole("table", { name: t("agents.oldAgents") });
  expect(within(table).queryByRole("columnheader", { name: t("systemStatus.action") })).toBeNull();
  expect(within(table).queryByRole("link")).toBeNull();
  expect(within(table).queryByRole("button", { name: t("agents.removeOld") })).toBeNull();
});

it.each(["ru", "en"] as const)("keeps the list compact and opens existing controls in a drawer in %s", async (locale) => {
  setLocale(locale);
  const now = new Date().toISOString();
  state.list.mockResolvedValue({ items: [{ ...agent, last_seen: now, checked_at_utc: now,
    collection_policy: { state: "active", interval_seconds: 60, batch_size: 32, rate_limit_per_minute: 120, spool_max_bytes: 67108864 },
    windows_audit: { policy_revision: 2, reported_at: "2026-11-13T00:00:00Z", management_state: "applied", command_line_enabled: true, families: {
      logons: { state: "ok", required: [{ guid: "fixture-logon", subcategory: "logon", success: true, failure: true, actual_success: true, actual_failure: true }], non_security_channels: [] } } },
    policy_audit: Array.from({ length: 5 }, (_, index) => ({
      id: 5 - index, action: "policy_ack", actor: `agent:${agent.id}`, occurred_at: "2026-11-13T00:00:00Z", details: { revision: 5 - index },
    })),
  }] });
  mount();
  const table = await screen.findByRole("table");
  expect(table.querySelector("tbody details")).toBeNull();
  expect(within(table).getByText(t("agents.working"))).toBeTruthy();
  expect(within(table).getByText(t("agents.auditConfigured"))).toBeTruthy();
  expect(within(table).queryByText(agent.host_id)).toBeNull();
  expect(screen.queryByRole("dialog")).toBeNull();
  const drawer = await openCard();
  for (const key of ["agents.status", "agents.collection", "agents.windowsAudit"] as const)
    expect(within(drawer).getByRole("tab", { name: t(key) })).toBeTruthy();
  expect(within(drawer).getByRole("button", { name: t("agents.actionsFor", { host: agent.host_name! }) })).toBeTruthy();
  expect(within(drawer).queryByText(agent.host_id)).toBeNull();
  expect(within(drawer).queryByText(agent.id)).toBeNull();
  const history = within(drawer).getByRole("tab", { name: t("agents.audit"), selected: false });
  fireEvent.click(history);
  const acknowledgment = within(drawer).getByText(/(?:Агент применил настройки|Agent applied settings).*×5/);
  expect(acknowledgment.textContent).not.toContain(agent.id);
  fireEvent.click(within(drawer).getByRole("tab", { name: t("agents.status") }));
  const technical = within(drawer).getByRole("button", { name: t("agents.technicalDetails") });
  expect(technical.getAttribute("aria-expanded")).toBe("false");
  fireEvent.click(technical);
  expect(within(drawer).queryByText(agent.id)).toBeNull();
  expect(within(drawer).queryByText(agent.host_id)).toBeNull();
  expect(within(drawer).queryByRole("button", { name: t("agents.technicalCopy", { label: t("agents.agentId") }) })).toBeNull();
  fireEvent.keyDown(document, { key: "Escape" });
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
});

it("previews five history entries and fetches older changes only after Show all", async () => {
  state.list.mockResolvedValue({ items: [{ ...agent, policy_audit_next_cursor: "6",
    policy_audit: Array.from({ length: 6 }, (_, index) => ({
      id: 11 - index, action: "policy_update", actor: index === 5 ? "admin" : "session:123",
      occurred_at: "2026-11-13T00:00:00Z", details: { interval_seconds: 60 + index },
    })),
  }] });
  state.policyHistory.mockResolvedValue({ policy_audit_next_cursor: null, policy_audit: [
    { id: 5, action: "module_assign", actor: "system:agent-registration", occurred_at: "2026-11-12T00:00:00Z", details: {} },
  ] });
  mount();
  const card = within(await openCard());
  fireEvent.click(card.getByRole("tab", { name: t("agents.audit") }));
  expect(card.getAllByRole("listitem")).toHaveLength(5);
  expect(state.policyHistory).not.toHaveBeenCalled();
  fireEvent.click(card.getByRole("button", { name: "Показать все" }));
  expect(await card.findByText(/Настройки модуля изменены.*Установка/)).toBeTruthy();
  expect(card.getByText(/Настройки сбора изменены.* · admin$/)).toBeTruthy();
  expect(state.policyHistory).toHaveBeenCalledExactlyOnceWith(agent.id, "6");
});

it("shows disabled computers only in their quick filter and counts each group", async () => {
  state.list.mockResolvedValue({ items: [agent, { ...agent, id: "disabled-agent", host_id: "disabled-host", host_name: "disabled.example.test", status: "disabled" }] });
  mount(); await screen.findByText(agent.host_name!);
  expect(screen.queryByText("disabled.example.test")).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Отключённые 1" }));
  expect(screen.getByText("disabled.example.test")).toBeTruthy(); expect(screen.queryByText(agent.host_name!)).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Все 1" }));
  expect(screen.queryByText("disabled.example.test")).toBeNull();
});

it("counts an agent with recent contact but stopped delivery in the silent filter", async () => {
  const lastContact = new Date().toISOString();
  const lastPacket = new Date(Date.now() - 3_600_000).toISOString();
  state.list.mockResolvedValue({ items: [{ ...agent, last_seen: lastContact }] });
  const observation: AgentCollectionHealth["items"][number] = {
    id: agent.id, host_id: agent.host_id, name: agent.host_name!, domains: [], href: "/app/agents",
    state: "error", connection: "online", last_seen: lastContact, last_packet_at: lastPacket,
    policy_revision: 2, applied_policy_revision: 2,
    modules: [{ module_id: "sli.workstations", channels: [{ state: "error", failure_reason: "packet_stale",
      channel: null, last_packet_at: lastPacket, last_import_at: null, import_lag_seconds: null, budget_seconds: 300 }] }],
  };
  state.setupStatus.mockResolvedValue({ agent_collection: { state: "error", items: [observation] } });
  mount();
  fireEvent.click(await screen.findByRole("button", { name: "Молчат 1" }));
  const row = (await screen.findByText(agent.host_name!)).closest("tr")!;
  expect(within(row).getByText(/не присылает данные с/)).toBeTruthy();
  expect(within(row).getByText(t("systemStatus.action.agent"))).toBeTruthy();
});

it("filters silent computers and disabled audit requirements from received observations", async () => {
  const now = new Date().toISOString();
  state.list.mockResolvedValue({ items: [{ ...agent, last_seen: now, checked_at_utc: now }, { ...agent,
    id: "silent-agent", host_id: "silent-host", host_name: "silent.example.test", last_seen: "2026-01-01T00:00:00Z", checked_at_utc: now,
    windows_audit: { policy_revision: 2, reported_at: "2026-11-13T00:00:00Z", management_state: "applied", command_line_enabled: false, families: {
      logons: { state: "missing", required: [{ guid: "fixture-logon", subcategory: "logon", success: true, failure: true, actual_success: false, actual_failure: true }], non_security_channels: [] } } },
  }] });
  const { router } = mount(); await screen.findByText("silent.example.test");
  fireEvent.click(screen.getByRole("button", { name: "Молчат 1" }));
  expect(screen.queryByText(agent.host_name!)).toBeNull();
  expect(screen.getByText(/^Молчит с/)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: "Аудит выключен 1" }));
  expect(screen.getByText("Выключено настроек: 1")).toBeTruthy();
  expect(router.state.location.searchStr).toBe("?filter=auditOff");
});

it("excludes unavailable DC checks after revoke and counts only missing settings", async () => {
  const group = "dpapi_backup_key_sacl";
  const controller: AgentItem = { ...agent, last_seen: new Date().toISOString(), audit_plan_ready: true,
    assigned_modules: [{ module_id: "sli.windows.ad-dc", enabled: true, config: {} }],
    collection_policy: { state: "active", interval_seconds: 60, batch_size: 32, rate_limit_per_minute: 120,
      spool_max_bytes: 67108864, manage_windows_audit: false, dc_audit_groups: [group], audit_dpapi_backup_key_sacl: false },
    windows_audit: { policy_revision: 2, reported_at: "2026-11-20T00:00:00Z", management_state: "restored",
      command_line_enabled: null, families: { domain_controller: { state: "ok", required: [], non_security_channels: [] } } },
    audit_plan_tasks: [{ group, state: "unavailable", checks: [{ name: group, state: "unavailable", confirmed: null }] }] };
  state.list.mockResolvedValue({ items: [controller, { ...controller, id: "other", host_id: "other", host_name: "other.example.test",
    audit_plan_tasks: [{ group, state: "unavailable", checks: [
      { name: group, state: "unavailable", confirmed: null }, { name: "directory_service_access", state: "missing", confirmed: false },
    ] }] }] });
  mount();
  const row = (await screen.findByText(controller.host_name!)).closest("tr")!;
  expect(within(row).queryByText(t("agents.auditOffStatus.one", { count: 1 }))).toBeNull();
  expect(within(row).queryByText(t("agents.auditConfigured"))).toBeNull();
  fireEvent.click(screen.getByRole("button", { name: "Аудит выключен 1" }));
  expect(screen.queryByText(controller.host_name!)).toBeNull();
  expect(screen.getByText("other.example.test")).toBeTruthy();
  expect(screen.getByText(t("agents.auditDisabledCount", { count: 1 }))).toBeTruthy();
});

it("does not claim audit configuration for an unreported audit", async () => {
  mount(); const table = await screen.findByRole("table");
  expect(within(table).queryByText(t("agents.auditConfigured"))).toBeNull();
  const drawer = await openCard();
  expect(within(drawer).queryByRole("heading", { name: t("agents.windowsAudit") })).toBeNull();
  expect(within(drawer).queryByRole("heading", { name: t("agents.audit") })).toBeNull();
});

it.each([["managed_by_gpo", "agents.auditBlockedByPolicy"], ["unknown", "agents.auditApplyFailed"]] as const)(
  "gives an action for a DC audit failure reported as %s", async (auditState, message) => {
    const controller: AgentItem = { ...agent, last_seen: new Date().toISOString(),
      assigned_modules: [{ module_id: "sli.windows.ad-dc", enabled: true, config: {} }],
      collection_policy: { state: "active", interval_seconds: 60, batch_size: 32, rate_limit_per_minute: 120, spool_max_bytes: 67108864, manage_windows_audit: true },
      windows_audit: { policy_revision: 2, reported_at: "2026-11-20T00:00:00Z", management_state: "blocked", command_line_enabled: null,
        families: { domain_controller: { state: auditState, non_security_channels: [], required: [{
          guid: "fixture-logon", subcategory: "logon", state: auditState, success: true, failure: true,
          actual_success: false, actual_failure: false,
        }] } } },
    };
    state.list.mockResolvedValue({ items: [controller] });
    mount();
    const row = (await screen.findByText(controller.host_name!)).closest("tr")!;
    expect(within(row).getByText(t(message))).toBeTruthy();
    expect(within(row).queryByText(t("agents.auditOffStatus.one", { count: 1 }))).toBeNull();
  });

it.each([
  ["unavailable", "", "agents.dpapi.notFound"],
  ["unknown", "Windows audit read-back failed. DPAPI backup key bind (COMException, HRESULT 0x80072020).", "agents.dpapi.bind"],
  ["unknown", "CN=private", "agents.auditApplyFailed"],
] as const)("shows a safe DPAPI result for %s (%s)", async (auditState, diagnostic, message) => {
  const report = { policy_revision: 2, reported_at: "2026-11-20T00:00:00Z", management_state: "blocked" as const,
    command_line_enabled: null, windows_audit_readback_error: diagnostic,
    dc_settings: [{ name: "dpapi_backup_key_sacl", enabled: null, state: auditState }],
    families: { domain_controller: { state: "unknown" as const, non_security_channels: [], required: [{
      guid: "fixture-logon", subcategory: "logon", success: true, failure: true, actual_success: true, actual_failure: true,
    }] } } };
  const controller: AgentItem = { ...agent, last_seen: new Date().toISOString(),
    assigned_modules: [{ module_id: "sli.windows.ad-dc", enabled: true, config: {} }],
    collection_policy: { state: "active", interval_seconds: 60, batch_size: 32, rate_limit_per_minute: 120,
      spool_max_bytes: 67108864, manage_windows_audit: true, audit_dpapi_backup_key_sacl: true },
    windows_audit: report };
  state.list.mockResolvedValue({ items: [controller] });
  mount();
  const row = (await screen.findByText(controller.host_name!)).closest("tr")!;
  expect(within(row).getByText(t(message, { code: "0x80072020" }))).toBeTruthy();
  expect(row.textContent).not.toContain("CN=private");
});

it("reports the blocking group policy even when the current settings match", async () => {
  const controller: AgentItem = { ...agent, last_seen: new Date().toISOString(),
    assigned_modules: [{ module_id: "sli.windows.ad-dc", enabled: true, config: {} }],
    collection_policy: { state: "active", interval_seconds: 60, batch_size: 32, rate_limit_per_minute: 120, spool_max_bytes: 67108864, manage_windows_audit: true },
    windows_audit: { policy_revision: 2, reported_at: "2026-11-20T00:00:00Z", management_state: "blocked", command_line_enabled: null,
      families: { domain_controller: { state: "managed_by_gpo", non_security_channels: [], required: [{
        guid: "fixture-logon", subcategory: "logon", state: "managed_by_gpo", policy_name: "Fixture Audit",
        success: true, failure: true, actual_success: true, actual_failure: true,
      }] } } },
  };
  state.list.mockResolvedValue({ items: [controller] });
  mount();
  const row = (await screen.findByText(controller.host_name!)).closest("tr")!;
  expect(within(row).getByText(t("agents.auditBlockedByNamedPolicy", { name: "Fixture Audit" }))).toBeTruthy();
  expect(within(row).queryByText(t("agents.auditConfigured"))).toBeNull();
});

it("reads back the saved DC audit setting in the card", async () => {
  const control = { state: "active" as const, interval_seconds: 60, batch_size: 32, rate_limit_per_minute: 120, spool_max_bytes: 67108864 };
  const baseAudit = {
    policy_revision: 2, reported_at: "2026-12-20T10:00:00Z", checked_at: "2026-12-20T10:00:00Z",
    management_state: "applied" as const, command_line_enabled: null, dc_audit_support: "v1" as const,
    dc_settings: [{ name: "Microsoft-Windows-TaskScheduler/Operational", state: "missing" as const, enabled: false }],
    families: { domain_controller: { state: "missing" as const, non_security_channels: [], required: [{
      guid: "fixture-other-object", subcategory: "other_object_access", state: "missing" as const,
      success: true, failure: false, actual_success: false, actual_failure: false,
    }] } },
  };
  const controller: AgentItem = {
    ...agent, machine_role: "domain_controller", audit_plan_ready: true, applied_policy_revision: 2,
    assigned_modules: [{ module_id: "sli.windows.ad-dc", enabled: true, config: {} }],
    collection_policy: { ...control, manage_windows_audit: false },
    windows_audit: baseAudit,
  };
  const auditOptions = [{ group: "scheduled_tasks", managed_event_channels: ["Microsoft-Windows-TaskScheduler/Operational"] }];
  state.list.mockResolvedValue({ items: [controller], audit_plan_options: auditOptions });
  state.dcAuditPlan.mockResolvedValue({
    plan_sha256: "b".repeat(64), can_apply: true, requires_agent_update: false, awaiting_current_report: false,
    collection: { allow_event_ids_before: [], allow_event_ids_after: [106, 4698], channels: [] },
    windows: { requested: true },
  });
  state.dcAuditApply.mockImplementationOnce(async () => {
    state.list.mockResolvedValue({
      items: [{
        ...controller, policy_revision: 3, applied_policy_revision: 3,
        collection_policy: { ...control, manage_windows_audit: true, dc_audit_groups: ["scheduled_tasks"] },
        windows_audit: {
          ...baseAudit, policy_revision: 3,
          dc_settings: [{ name: "Microsoft-Windows-TaskScheduler/Operational", state: "ok", enabled: true }],
          families: { domain_controller: { state: "ok", non_security_channels: [], required: [{
            guid: "fixture-other-object", subcategory: "other_object_access", state: "ok",
            success: true, failure: false, actual_success: true, actual_failure: false,
          }] } },
        },
      }],
      audit_plan_options: auditOptions,
    });
    return { policy_revision: 3 };
  });
  mount();
  const card = within(await openCard());
  fireEvent.click(card.getByRole("tab", { name: t("agents.windowsAudit") }));
  const auditSection = within(card.getByRole("region", { name: t("agents.windowsAudit") }));
  expect(auditSection.queryAllByRole("checkbox")).toHaveLength(0);
  expect(auditSection.queryByText(t("agents.auditWhy.column"))).toBeNull();
  expect(auditSection.queryByText(t("agents.auditPlan.unknown"))).toBeNull();
  const toggle = () => auditSection.getByRole("switch", { name: t("agents.auditTable.row.scheduled_tasks.title") });
  expect(toggle()).toHaveProperty("checked", false);
  await userEvent.click(toggle());
  await waitFor(() => expect(state.dcAuditApply).toHaveBeenCalledWith({
    agent_id: agent.id, expected_revision: 2, groups: ["scheduled_tasks"],
    windows: { audit_event_channels: true }, plan_sha256: "b".repeat(64),
  }));
  await waitFor(() => expect(toggle()).toHaveProperty("checked", true));
  expect(auditSection.getByText(t("agents.auditTable.enabled"))).toBeTruthy();
});

it("renders one row per computer using its active registration", async () => {
  state.list.mockResolvedValue({ items: [agent, { ...agent, id: "old-registration", status: "disabled", host_name: "old.example.test" }] });
  mount(); await screen.findByText(agent.host_name!);
  expect(screen.queryByText("old.example.test")).toBeNull();
  expect(screen.getByRole("button", { name: "Все 1" })).toBeTruthy();
});

it("opens a deep-linked computer directly in its card", async () => {
  window.history.replaceState(null, "", `/app/agents/${agent.id}`);
  state.list.mockImplementation(async (id?: string) => ({ items: id === agent.id ? [agent] : [] }));
  mount(); expect(await screen.findByRole("dialog", { name: agent.host_name! })).toBeTruthy();
  expect(state.list).toHaveBeenCalledWith(agent.id, undefined);
});

it("returns from a computer card to the selected inventory filter on browser back", async () => {
  state.list.mockResolvedValue({ items: [{ ...agent, status: "disabled" }] });
  const { router } = mount();
  fireEvent.click(await screen.findByRole("button", { name: "Отключённые 1" }));
  await openCard();
  expect(router.state.location.publicHref).toBe(`/app/agents/${agent.id}?filter=disabled`);
  await act(async () => router.history.back());
  await waitFor(() => expect(screen.queryByRole("dialog")).toBeNull());
  expect(router.state.location.publicHref).toBe("/app/agents?filter=disabled");
  expect(screen.getByText(agent.host_name!)).toBeTruthy();
});

it("hides historical access results and shows a pending check", async () => {
  const reported = "2026-11-26T12:05:00Z";
  const last_result = { status: "denied", policy_revision: 2, reported_at: reported };
  state.list.mockResolvedValue({ items: [{ ...agent, rights_probe: { last_result } }] });
  const { client } = mount();
  const card = within(await openCard());
  expect(card.queryByText(t("agents.probe"))).toBeNull();
  state.list.mockResolvedValue({ items: [{ ...agent, rights_probe: { last_result, pending: { request_id: agent.id, requested_at: reported } } }] });
  await act(() => client.invalidateQueries({ queryKey: ["admin-agents"] }));
  await waitFor(() => expect(card.getByText(t("agents.probe")).nextElementSibling?.textContent).toBe(t("agents.probePending")));
  expect(card.queryByText(t("agents.probeDenied"), { exact: false })).toBeNull();
});

it("shows progress on the status tab when Check access is started from another tab", async () => {
  let complete!: () => void;
  state.action.mockImplementationOnce(() => new Promise<void>((resolve) => { complete = resolve; }));
  mount();
  const card = within(await openCard());
  const user = userEvent.setup();
  await user.click(card.getByRole("tab", { name: t("agents.collection") }));
  await user.click(card.getByRole("button", { name: t("agents.actionsFor", { host: agent.host_name! }) }));
  await user.click(await screen.findByRole("menuitem", { name: t("agents.checkAccess") }));
  expect(card.getByRole("tab", { name: t("agents.status"), selected: true })).toBeTruthy();
  expect(card.getByText(t("agents.probePending"))).toBeTruthy();
  expect(state.action).toHaveBeenCalledExactlyOnceWith("rights-probe", { agent_id: agent.id });
  const reported = new Date().toISOString();
  state.list.mockResolvedValue({ items: [{ ...agent, rights_probe: {
    last_result: { status: "allowed", policy_revision: agent.policy_revision, reported_at: reported },
  } }] });
  await act(async () => complete());
  expect(await card.findByText(`${formatDateTime(reported, "UTC")} — ${t("agents.probeAllowed")}`)).toBeTruthy();
});

it("opens the domain form for the linked domain controller", async () => {
  state.list.mockResolvedValue({ items: [{ ...agent,
    assigned_modules: [{ module_id: "sli.windows.ad-dc", enabled: true, config: {} }],
    password_detection_domain: { status: "unconfigured", domain_id: null, domain_fqdn: null },
  }] });
  window.history.replaceState(null, "", `/app/agents?agent_id=${agent.id}&configure=password-domain`);
  mount();
  const card = within(await screen.findByRole("dialog", { name: agent.host_name! }));
  const domain = card.getByRole("textbox", { name: t("agents.passwordDomain.fqdn") });
  expect(card.getByRole("tab", { name: t("agents.collection"), selected: true })).toBeTruthy();
  await userEvent.setup().type(domain, "example.test");
  await waitFor(() => expect(card.getByRole("button", { name: t("agents.saveAudit") })).toHaveProperty("disabled", false));
});

it("opens registration from the page header and preserves group and manual registration", async () => {
  mount(); await screen.findByText(agent.host_name!);
  expect(state.deploymentDirectory).not.toHaveBeenCalled();
  alternativeRegistration();
  const drawer = screen.getByRole("dialog", { name: t("agents.registrationSettings") });
  fireEvent.click(within(drawer).getByRole("tab", { name: t("agents.deployment.title") }));
  expect(within(drawer).getByRole("button", { name: t("agents.deployment.create") })).toBeTruthy();
  fireEvent.click(within(drawer).getByRole("tab", { name: t("agents.manualEnrollment") }));
  expect(within(drawer).getByRole("button", { name: t("agents.createToken") })).toBeTruthy();
});

it("names the next step and opens the add panel from an empty list", async () => {
  state.list.mockResolvedValue({ items: [] }); mount();
  const empty = await screen.findByText(t("agents.emptyComputers"));
  fireEvent.click(within(empty.parentElement!).getByRole("button", { name: t("agents.addComputer") }));
  expect(screen.getByRole("dialog", { name: t("agents.addComputer") })).toBeTruthy();
  expect(state.configurePackage).not.toHaveBeenCalled();
});

async function openPackageDialog() {
  mount();
  await screen.findByText(agent.host_name!);
  fireEvent.click(screen.getByRole("button", { name: t("agents.addComputer") }));
  return within(screen.getByRole("dialog", { name: t("agents.addComputer") }));
}

it("saves a changed address before downloading and copies the full shortened checksum", async () => {
  const settings = { server_url: "https://branch.example.test/", host_limit: 300, expires_at: "2037-01-21T23:59:59.999Z" };
  const rebuilt = { ...packageInfo, ...settings, sha256: "b".repeat(64), package_url: packageInfo.package_url + "-updated" };
  state.configurePackage.mockResolvedValueOnce(rebuilt);
  const download = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
  const panel = await openPackageDialog();
  fireEvent.click(await panel.findByRole("button", { name: t("agents.editCollection") }));
  const address = panel.getByLabelText(t("agents.console.serverUrl"));
  await waitFor(() => expect(address).toHaveProperty("value", packageInfo.server_url));
  fireEvent.change(address, { target: { value: settings.server_url } });
  expect(panel.queryByLabelText(t("agents.console.hostLimit"))).toBeNull();
  fireEvent.click(panel.getByRole("button", { name: t("agents.console.download") }));
  await waitFor(() => expect(download).toHaveBeenCalledOnce());
  expect(download.mock.contexts[0]).toHaveProperty("href", new URL(rebuilt.package_url, window.location.origin).href);
  expect(state.configurePackage).toHaveBeenCalledExactlyOnceWith({ server_url: settings.server_url });
  expect(panel.getByText("bbbbbbbbbbbb…bbbbbbbbbbbb")).toBeTruthy();
  const user = userEvent.setup();
  const copy = vi.spyOn(navigator.clipboard, "writeText").mockResolvedValue();
  await user.click(panel.getByRole("button", { name: t("agents.copy") }));
  expect(copy).toHaveBeenCalledExactlyOnceWith(rebuilt.sha256);
});

it("downloads a package built for the preferred hostname and labels its checksum after rebuilding", async () => {
  const preferred = "https://sli.example.test:8443/";
  const rebuilt = { ...packageInfo, server_url: preferred, sha256: "b".repeat(64), package_url: packageInfo.package_url + "-preferred" };
  state.consoleSettings.mockResolvedValueOnce({ ...packageInfo, preferred_server_url: preferred });
  state.configurePackage.mockResolvedValueOnce(rebuilt);
  const download = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
  const panel = await openPackageDialog();
  await panel.findByText(preferred);
  expect(panel.queryByLabelText(t("agents.console.serverUrl"))).toBeNull();
  fireEvent.click(panel.getByRole("button", { name: t("agents.console.download") }));
  await waitFor(() => expect(download).toHaveBeenCalledOnce());
  expect(state.configurePackage).toHaveBeenCalledExactlyOnceWith({ server_url: preferred });
  expect(panel.getByText("bbbbbbbbbbbb…bbbbbbbbbbbb")).toBeTruthy();
});

it("uses the saved address when the server does not approve the browser origin", async () => {
  state.consoleSettings.mockResolvedValueOnce({ ...packageInfo, preferred_server_url: "https://other.example.test/" });
  const panel = await openPackageDialog();
  await panel.findByText(packageInfo.server_url);
  expect(panel.queryByText("https://other.example.test/")).toBeNull();
});

it("polls every five seconds after download and stops after closing the dialog", async () => {
  const download = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
  const panel = await openPackageDialog();
  await panel.findByText(packageInfo.server_url);
  vi.useFakeTimers();
  const before = new Date(Date.now() - 1_000).toISOString();
  const after = new Date(Date.now() + 1_000).toISOString();
  await act(async () => {
    fireEvent.click(panel.getByRole("button", { name: t("agents.console.download") }));
    await vi.advanceTimersByTimeAsync(1);
  });
  expect(download).toHaveBeenCalledOnce();
  expect(panel.getByText(t("agents.console.waiting"))).toBeTruthy();
  state.list.mockResolvedValue({ items: [
    { ...agent, created_at: before, last_seen: after },
    { ...agent, id: agent.host_id, host_name: "new.example.test", created_at: after, last_seen: after },
  ] });
  await act(() => vi.advanceTimersByTimeAsync(5_000));
  const link = panel.getByRole("link", { name: t("agents.console.connected", { name: "new.example.test" }) });
  expect(link.getAttribute("href")).toBe(`/app/agents/${agent.host_id}`);
  expect(panel.getAllByRole("link")).toHaveLength(1);
  fireEvent.click(panel.getByRole("button", { name: t("agents.dismiss") }));
  const requests = state.list.mock.calls.length;
  await act(() => vi.advanceTimersByTimeAsync(5_000));
  expect(state.list).toHaveBeenCalledTimes(requests);
});

it("continues waiting when access is refreshed for the same administrator", async () => {
  vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
  const view = mount();
  await screen.findByText(agent.host_name!);
  fireEvent.click(screen.getByRole("button", { name: t("agents.addComputer") }));
  const panel = within(screen.getByRole("dialog", { name: t("agents.addComputer") }));
  await panel.findByText(packageInfo.server_url);
  fireEvent.click(panel.getByRole("button", { name: t("agents.console.download") }));
  expect(panel.getByText(t("agents.console.waiting"))).toBeTruthy();
  state.accessRevision = "second";
  view.refresh();
  expect(screen.getByText(t("agents.console.waiting"))).toBeTruthy();
});

it("shows the certificate names beside a rejected address", async () => {
  state.configurePackage.mockRejectedValueOnce(new ApiResponseError(400, "invalid_agent_console_server_url", undefined,
    { allowed_hosts: ["agents.example.test", "192.0.2.40"] }));
  const panel = await openPackageDialog();
  fireEvent.click(await panel.findByRole("button", { name: t("agents.editCollection") }));
  const address = panel.getByLabelText(t("agents.console.serverUrl"));
  await waitFor(() => expect(address).toHaveProperty("value", packageInfo.server_url));
  fireEvent.change(address, { target: { value: "https://other.example.test" } });
  fireEvent.click(panel.getByRole("button", { name: t("agents.console.download") }));
  expect(await panel.findByRole("alert")).toHaveProperty("textContent",
    t("agents.console.serverUrlInvalid", { hosts: "agents.example.test, 192.0.2.40" }));
  expect(address.getAttribute("aria-invalid")).toBe("true");
  expect(state.configurePackage).toHaveBeenCalledExactlyOnceWith({ server_url: "https://other.example.test" });
});

it("can retry loading the saved address", async () => {
  state.consoleSettings.mockRejectedValueOnce(new Error("fixture settings failure"));
  const panel = await openPackageDialog();
  fireEvent.click(await panel.findByRole("button", { name: t("state.retry") }));
  await panel.findByText(packageInfo.server_url);
  expect(panel.queryByRole("alert")).toBeNull();
  expect(state.consoleSettings).toHaveBeenCalledTimes(2);
});

it("reports when the server has no ready package", async () => {
  state.consoleSettings.mockResolvedValueOnce({ server_url: null, package_url: null });
  const panel = await openPackageDialog();
  expect(await panel.findByRole("alert")).toHaveProperty("textContent", t("agents.console.packageError"));
  expect(panel.getByRole("button", { name: t("agents.console.download") })).toHaveProperty("disabled", true);
});

it("shows the server URL input immediately when server_url is empty so download can be unlocked", async () => {
  const rebuilt = { ...packageInfo, server_url: "https://sli.example.test:8443/" };
  state.consoleSettings.mockResolvedValueOnce({ server_url: "", package_url: null });
  state.configurePackage.mockResolvedValueOnce(rebuilt);
  const download = vi.spyOn(HTMLAnchorElement.prototype, "click").mockImplementation(() => {});
  const panel = await openPackageDialog();
  const input = await panel.findByLabelText(t("agents.console.serverUrl"));
  expect(input).toHaveProperty("value", "");
  const button = panel.getByRole("button", { name: t("agents.console.download") }) as HTMLButtonElement;
  expect(button.disabled).toBe(true);
  fireEvent.change(input, { target: { value: "https://sli.example.test:8443/" } });
  expect(button.disabled).toBe(false);
  fireEvent.click(button);
  await waitFor(() => expect(download).toHaveBeenCalledOnce());
  expect(state.configurePackage).toHaveBeenCalledExactlyOnceWith({ server_url: "https://sli.example.test:8443/" });
});

it.each([1000, 1366, 1600])("uses setup availability and counts policy-disabled auditing at %i px", async width => {
  vi.stubGlobal("innerWidth", width);
  const audit = { policy_revision: 2, reported_at: new Date().toISOString(), management_state: "blocked",
    families: { domain_controller: { state: "managed_by_gpo", required: [{ subcategory: "logon", state: "managed_by_gpo",
      success: true, actual_success: false, failure: false, actual_failure: false }] } } };
  const dc = { ...agent, machine_role: "domain_controller", windows_audit: width === 1000 ? undefined : audit, audit_plan_ready: true,
    assigned_modules: [{ module_id: "sli.windows.ad-dc", enabled: true, config: {} }],
    collection_policy: { state: "active", manage_windows_audit: true, dc_audit_groups: ["logons"] } };
  const ws = { ...agent, id: "ws", host_id: "ws", host_name: "ws.example.test", machine_role: "workstation" };
  state.list.mockResolvedValue({ items: [dc, ws] });
  state.setupStatus.mockResolvedValue({ agent_collection: { state: "current", items: [dc, ws].map(item => ({
    id: item.id, host_id: item.host_id, name: item.host_name, state: "current", domains: [], modules: [],
    connection: "online", policy_revision: 2, applied_policy_revision: 2, windows_audit: item.id === dc.id ? audit : undefined,
  })) } });
  const { container } = mount();
  await screen.findByText("2/2");
  const strip = within(container.querySelector<HTMLElement>("[data-agents-noc-strip]")!);
  const style = document.createElement("style");
  style.textContent = readFileSync(resolve(import.meta.dirname, "../../design-system/flagship.css"), "utf8");
  document.head.append(style);
  try {
    for (const role of [t("agents.roleWorkstation"), t("agents.roleDc")]) {
      const label = strip.getByText(role);
      expect(getComputedStyle(label).textOverflow).not.toBe("ellipsis");
      expect(getComputedStyle(label.parentElement!).display).toBe("flex");
    }
  } finally { style.remove(); }
  expect(strip.getByText(t("agents.quick.auditOff")).nextElementSibling?.textContent).toBe("1");
  fireEvent.click(screen.getByRole("button", { name: "Аудит выключен 1" }));
  expect(screen.getByText(agent.host_name!)).toBeTruthy();
  expect(screen.queryByText(ws.host_name)).toBeNull();
});

it("shows Russian key counts and requires confirmation before revocation", async () => {
  state.setupStatus.mockResolvedValue({ agent_collection: { state: "current", items: [agent.id, "ws"].map(id => ({
    id, host_id: id, name: id, state: "current", domains: [], modules: [], connection: "online",
  })) } });
  state.consoleTokens.mockResolvedValueOnce({ items: [1, 3, 5, 11, 21].map((connected) => ({
    id: agent.id + connected, created_at: "2026-11-26T12:05:00Z", expires_at: null, remaining: null, connected, packaged: true,
  })) });
  state.revokeConsoleToken.mockResolvedValue({});
  mount(); await screen.findByText(agent.host_name!);
  expect(state.consoleTokens).not.toHaveBeenCalled();
  alternativeRegistration();
  const panel = within(screen.getByRole("dialog", { name: t("agents.registrationSettings") }));
  expect(await panel.findByText(t("agents.console.activeTotal", { count: 2 }))).toBeTruthy();
  expect(panel.getByText(t("agents.console.keyComputers"))).toBeTruthy();
  for (const form of ["1 компьютер", "3 компьютера", "5 компьютеров", "11 компьютеров", "21 компьютер"]) await panel.findByText(form);
  fireEvent.click(panel.getAllByRole("button", { name: t("agents.console.revoke") })[0]);
  expect(state.revokeConsoleToken).not.toHaveBeenCalled();
  const confirmation = within(screen.getByRole("dialog", { name: t("agents.console.revoke") }));
  fireEvent.click(confirmation.getByRole("button", { name: t("agents.console.revoke") }));
  await waitFor(() => expect(state.revokeConsoleToken).toHaveBeenCalledExactlyOnceWith(agent.id + "1"));
  expect(state.consoleTokens).toHaveBeenCalledTimes(2);
});

it("saves limits independently of the package address and reloads the saved limits", async () => {
  mount(); await screen.findByText(agent.host_name!);
  alternativeRegistration();
  const panel = within(screen.getByRole("dialog", { name: t("agents.registrationSettings") }));
  fireEvent.click(panel.getByRole("tab", { name: t("agents.console.limits") }));
  const limit = await panel.findByLabelText(t("agents.console.hostLimit"));
  fireEvent.change(limit, { target: { value: "300" } });
  fireEvent.change(panel.getByLabelText(t("agents.console.expiry")), { target: { value: "2037-01-21" } });
  fireEvent.click(panel.getByRole("button", { name: t("agents.saveAudit") }));
  await panel.findByRole("status");
  const saved = { host_limit: 300, expires_at: "2037-01-21T23:59:59.999Z" };
  expect(state.configurePackage).toHaveBeenCalledExactlyOnceWith(saved);
  fireEvent.click(panel.getByRole("button", { name: t("drawer.close") }));
  state.consoleSettings.mockResolvedValueOnce({ ...packageInfo, ...saved });
  alternativeRegistration();
  fireEvent.click(screen.getByRole("tab", { name: t("agents.console.limits") }));
  expect(await screen.findByLabelText(t("agents.console.hostLimit"))).toHaveProperty("value", "300");
  expect(screen.getByLabelText(t("agents.console.expiry"))).toHaveProperty("value", "2037-01-21");
});

it("shows a rejected enrollment as a non-interactive row with its time and reason", async () => {
  const time = "2026-11-26T12:05:00Z";
  state.list.mockResolvedValue({ items: [agent], rejected_enrollments: [
    { id: "41", reported_hostname: "new-computer", occurred_at: time, reason: "enrollment_token_revoked" },
  ] });
  mount();
  const row = (await screen.findByText("new-computer")).closest("tr")!;
  expect(within(row).getByText(t("agents.notConnected"))).toBeTruthy();
  expect(within(row).getByText(t("agents.enrollmentReason.keyRevoked"))).toBeTruthy();
  expect(within(row).getByText(formatDateTime(time, "UTC", { withYear: false }))).toBeTruthy();
  expect(row.getAttribute("tabindex")).toBeNull();
});

it("changes the computer role on the agent card", async () => {
  mount();
  const card = within(await openCard());
  await chooseOption(card.getByLabelText(t("agents.computerRole"), { selector: "button" }), "file_server");
  await waitFor(() => expect(state.action).toHaveBeenCalledExactlyOnceWith("role", {
    agent_id: agent.id, machine_role: "file_server",
  }));
});

it("loads earlier agent registrations using the inventory cursor", async () => {
  const earlier = { ...agent, id: "00000000-0000-4000-8000-000000000003", host_id: "00000000-0000-4000-8000-000000000004", host_name: "earlier-computer" };
  state.list.mockImplementation(async (_id, after) => after ? { items: [earlier] } : { items: [agent], next_cursor: agent.id });
  mount();
  fireEvent.click(await screen.findByRole("button", { name: t("table.loadMore") }));
  expect(await screen.findByText(earlier.host_name)).toBeTruthy();
  expect(screen.getByText(agent.host_name!)).toBeTruthy();
  expect(state.list).toHaveBeenLastCalledWith(undefined, agent.id);
});

it("names an inventory loading failure without exposing server details", async () => {
  state.list.mockRejectedValue(new Error("private-fixture-diagnostic")); mount();
  expect(await screen.findByRole("alert")).toHaveProperty("textContent", t("agents.loadError"));
  expect(screen.queryByText("private-fixture-diagnostic")).toBeNull();
});

it("preserves module changes and their revision from the card", async () => {
  mount(); const card = within(await openCard());
  fireEvent.click(card.getByRole("tab", { name: t("agents.collection") }));
  fireEvent.click(card.getByRole("button", { name: t("agents.editCollection") }));
  const module = within(card.getByRole("group", { name: t("agents.moduleWorkstations") }));
  fireEvent.click(module.getByRole("checkbox", { name: t("agents.collectionEnabled") }));
  expect(state.action).not.toHaveBeenCalled();
  fireEvent.click(card.getByRole("button", { name: t("agents.saveAudit") }));
  await waitFor(() => expect(state.action).toHaveBeenCalledWith("policy", { agent_id: agent.id, expected_revision: 2,
    collection_editor: { modules: [{ module_id: "sli.workstations", enabled: false, config: { policy_revision: "2" } }] } }));
});

it("shows the allowed workstation event IDs and keeps the saved module setting visible after refusal", async () => {
  state.list.mockResolvedValue({ items: [{
    ...agent, assigned_modules: [{ module_id: "sli.workstations", enabled: false,
      config: { policy_revision: "2", allow_event_ids: [4624, 4688], families: { processes: true } } }]
  }] });
  state.action.mockRejectedValueOnce(new ApiResponseError(400, "workstation_journal_profile_unsupported", undefined,
    { allowed_event_ids: [1102, 4624, 4625, 4698, 4732, 4733, 5001, 5010, 5012, 7036, 7040, 7045] }));
  mount(); const card = within(await openCard());
  fireEvent.click(card.getByRole("tab", { name: t("agents.collection") }));
  fireEvent.click(card.getByRole("button", { name: t("agents.editCollection") }));
  const module = within(card.getByRole("group", { name: t("agents.moduleWorkstations") }));
  const checkbox = module.getByRole("checkbox", { name: t("agents.collectionEnabled") });
  fireEvent.click(checkbox);
  fireEvent.click(card.getByRole("button", { name: t("agents.saveAudit") }));
  const alert = await card.findByRole("alert");
  expect(alert.textContent).toContain(t("agents.invalidPolicy"));
  expect(alert.textContent).toContain(t("agents.allowIds") + ": 1102, 4624, 4625");
  expect(checkbox).toHaveProperty("checked", true);
  fireEvent.click(card.getByRole("button", { name: t("agents.cancel") }));
  expect(card.getByText(t("agents.off"))).toBeTruthy();
  expect(state.action).toHaveBeenCalledWith("policy", { agent_id: agent.id, expected_revision: agent.policy_revision,
    collection_editor: { modules: [{ module_id: "sli.workstations", enabled: true, config: {} }] } });
});

it("keeps manual registration secrets out of caches and clears them when closing the panel", async () => {
  const secret = "synthetic-one-time-token";
  state.token.mockResolvedValue({ id: "synthetic", host_id: agent.host_id, token: secret, expires_at: "2030-01-01T00:00:00Z" });
  const copy = vi.fn().mockResolvedValue(undefined);
  Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText: copy } });
  const view = mount(); await manual();
  fireEvent.click(screen.getByRole("button", { name: t("agents.createToken") }));
  expect(await screen.findByText(secret)).toBeTruthy();
  fireEvent.click(screen.getByRole("button", { name: t("agents.copy") }));
  await waitFor(() => expect(copy).toHaveBeenCalledWith(secret));
  expect(JSON.stringify(view.client.getQueryCache().getAll().map((entry) => entry.state.data))).not.toContain(secret);
  expect(view.client.getMutationCache().getAll()).toHaveLength(0);
  fireEvent.keyDown(document, { key: "Escape" }); expect(screen.queryByText(secret)).toBeNull();
});

it("clears manual registration secrets when effective access changes", async () => {
  state.token.mockResolvedValue({ token: "synthetic-secret", expires_at: "2030-01-01T00:00:00Z" });
  const view = mount(); await manual();
  fireEvent.click(screen.getByRole("button", { name: t("agents.createToken") })); await screen.findByText("synthetic-secret");
  state.accessRevision = "second"; view.refresh();
  expect(screen.queryByText("synthetic-secret")).toBeNull();
});

it("keeps the code visible when copying fails", async () => {
  state.token.mockResolvedValue({ token: "synthetic-secret", expires_at: "2030-01-01T00:00:00Z" });
  Object.defineProperty(navigator, "clipboard", { configurable: true, value: { writeText: vi.fn().mockRejectedValue(new Error("private")) } });
  mount(); await manual(); fireEvent.click(screen.getByRole("button", { name: t("agents.createToken") })); await screen.findByText("synthetic-secret");
  fireEvent.click(screen.getByRole("button", { name: t("agents.copy") }));
  expect(await screen.findByText(t("agents.copyError"))).toBeTruthy(); expect(screen.getByText("synthetic-secret")).toBeTruthy();
});

async function prepareRegistrationSession() {
  state.owner = true;
  state.deploymentDirectory.mockImplementation(async (body) => body.domain_id ? {
    computers: [{ id: 7, name: "fixture-enrollment-computer" }], ous: [], has_more: false,
  } : { domains: [{ id: 1, name: "fixture-enrollment-domain" }] });
  state.deploymentTemplates.mockResolvedValue({ items: [{ id: agent.id, version: 1, assigned_modules: [], collection_policy: {
    state: "active", interval_seconds: 60, batch_size: 32, rate_limit_per_minute: 120, spool_max_bytes: 67108864,
  } }] });
  state.deploymentTokens.mockResolvedValue({ items: [] }); state.deploymentWaves.mockResolvedValue({ items: [] });
  const view = mount();
  await screen.findByRole("button", { name: t("agents.registrationSettings") });
  alternativeRegistration();
  fireEvent.click(screen.getByRole("tab", { name: t("agents.deployment.title") }));
  await chooseOption(screen.getByLabelText(t("agents.deployment.domain"), { selector: "button" }), "1");
  await chooseOption(screen.getByLabelText(t("agents.deployment.template"), { selector: "button" }), agent.id);
  fireEvent.click(screen.getByLabelText(t("agents.deployment.allComputers")));
  fireEvent.click(await screen.findByLabelText("fixture-enrollment-computer"));
  fireEvent.change(screen.getByLabelText(t("agents.deployment.registrationOrigin")), { target: { value: "https://sli.example.test" } });
  fireEvent.change(screen.getByLabelText(t("agents.deployment.registrationPin")), { target: { value: "a".repeat(64) } });
  const create = screen.getByRole("button", { name: t("agents.deployment.create") });
  await waitFor(() => expect((create as HTMLButtonElement).disabled).toBe(false));
  fireEvent.click(create);
  return view;
}
it("same-owner access evaluation change clears issued registration material; unchanged evaluation keeps it", async () => {
  const secret = "g".repeat(43);
  state.deploymentIssue.mockResolvedValue({ id: agent.id, group_id: agent.id, token: secret, expires_at: new Date(Date.now() + 3600000).toISOString() });
  const view = await prepareRegistrationSession();
  expect(await screen.findByText(secret)).toBeTruthy();
  view.refresh();
  expect(screen.getByText(secret)).toBeTruthy();
  state.accessRevision = "second";
  view.refresh();
  expect(screen.queryByText(secret)).toBeNull();
  expect(screen.queryByRole("button", { name: t("agents.deployment.registrationDownload", { computer: "fixture-enrollment-computer" }) })).toBeNull();
});
it("same-owner access evaluation change discards pending registration issuance", async () => {
  const secret = "g".repeat(43);
  let resolve!: (value: { id: string; group_id: string; token: string; expires_at: string }) => void;
  state.deploymentIssue.mockImplementation(() => new Promise((done) => { resolve = done; }));
  const view = await prepareRegistrationSession();
  await waitFor(() => expect(resolve).toBeDefined());
  state.accessRevision = "second";
  view.refresh();
  await act(async () => resolve({ id: agent.id, group_id: agent.id, token: secret, expires_at: new Date(Date.now() + 3600000).toISOString() }));
  expect(state.deploymentIssue).toHaveBeenCalledOnce();
  expect(screen.queryByText(secret)).toBeNull();
  expect(screen.queryByRole("button", { name: t("agents.deployment.registrationDownload", { computer: "fixture-enrollment-computer" }) })).toBeNull();
});

it("shows online in both list and card under lagging browser clocks and transitions on open-card polling", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  const serverTime = "2026-12-23T08:19:00.000Z";
  const serverMs = Date.parse(serverTime);
  const liveAgent: AgentItem = {
    ...agent,
    host_name: "USER-PC-TEST",
    last_seen: serverTime,
    checked_at_utc: serverTime,
    applied_policy_revision: agent.policy_revision,
    collection_policy: {
      state: "active", interval_seconds: 60, batch_size: 32, rate_limit_per_minute: 120, spool_max_bytes: 67108864, manage_windows_audit: false,
    },
  };
  let current = liveAgent;
  state.list.mockImplementation(async () => ({ items: [current] }));
  state.setupStatus.mockResolvedValue({ state: "unavailable", items: [] });

  for (const offsetMs of [-5_000, -600_000]) {
    cleanup();
    vi.setSystemTime(serverMs + offsetMs);
    const view = mount();
    const row = (await screen.findByText("USER-PC-TEST")).closest("tr")!;
    expect(row.textContent).toContain(t("agents.working"));
    fireEvent.click(row);
    const drawer = within(await screen.findByRole("dialog", { name: "USER-PC-TEST" }));
    expect(drawer.getByText(t("agents.online"))).toBeTruthy();
    if (offsetMs === -600_000) {
      // Transition open card online -> offline -> online without remounting or browser clock.
      current = { ...liveAgent, checked_at_utc: "2026-12-23T08:25:00.000Z" };
      await act(async () => { await view.client.invalidateQueries({ queryKey: ["admin-agents"] }); });
      await waitFor(() => expect(drawer.getByText(t("agents.offline"))).toBeTruthy());
      const table = screen.getByRole("table", { name: t("agents.title") });
      expect(within(table).getByText("USER-PC-TEST").closest("tr")!.textContent).toContain("08:19");

      current = { ...liveAgent, last_seen: "2026-12-23T08:25:00.000Z", checked_at_utc: "2026-12-23T08:25:05.000Z" };
      await act(async () => { await view.client.invalidateQueries({ queryKey: ["admin-agents"] }); });
      await waitFor(() => expect(drawer.getByText(t("agents.online"))).toBeTruthy());
    }
  }
});

it("renders EMPTY_VALUE for unknown contact in list and card and excludes it from silent filter", async () => {
  const unknownAgent: AgentItem = {
    ...agent,
    host_name: "UNKNOWN-CLOCK-PC",
    last_seen: "2026-12-23T08:19:00.000Z",
    checked_at_utc: undefined,
    applied_policy_revision: agent.policy_revision,
  };
  state.list.mockResolvedValue({ items: [unknownAgent] });
  state.setupStatus.mockResolvedValue({});
  mount();
  const row = (await screen.findByText("UNKNOWN-CLOCK-PC")).closest("tr")!;
  expect(row.textContent).not.toContain(t("agents.online"));
  expect(row.textContent).not.toContain(t("agents.offline"));
  expect(row.textContent).not.toContain(t("agents.working"));
  expect(screen.getByRole("button", { name: new RegExp(t("agents.quick.silent")) }).textContent).toContain("0");
  fireEvent.click(row);
  const drawer = within(await screen.findByRole("dialog", { name: "UNKNOWN-CLOCK-PC" }));
  const connLabel = drawer.getByText(t("agents.connection"));
  expect(connLabel.parentElement?.textContent).toContain("—");
  expect(connLabel.parentElement?.textContent).not.toContain(t("agents.online"));
  expect(connLabel.parentElement?.textContent).not.toContain(t("agents.offline"));
});

it("adjusts silent count using pendingFromOlderRead when inventory is newer than stale offline setup", async () => {
  const setupTime = "2026-12-23T08:19:00.000Z";
  const pendingAgent: AgentItem = {
    ...agent,
    host_name: "PENDING-PC",
    last_seen: "2026-12-23T08:19:10.000Z",
    checked_at_utc: "2026-12-23T08:19:15.000Z",
    policy_revision: 3,
    applied_policy_revision: 2,
    collection_policy: {
      state: "active", interval_seconds: 60, batch_size: 32, rate_limit_per_minute: 120, spool_max_bytes: 67108864, manage_windows_audit: false,
    },
  };
  const health: AgentCollectionHealth = {
    state: "partial",
    checked_at_utc: setupTime,
    active_agents: 1,
    current_agents: 0,
    completeness: { state: "not_assessed" },
    items: [{
      id: pendingAgent.id, host_id: pendingAgent.host_id, name: "PENDING-PC", domains: [], state: "error",
      connection: "offline", last_seen: "2026-12-23T08:10:00.000Z", last_packet_at: null, href: "/app/agents/" + pendingAgent.id,
      policy_revision: 2, applied_policy_revision: 2, collection_interval_seconds: 60, modules: [],
    }],
  };
  state.list.mockResolvedValue({ items: [pendingAgent] });
  state.setupStatus.mockResolvedValue({ agent_collection: health });
  mount();
  const row = (await screen.findByText("PENDING-PC")).closest("tr")!;
  expect(row.textContent).toContain(t("agents.collectionApplying"));
  expect(screen.getByRole("button", { name: new RegExp(t("agents.quick.silent")) }).textContent).toContain("0");
  fireEvent.click(row);
  const drawer = within(await screen.findByRole("dialog", { name: "PENDING-PC" }));
  expect(drawer.getByText(t("agents.online"))).toBeTruthy();
  expect(drawer.getByText(t("agents.collectionApplying"))).toBeTruthy();
});

it("keeps list, card, top counter and silent filter consistent when agent recovers after stale offline setup with applied policy", async () => {
  const setupTime = "2026-12-23T08:19:00.000Z";
  const recoveredAgent: AgentItem = {
    ...agent,
    host_name: "RECOVERED-PC",
    last_seen: "2026-12-23T08:19:10.000Z",
    last_packet_at: "2026-12-23T08:19:10.000Z",
    checked_at_utc: "2026-12-23T08:19:15.000Z",
    policy_revision: 2,
    applied_policy_revision: 2,
    assigned_modules: [{ module_id: "sli.windows.ad-dc", enabled: true, config: {} }],
    collection_policy: {
      state: "active", interval_seconds: 60, batch_size: 32, rate_limit_per_minute: 120, spool_max_bytes: 67108864, manage_windows_audit: false,
    },
  };
  const health: AgentCollectionHealth = {
    state: "partial",
    checked_at_utc: setupTime,
    active_agents: 1,
    current_agents: 0,
    completeness: { state: "not_assessed" },
    items: [{
      id: recoveredAgent.id, host_id: recoveredAgent.host_id, name: "RECOVERED-PC", domains: ["example.test"], state: "error",
      connection: "offline", last_seen: "2026-12-23T08:10:00.000Z", last_packet_at: "2026-12-23T08:10:00.000Z", href: "/app/agents/" + recoveredAgent.id,
      policy_revision: 2, applied_policy_revision: 2, collection_interval_seconds: 60,
      modules: [{ module_id: "sli.windows.ad-dc", channels: [{ channel: "Security", state: "current", last_packet_at: "2026-12-23T08:10:00.000Z", last_import_at: "2026-12-23T08:10:00.000Z", import_lag_seconds: null, budget_seconds: 300, failure_reason: null, issue_since_utc: null }] }],
    }],
  };
  state.list.mockResolvedValue({ items: [recoveredAgent] });
  state.setupStatus.mockResolvedValue({ agent_collection: health });
  mount();
  const row = (await screen.findByText("RECOVERED-PC")).closest("tr")!;
  expect(row.textContent).toContain(t("agents.working"));
  expect(row.textContent).not.toContain("не выходит на связь");
  expect(screen.getByRole("button", { name: new RegExp(t("agents.quick.silent")) }).textContent).toContain("0");
  const nocStrip = screen.getByText(t("flagship.agents.availability")).closest("article, section, div")!;
  expect(nocStrip.textContent).toContain("1/1");

  // Silent filter result must match the 0 counter.
  fireEvent.click(screen.getByRole("button", { name: new RegExp(t("agents.quick.silent")) }));
  expect(await screen.findByRole("button", { name: new RegExp(t("agents.quick.silent")), pressed: true })).toBeTruthy();
  expect(screen.queryByText("RECOVERED-PC")).toBeNull();

  // Switch back to all and open card — card must not show stale offline message below online.
  fireEvent.click(screen.getByRole("button", { name: new RegExp(t("agents.quick.all")) }));
  fireEvent.click((await screen.findByText("RECOVERED-PC")).closest("tr")!);
  const drawer = within(await screen.findByRole("dialog", { name: "RECOVERED-PC" }));
  expect(drawer.getByText(t("agents.connection")).nextElementSibling?.textContent)
    .toBe(`${t("agents.online")} · ${formatDateTime(recoveredAgent.last_seen, "UTC", { withYear: false })}`);
  expect(drawer.queryByText(/не выходит на связь|not responding|offline/i)).toBeNull();
});

it("transitions an open card automatically via 15s polling without manual invalidateQueries", async () => {
  vi.useFakeTimers({ shouldAdvanceTime: true });
  const baseTime = "2026-12-23T08:19:00.000Z";
  vi.setSystemTime(Date.parse(baseTime) - 600_000);
  const liveAgent: AgentItem = {
    ...agent,
    host_name: "AUTO-POLL-PC",
    last_seen: baseTime,
    checked_at_utc: baseTime,
    applied_policy_revision: agent.policy_revision,
    collection_policy: {
      state: "active", interval_seconds: 60, batch_size: 32, rate_limit_per_minute: 120, spool_max_bytes: 67108864, manage_windows_audit: false,
    },
  };
  let current = liveAgent;
  state.list.mockImplementation(async () => ({ items: [current] }));
  state.setupStatus.mockResolvedValue({ state: "unavailable", items: [] });

  mount();
  const row = (await screen.findByText("AUTO-POLL-PC")).closest("tr")!;
  fireEvent.click(row);
  const drawer = within(await screen.findByRole("dialog", { name: "AUTO-POLL-PC" }));
  expect(drawer.getByText(t("agents.online"))).toBeTruthy();

  current = { ...liveAgent, checked_at_utc: "2026-12-23T08:25:00.000Z" };
  await act(async () => { await vi.advanceTimersByTimeAsync(15_500); });
  await waitFor(() => expect(drawer.getByText(t("agents.offline"))).toBeTruthy());

  current = { ...liveAgent, last_seen: "2026-12-23T08:25:00.000Z", checked_at_utc: "2026-12-23T08:25:05.000Z" };
  await act(async () => { await vi.advanceTimersByTimeAsync(15_500); });
  await waitFor(() => expect(drawer.getByText(t("agents.online"))).toBeTruthy());
});

it("keeps active import_overdue error visible on list and card even when inventory heartbeat is newer than setup", async () => {
  const setupTime = "2026-12-23T08:19:00.000Z";
  const overdueAgent: AgentItem = {
    ...agent,
    host_name: "OVERDUE-PC",
    last_seen: "2026-12-23T08:19:10.000Z",
    last_packet_at: "2026-12-23T08:19:10.000Z",
    checked_at_utc: "2026-12-23T08:19:15.000Z",
    policy_revision: 2,
    applied_policy_revision: 2,
    assigned_modules: [{ module_id: "sli.windows.ad-dc", enabled: true, config: {} }],
    collection_policy: {
      state: "active", interval_seconds: 60, batch_size: 32, rate_limit_per_minute: 120, spool_max_bytes: 67108864, manage_windows_audit: false,
    },
  };
  const health: AgentCollectionHealth = {
    state: "partial",
    checked_at_utc: setupTime,
    active_agents: 1,
    current_agents: 0,
    completeness: { state: "not_assessed" },
    items: [{
      id: overdueAgent.id, host_id: overdueAgent.host_id, name: "OVERDUE-PC", domains: ["example.test"], state: "error",
      connection: "online", last_seen: "2026-12-23T08:18:50.000Z", last_packet_at: "2026-12-23T08:18:50.000Z", href: "/app/agents/" + overdueAgent.id,
      policy_revision: 2, applied_policy_revision: 2, collection_interval_seconds: 60,
      modules: [{ module_id: "sli.windows.ad-dc", channels: [{ channel: "Security", state: "error", last_packet_at: "2026-12-23T08:18:50.000Z", last_import_at: "2026-12-23T08:00:00.000Z", import_lag_seconds: 1130, budget_seconds: 300, failure_reason: "import_overdue", issue_since_utc: "2026-12-23T08:05:00.000Z" }] }],
    }],
  };
  state.list.mockResolvedValue({ items: [overdueAgent] });
  state.setupStatus.mockResolvedValue({ agent_collection: health });
  mount();
  const row = (await screen.findByText("OVERDUE-PC")).closest("tr")!;
  expect(row.textContent).not.toContain(t("agents.working"));
  expect(row.textContent).toContain(t("systemStatus.source.importError", { name: "OVERDUE-PC" }));
  fireEvent.click(row);
  const drawer = await screen.findByRole("dialog", { name: "OVERDUE-PC" });
  expect(drawer.textContent).toContain(t("systemStatus.source.importError", { name: "OVERDUE-PC" }));
  expect([...drawer.querySelectorAll("p")].some((el) => el.textContent?.includes(t("agents.working")))).toBe(false);
});

